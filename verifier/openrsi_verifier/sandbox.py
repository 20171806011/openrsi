"""3-tier auto-detected sandbox with AST static guard, safe_import, audit hook, and watchdog."""

from __future__ import annotations

import ast
import ctypes
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

from openrsi_verifier.models import FailureCode, SandboxTier

if os.name == "posix":
    import resource  # noqa: F401  # Strictly guarded for POSIX only
else:
    resource = None  # type: ignore[assignment]

SANDBOX_IMAGE = "openrsi-sandbox:py312"
MAX_IPC_FRAME_BYTES = 32 * 1024 * 1024

# Note: Dynamic code-generating helpers (dataclasses, collections.namedtuple,
# typing.NamedTuple, typing.get_type_hints) are intentionally disallowed by the
# zero-compile / single-object-exec audit policy; use plain classes instead.
ALLOWED_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "math",
        "cmath",
        "fractions",
        "decimal",
        "collections",
        "itertools",
        "functools",
        "heapq",
        "bisect",
        "struct",
        "zlib",
        "json",
        "typing",
        "hashlib",
        "random",
        "numbers",
        "array",
        "copy",
        "enum",
        "numpy",
        "scipy",
        "re",
        "string",
    }
)

_BLOCKED_IMPORT_SUBMODULES: frozenset[str] = frozenset(
    {
        "numpy.ctypeslib",
        "numpy.testing",
        "numpy.f2py",
        "numpy.distutils",
        "numpy.compat",
        "numpy.compat.py3k",
        "numpy.core._internal",
        "numpy._core._internal",
        "numpy.core._dtype_ctypes",
        "numpy._core._dtype_ctypes",
        "numpy._pyinstaller",
        "numpy._pytesttester",
        "numpy.array_api",
        "numpy.ma.testutils",
        "numpy.lib._datasource",
        "numpy.lib.format",
        "numpy.lib.npyio",
        "numpy.conftest",
        "numpy.tests",
        "json.tool",
        "scipy.io",
        "scipy.datasets",
        "scipy._lib",
        "scipy._distributor_init",
        "scipy.conftest",
    }
)

_BLOCKED_IMPORT_MEMBERS: frozenset[str] = frozenset(
    {
        "bltns",
        "sys",
        "os",
        "_sys",
        "_os",
        "builtins",
        "_builtins",
        "operator",
        "inspect",
        "ctypes",
        "_ctypes",
        "ctypeslib",
        "testing",
        "f2py",
        "distutils",
        "compat",
        "Path",
        "tool",
        "io",
        "datasets",
        "pathlib",
        "ntpath",
        "posixpath",
        "genericpath",
        "stat",
        "os_PathLike",
        "os_fspath",
        "nullcontext",
        "catch_warnings",
        "TestCase",
        "Parameter",
        "RLock",
        "test",
        "fromfile",
        "fromregex",
        "genfromtxt",
        "loadtxt",
        "savetxt",
        "load",
        "save",
        "savez",
        "savez_compressed",
        "source",
        "lookfor",
        "who",
        "info",
        "safe_eval",
        "plus1_t",
        "plus1_ctypes",
        "plus1b_t",
        "plus1b_ctypes",
        "plus1bc_t",
        "plus1bc_ctypes",
        "sine_t",
        "sine_ctypes",
        "_internal",
        "_flavour",
        "_accessor",
        "windll",
        "cdll",
        "oledll",
        "pydll",
        "pythonapi",
        "CFUNCTYPE",
        "WINFUNCTYPE",
        "memmove",
        "memset",
        "string_at",
        "wstring_at",
        "addressof",
        "byref",
        "create_string_buffer",
        "from_address",
        "in_dll",
        "pickle",
        "platform",
        "threading",
        "ast",
        "weakref",
        "types",
        "codecs",
        "warnings",
        "contextlib",
        "copyreg",
        "importlib",
        "Formatter",
        "gc",
        "timeit",
    }
)

BANNED_NAMES: frozenset[str] = frozenset(
    {
        "__builtins__",
        "__import__",
        "__loader__",
        "__spec__",
        "__file__",
        "__package__",
        "__doc__",
        "eval",
        "exec",
        "compile",
        "open",
        "breakpoint",
        "input",
        "vars",
        "globals",
        "locals",
        "getattr",
        "setattr",
        "delattr",
        "hasattr",
        "memoryview",
        "dir",
        "type",
        "attrgetter",
        "methodcaller",
        "itemgetter",
        "Formatter",
        "ctypes",
        "_ctypes",
        "compat",
        "Path",
        "_flavour",
        "_accessor",
        "windll",
        "cdll",
        "oledll",
        "pydll",
        "pythonapi",
        "CFUNCTYPE",
        "WINFUNCTYPE",
        "memmove",
        "from_address",
        "in_dll",
        "ntpath",
        "posixpath",
        "genericpath",
        "DataSource",
        "LowLevelCallable",
    }
)

BANNED_ATTRS: frozenset[str] = frozenset(
    {
        "f_globals",
        "f_locals",
        "f_back",
        "f_builtins",
        "f_code",
        "gi_frame",
        "gi_code",
        "gi_yieldfrom",
        "cr_frame",
        "cr_code",
        "cr_await",
        "cr_origin",
        "ag_frame",
        "ag_code",
        "ag_await",
        "tb_frame",
        "tb_next",
        "func_globals",
        "func_code",
        "func_closure",
        "func_defaults",
        "mro",
        "format",
        "format_map",
        "Formatter",
        "vformat",
        "get_field",
        "get_value",
        "attrgetter",
        "methodcaller",
        "itemgetter",
        "bltns",
        "ctypes",
        "_ctypes",
        "cffi",
        "_cffi_backend",
        "ctypeslib",
        "testing",
        "f2py",
        "distutils",
        "compat",
        "Path",
        "_flavour",
        "_accessor",
        "windll",
        "cdll",
        "oledll",
        "pydll",
        "pythonapi",
        "CFUNCTYPE",
        "WINFUNCTYPE",
        "PyCFuncPtr",
        "WinDLL",
        "CDLL",
        "OleDLL",
        "PyDLL",
        "memmove",
        "memset",
        "string_at",
        "wstring_at",
        "addressof",
        "byref",
        "create_string_buffer",
        "from_address",
        "in_dll",
        "ntpath",
        "posixpath",
        "genericpath",
        "stat",
        "DataSource",
        "Repository",
        "memmap",
        "open_memmap",
        "LowLevelCallable",
        "get_include",
        "show_config",
        "show_runtime",
        "inspect",
        "sys",
        "os",
        "_sys",
        "_os",
        "builtins",
        "_builtins",
        "operator",
    }
)

DETERMINISTIC_ENV: dict[str, str] = {
    "OPENBLAS_NUM_THREADS": "1",
    "OMP_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "VECLIB_MAXIMUM_THREADS": "1",
    "NUMEXPR_NUM_THREADS": "1",
    "PYTHONHASHSEED": "0",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONUTF8": "1",
    "PYTHONIOENCODING": "utf-8",
}

_LAUNCHER = (
    "import sys,struct;"
    "n=struct.unpack('>I',sys.stdin.buffer.read(4))[0];"
    "exec(compile(sys.stdin.buffer.read(n).decode('utf-8'),'<bootstrap>','exec'))"
)


class SandboxError(Exception):
    """Base sandbox failure carrying a canonical FailureCode."""

    def __init__(self, failure_code: FailureCode, message: str) -> None:
        super().__init__(message)
        self.failure_code: FailureCode = failure_code
        self.message = message


class SandboxUnavailableError(SandboxError):
    """Requested explicit sandbox tier is not available on this host."""

    def __init__(self, message: str) -> None:
        super().__init__("INTERNAL_ERROR", message)


def ast_static_check(code: str) -> None:
    """Validate untrusted Python submission AST before execution."""
    if not isinstance(code, str) or not code.strip():
        raise SandboxError("SYNTAX_OR_AST_BAN", "Empty Python submission")
    try:
        tree = ast.parse(code, filename="<submission>", mode="exec")
    except SyntaxError as exc:
        raise SandboxError("SYNTAX_OR_AST_BAN", f"SyntaxError: {exc.msg} (line {exc.lineno})") from exc

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_name = alias.name
                root = mod_name.split(".")[0]
                if (
                    root not in ALLOWED_IMPORT_ROOTS
                    or any(part.startswith("_") for part in mod_name.split("."))
                    or any(
                        mod_name == sub or mod_name.startswith(sub + ".")
                        for sub in _BLOCKED_IMPORT_SUBMODULES
                    )
                ):
                    raise SandboxError(
                        "IMPORT_OR_AUDIT_VIOLATION",
                        f"Disallowed import '{mod_name}'",
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                raise SandboxError(
                    "IMPORT_OR_AUDIT_VIOLATION",
                    "Relative imports are disallowed in sandbox",
                )
            mod_name = node.module
            root = mod_name.split(".")[0]
            if (
                root not in ALLOWED_IMPORT_ROOTS
                or any(part.startswith("_") for part in mod_name.split("."))
                or any(
                    mod_name == sub or mod_name.startswith(sub + ".")
                    for sub in _BLOCKED_IMPORT_SUBMODULES
                )
            ):
                raise SandboxError(
                    "IMPORT_OR_AUDIT_VIOLATION",
                    f"Disallowed import from '{mod_name}'",
                )
            for alias in node.names:
                member = alias.name
                if member == "*":
                    raise SandboxError(
                        "SYNTAX_OR_AST_BAN",
                        f"Wildcard import from '{mod_name}' is disallowed",
                    )
                full_member = f"{mod_name}.{member}"
                if (
                    member.startswith("_")
                    or member in BANNED_NAMES
                    or member in BANNED_ATTRS
                    or member in _BLOCKED_IMPORT_MEMBERS
                    or any(
                        full_member == sub or full_member.startswith(sub + ".")
                        for sub in _BLOCKED_IMPORT_SUBMODULES
                    )
                ):
                    raise SandboxError(
                        "IMPORT_OR_AUDIT_VIOLATION",
                        f"Disallowed import member '{mod_name}.{member}'",
                    )
        elif isinstance(node, ast.Name):
            if node.id in BANNED_NAMES:
                raise SandboxError(
                    "SYNTAX_OR_AST_BAN",
                    f"Banned identifier '{node.id}'",
                )
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr in BANNED_ATTRS:
                raise SandboxError(
                    "SYNTAX_OR_AST_BAN",
                    f"Banned attribute access '.{node.attr}'",
                )
        elif isinstance(node, ast.MatchClass):
            for attr_name in node.kwd_attrs:
                if attr_name.startswith("_") or attr_name in BANNED_ATTRS:
                    raise SandboxError(
                        "SYNTAX_OR_AST_BAN",
                        f"Banned match attribute access '.{attr_name}'",
                    )


def build_docker_command(image: str = SANDBOX_IMAGE) -> list[str]:
    """Build hardened Tier 1 Docker command with all required security flags."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=32",
        "--memory=512m",
        "--cpus=1.0",
        "--user",
        "65534:65534",
    ]
    for k, v in DETERMINISTIC_ENV.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend([image, "python", "-I", "-u", "-c", _LAUNCHER])
    return cmd


def _probe_docker(image: str = SANDBOX_IMAGE) -> bool:
    if not shutil.which("docker"):
        return False
    try:
        r1 = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
        if r1.returncode != 0:
            return False
        r2 = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
        return r2.returncode == 0
    except Exception:
        return False


def _probe_linux_unshare() -> bool:
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        return False
    try:
        r = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def detect_sandbox_tier(requested: str = "auto") -> SandboxTier:
    """Auto-detect or validate requested sandbox tier (never silently downgrades explicit tiers)."""
    if requested == "auto":
        if _probe_docker():
            return "docker"
        if _probe_linux_unshare():
            return "linux_unshare_seccomp"
        return "subprocess_watchdog"
    if requested == "docker":
        if not _probe_docker():
            raise SandboxUnavailableError(
                f"Docker tier requested but Docker daemon or image '{SANDBOX_IMAGE}' is unavailable"
            )
        return "docker"
    if requested == "linux_unshare_seccomp":
        if not _probe_linux_unshare():
            raise SandboxUnavailableError(
                "linux_unshare_seccomp tier requested but unsupported on this host"
            )
        return "linux_unshare_seccomp"
    if requested == "subprocess_watchdog":
        return "subprocess_watchdog"
    raise SandboxUnavailableError(f"Unknown sandbox tier: {requested!r}")


def build_stripped_env() -> dict[str, str]:
    """Build stripped deterministic environment without secrets or user paths."""
    env = dict(DETERMINISTIC_ENV)
    if os.name == "nt":
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    else:
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    return env


def _get_process_rss_bytes(pid: int) -> int:
    """Read resident set size (bytes) of child PID across Windows and POSIX."""
    if os.name == "nt":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_uint32),
                    ("PageFaultCount", ctypes.c_uint32),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.OpenProcess(0x1000, False, int(pid))
            if handle:
                try:
                    pmc = _PROCESS_MEMORY_COUNTERS()
                    pmc.cb = ctypes.sizeof(pmc)
                    if kernel32.K32GetProcessMemoryInfo(
                        handle, ctypes.byref(pmc), pmc.cb
                    ):
                        return int(pmc.WorkingSetSize)
                finally:
                    kernel32.CloseHandle(handle)
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/statm", "r", encoding="utf-8") as fh:
                parts = fh.read().split()
            if len(parts) >= 2:
                return int(parts[1]) * int(os.sysconf("SC_PAGE_SIZE"))
        except Exception:
            pass
    try:
        import psutil  # type: ignore[import-not-found]

        return int(psutil.Process(pid).memory_info().rss)
    except Exception:
        return 0


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def detect_heavy_imports(code: str) -> tuple[bool, bool]:
    """Return (uses_numpy, uses_scipy) from static AST inspection of submission code."""
    try:
        tree = ast.parse(code, filename="<submission>", mode="exec")
    except SyntaxError:
        return True, True
    uses_numpy = False
    uses_scipy = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root == "numpy":
                    uses_numpy = True
                elif root == "scipy":
                    uses_scipy = True
                    uses_numpy = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root == "numpy":
                uses_numpy = True
            elif root == "scipy":
                uses_scipy = True
                uses_numpy = True
    return uses_numpy, uses_scipy


def build_worker_bootstrap(*, preload_numpy: bool = True, preload_scipy: bool = True) -> str:
    """Return the self-contained Phase-1 + Phase-2 worker bootstrap script."""
    effective_roots = set(ALLOWED_IMPORT_ROOTS)
    if not preload_scipy:
        effective_roots.discard("scipy")
    if not preload_numpy:
        effective_roots.discard("numpy")
    allowed_literal = repr(sorted(effective_roots))
    blocked_submodules_literal = repr(sorted(_BLOCKED_IMPORT_SUBMODULES))
    blocked_mod_attrs_literal = repr(sorted(_BLOCKED_IMPORT_MEMBERS | BANNED_ATTRS))
    numpy_block = (
        """
    import warnings as _warnings
    import numpy as np
    import numpy.linalg
    import numpy.fft
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        for _np_pre in ("numpy.core._dtype", "numpy._core._dtype", "numpy._core.einsumfunc"):
            try:
                __import__(_np_pre)
            except Exception:
                pass
    try:
        _w_m = np.eye(2, dtype=np.float64)
        _ = np.linalg.inv(_w_m)
        _ = np.linalg.norm(_w_m, axis=1, keepdims=True)
        _ = np.einsum("ij,jk->ik", _w_m, _w_m)
        _ = np.einsum("ni,ij,nj->n", _w_m, _w_m, _w_m)
        _ = np.median(_w_m)
        _ = np.where(_w_m > 0.5)
        _ = np.outer(_w_m[0], _w_m[1])
    except Exception:
        pass
"""
        if preload_numpy
        else """
    np = None
"""
    )
    scipy_block = (
        """
    import scipy
    import scipy.linalg
    import scipy.optimize
    import scipy.special
    import scipy.stats
    import scipy.spatial
    import scipy.signal
    import scipy.ndimage
    import scipy.fft
    import scipy.interpolate
    import scipy.sparse
    import scipy.cluster
    import scipy.constants

    # Warm up SciPy C-level _CFuncPtr cache before neutralizing ctypes
    try:
        import scipy.integrate as _sp_integrate
        _sp_integrate.quad(lambda _x: _x, 0.0, 1.0)
    except Exception:
        pass
"""
        if preload_scipy
        else """
    scipy = None
"""
    )
    return f"""
def _openrsi_worker_main():
    import sys
    import os
    import io
    import json
    import struct
    import base64
    import math
    import cmath
    import fractions
    import decimal
    import collections
    import itertools
    import functools
    import heapq
    import bisect
    import zlib
    import typing
    import hashlib
    import random
    import numbers
    import array
    import copy
    import enum
    import re
    import string
    import types as _types
    import weakref as _weakref
    import time as _time
{numpy_block}{scipy_block}

    class _BlockedCtypes:
        def __init__(self, *_a, **_kw):
            raise PermissionError("ndarray.ctypes is blocked by sandbox policy")

        def __getattr__(self, _attr):
            raise PermissionError("ndarray.ctypes is blocked by sandbox policy")

    class _BlockedPath:
        def __init__(self, *_a, **_kw):
            raise PermissionError("numpy.compat.Path is blocked by sandbox policy")

        def __getattr__(self, _attr):
            raise PermissionError("numpy.compat.Path is blocked by sandbox policy")

    if np is not None:
        for _internal_mod in ("numpy.core._internal", "numpy._core._internal"):
            _im = sys.modules.get(_internal_mod)
            if _im is not None:
                if hasattr(_im, "ctypes"):
                    _im.ctypes = None
                _im._ctypes = _BlockedCtypes
                if hasattr(_im, "_getintp_ctype"):
                    _im._getintp_ctype = _BlockedCtypes

        for _cname in ("numpy.compat", "numpy.compat.py3k"):
            _cmod = sys.modules.get(_cname)
            if _cmod is not None:
                if hasattr(_cmod, "Path"):
                    _cmod.Path = _BlockedPath
                for _cattr in (
                    "py3k",
                    "pickle",
                    "open_latin1",
                    "npy_load_module",
                    "os_fspath",
                    "os_PathLike",
                ):
                    if hasattr(_cmod, _cattr):
                        try:
                            delattr(_cmod, _cattr)
                        except Exception:
                            pass
        if hasattr(np, "compat"):
            try:
                delattr(np, "compat")
            except Exception:
                pass

    class _BlockedRuntimeModule:
        def __init__(self, name):
            self.__name__ = name

        def __getattr__(self, attr):
            raise PermissionError(
                f"Runtime access to '{{self.__name__}}.{{attr}}' is blocked by sandbox policy"
            )

        def __call__(self, *_a, **_kw):
            raise PermissionError(
                f"Module '{{self.__name__}}' is blocked by sandbox policy"
            )

    for _bm in (
        "ctypes",
        "_ctypes",
        "ctypes._endian",
        "cffi",
        "_cffi_backend",
        "pathlib",
        "ntpath",
        "posixpath",
        "genericpath",
        "numpy.compat",
        "numpy.compat.py3k",
        "numpy.ctypeslib",
        "numpy.core._dtype_ctypes",
        "numpy._core._dtype_ctypes",
        "json.tool",
        "numpy.lib._datasource",
        "scipy._lib._ccallback_c",
        "scipy._distributor_init",
        "timeit",
        "gc",
    ):
        if _bm in sys.modules:
            sys.modules[_bm] = _BlockedRuntimeModule(_bm)

    def _make_blocked_fn(label):
        def _raiser(*_a, **_kw):
            raise PermissionError(f"'{{label}}' is blocked by sandbox policy")

        return _raiser

    _mod_targets = []
    if np is not None:
        _mod_targets.append(
            (
                np,
                (
                    "DataSource",
                    "get_include",
                    "show_config",
                    "show_runtime",
                    "memmap",
                    "fromfile",
                    "load",
                    "save",
                    "loadtxt",
                    "savetxt",
                    "genfromtxt",
                    "fromregex",
                    "source",
                    "lookfor",
                    "who",
                    "info",
                    "test",
                ),
            )
        )
    if scipy is not None:
        _mod_targets.append((scipy, ("LowLevelCallable", "show_config", "test")))

    for _mod_obj, _bad_attrs in _mod_targets:
        for _a in _bad_attrs:
            if hasattr(_mod_obj, _a):
                try:
                    setattr(_mod_obj, _a, _make_blocked_fn(f"{{_mod_obj.__name__}}.{{_a}}"))
                except Exception:
                    pass

    _MAX_FRAME_BYTES = {MAX_IPC_FRAME_BYTES}
    _ALLOWED_ROOTS = frozenset({allowed_literal})
    _BLOCKED_SUBMODULES = frozenset({blocked_submodules_literal})
    _BLOCKED_MOD_ATTRS = frozenset({blocked_mod_attrs_literal})
    _ALLOWED_NDARRAY_DTYPES = (
        {{
            "float16": np.dtype("float16"),
            "float32": np.dtype("float32"),
            "float64": np.dtype("float64"),
            "int32": np.dtype("int32"),
            "int64": np.dtype("int64"),
            "uint8": np.dtype("uint8"),
            "bool": np.dtype("bool"),
        }}
        if np is not None
        else {{}}
    )

    _ipc_fd = os.dup(1)
    os.dup2(2, 1)
    _ipc_out = os.fdopen(_ipc_fd, "wb", buffering=0)
    _ipc_in = sys.stdin.buffer
    _user_stdout = io.StringIO()
    _user_stderr = io.StringIO()
    sys.stdout = _user_stdout
    sys.stderr = _user_stderr

    _real_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__
    _raw_builtins = __builtins__ if isinstance(__builtins__, dict) else __builtins__.__dict__

    def _reject_nonfinite(tok):
        raise ValueError(f"Non-finite JSON constant forbidden: {{tok}}")

    def _read_exact(n):
        chunks = []
        rem = n
        while rem > 0:
            chunk = _ipc_in.read(rem)
            if not chunk:
                return None
            chunks.append(chunk)
            rem -= len(chunk)
        return b"".join(chunks)

    def _read_frame():
        hdr = _read_exact(4)
        if hdr is None:
            return None
        length = struct.unpack(">I", hdr)[0]
        if length > _MAX_FRAME_BYTES:
            raise ValueError(f"Frame exceeds {{_MAX_FRAME_BYTES}} byte limit")
        payload = _read_exact(length)
        if payload is None:
            return None
        return json.loads(payload.decode("utf-8"), parse_constant=_reject_nonfinite)

    def _write_frame(obj):
        raw = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(raw) > _MAX_FRAME_BYTES:
            raise ValueError(f"Frame length {{len(raw)}} exceeds {{_MAX_FRAME_BYTES}} byte limit")
        _ipc_out.write(struct.pack(">I", len(raw)))
        _ipc_out.write(raw)
        _ipc_out.flush()

    def _encode(val):
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            if not math.isfinite(val):
                raise ValueError("Non-finite float returned")
            return val
        if isinstance(val, (bytes, bytearray)):
            return {{"__bytes__": True, "b64": base64.b64encode(bytes(val)).decode("ascii")}}
        if np is not None and isinstance(val, np.ndarray):
            arr = np.ascontiguousarray(val)
            if arr.dtype.kind == "f" and not np.all(np.isfinite(arr)):
                raise ValueError("Non-finite ndarray returned")
            return {{
                "__ndarray__": True,
                "shape": list(arr.shape),
                "dtype": str(arr.dtype),
                "b64": base64.b64encode(arr.tobytes()).decode("ascii"),
            }}
        if np is not None and isinstance(val, (np.integer,)):
            return int(val)
        if np is not None and isinstance(val, (np.floating,)):
            fv = float(val)
            if not math.isfinite(fv):
                raise ValueError("Non-finite numpy float returned")
            return fv
        if np is not None and isinstance(val, (np.bool_,)):
            return bool(val)
        if isinstance(val, tuple):
            return {{"__tuple__": True, "items": [_encode(x) for x in val]}}
        if isinstance(val, list):
            return [_encode(x) for x in val]
        if isinstance(val, dict):
            return {{str(k): _encode(v) for k, v in val.items()}}
        raise TypeError(f"Unsupported IPC return type: {{type(val).__name__}}")

    def _make_oracle_proxy(oracle_name):
        def _oracle_fn(*oargs):
            _write_frame({{"type": "oracle_call", "oracle": oracle_name, "args": [_encode(a) for a in oargs]}})
            reply = _read_frame()
            if reply is None:
                raise RuntimeError("Host closed oracle channel")
            if reply.get("type") == "oracle_error":
                raise RuntimeError(reply.get("message", "Oracle budget exceeded"))
            return _decode(reply.get("payload"))
        return _oracle_fn

    def _decode(val):
        if isinstance(val, dict):
            if val.get("__bytes__") is True:
                return base64.b64decode(val["b64"])
            if val.get("__ndarray__") is True:
                if np is None:
                    raise ValueError("ndarray payload received in worker without numpy")
                dt = _ALLOWED_NDARRAY_DTYPES[val["dtype"]]
                raw = base64.b64decode(val["b64"])
                shape = tuple(int(x) for x in val["shape"])
                arr = np.frombuffer(raw, dtype=dt).reshape(shape).copy()
                return arr
            if val.get("__tuple__") is True:
                return tuple(_decode(x) for x in val["items"])
            if "__oracle__" in val:
                return _make_oracle_proxy(str(val["__oracle__"]))
            return {{k: _decode(v) for k, v in val.items()}}
        if isinstance(val, list):
            return [_decode(x) for x in val]
        return val

    _BLOCKED_ORIGIN_MODULES = (
        "ctypes", "_ctypes", "cffi", "_cffi_backend", "pathlib", "ntpath",
        "posixpath", "genericpath", "os", "nt", "posix", "sys", "subprocess",
        "io", "_io", "codecs", "importlib", "inspect", "operator", "warnings",
        "contextlib", "dataclasses", "unittest", "pytest", "pickle", "_pickle", "marshal",
        "tempfile", "shutil", "socket", "threading", "_thread", "multiprocessing",
        "gc", "timeit", "weakref", "mmap", "urllib", "http", "sqlite3", "winreg", "_winapi",
        "torch", "numpy.compat", "numpy.core._internal", "numpy._core._internal",
        "numpy.core._dtype_ctypes", "numpy._core._dtype_ctypes",
        "numpy._pyinstaller", "numpy._pytesttester", "numpy.lib._datasource",
        "numpy.lib.format", "numpy.lib.npyio",
        "numpy.ma.testutils", "scipy._lib", "scipy._distributor_init", "json.tool",
    )

    def _is_blocked_mod_name(mname):
        if not mname:
            return True
        mroot = mname.split(".")[0]
        if mroot not in _ALLOWED_ROOTS:
            return True
        if any(part.startswith("_") for part in mname.split(".")):
            return True
        if any(mname == sub or mname.startswith(sub + ".") for sub in _BLOCKED_SUBMODULES):
            return True
        return False

    def _is_blocked_value_origin(val):
        if isinstance(val, _BlockedRuntimeModule):
            return True
        vm = getattr(val, "__module__", None) or getattr(type(val), "__module__", None)
        if not vm or vm == "builtins":
            return False
        return any(vm == b or vm.startswith(b + ".") for b in _BLOCKED_ORIGIN_MODULES)

    _PROXY_RAW_MODULES = _weakref.WeakKeyDictionary()

    class _SafeModuleProxy:
        __slots__ = ("__weakref__",)

        def __init__(self, mod):
            _PROXY_RAW_MODULES[self] = mod

        def __getattr__(self, attr):
            if str(attr).startswith("_") or attr in _BLOCKED_MOD_ATTRS:
                raise PermissionError(f"Module attribute '{{attr}}' is blocked by sandbox policy")
            mod = _PROXY_RAW_MODULES[self]
            val = getattr(mod, attr)
            if isinstance(val, _types.ModuleType):
                mname = getattr(val, "__name__", "")
                if _is_blocked_mod_name(mname):
                    raise PermissionError(f"Submodule '{{mname}}' is blocked by sandbox policy")
                return _SafeModuleProxy(val)
            if _is_blocked_value_origin(val):
                raise PermissionError(f"Module member '{{attr}}' originates from blocked module")
            return val

        def __setattr__(self, attr, value):
            raise PermissionError("Cannot mutate module attributes in sandbox")

        def __delattr__(self, attr):
            raise PermissionError("Cannot delete module attributes in sandbox")

        def __dir__(self):
            mod = _PROXY_RAW_MODULES[self]
            return [
                k for k in dir(mod)
                if not k.startswith("_") and k not in _BLOCKED_MOD_ATTRS
            ]

        def __repr__(self):
            mod = _PROXY_RAW_MODULES[self]
            return f"<SafeModule {{getattr(mod, '__name__', '?')!r}}>"

    _C_INTERNAL_NUMPY_MODS = frozenset(
        {{
            "numpy.core._methods",
            "numpy._core._methods",
            "numpy.core._internal",
            "numpy._core._internal",
            "numpy.core._dtype",
            "numpy._core._dtype",
            "numpy.core._exceptions",
            "numpy._core._exceptions",
        }}
    )
    _C_INTERNAL_NUMPY_ATTRS = frozenset(
        {{
            "_all", "_amax", "_amin", "_any", "_clip", "_count_reduce_items",
            "_mean", "_prod", "_ptp", "_std", "_sum", "_var",
            "_usefields", "_array_descr", "_commastring",
            "_dtype_from_pep3118", "__dtype_from_pep3118",
            "_view_is_safe", "_getfield_is_safe",
            "_ufunc_doc_signature_formatter",
            "array_function_errmsg_formatter",
            "array_ufunc_errmsg_formatter",
            "_reconstruct", "_copy_fields", "_promote_fields",
            "_newnames", "_fix_names", "_makenames_list",
            "_add_trailing_padding",
            "_pep3118_native_map", "_pep3118_native_typechars",
            "_pep3118_standard_map", "_pep3118_standard_typechars",
            "_pep3118_unsupported_map", "DTypePromotionError",
            # numpy.core._dtype / numpy._core._dtype pure formatting helpers
            "__str__", "__repr__",
            "_aligned_offset", "_byte_order_str", "_construction_repr",
            "_datetime_metadata_str", "_is_packed", "_isunsized",
            "_kind_name", "_kind_to_stem", "_name_get",
            "_name_includes_bit_suffix", "_scalar_str", "_struct_dict_str",
            "_struct_list_str", "_struct_str", "_subarray_str", "_unpack_field",
            # numpy.core._exceptions / numpy._core._exceptions error formatters
            "UFuncTypeError", "_ArrayMemoryError",
            "_UFuncBinaryResolutionError", "_UFuncCastingError",
            "_UFuncInputCastingError", "_UFuncNoLoopError",
            "_UFuncOutputCastingError",
        }}
    )

    class _SafeNumpyInternalProxy:
        __slots__ = ("__weakref__",)

        def __init__(self, mod):
            _PROXY_RAW_MODULES[self] = mod

        def __getattr__(self, attr):
            if attr not in _C_INTERNAL_NUMPY_ATTRS:
                raise PermissionError(
                    f"Internal module attribute '{{attr}}' is blocked by sandbox policy"
                )
            return getattr(_PROXY_RAW_MODULES[self], attr)

        def __setattr__(self, attr, value):
            raise PermissionError("Cannot mutate module attributes in sandbox")

        def __delattr__(self, attr):
            raise PermissionError("Cannot delete module attributes in sandbox")

        def __dir__(self):
            return []

    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level != 0:
            raise ImportError("Relative imports are disallowed")
        mod_name = str(name)
        if (
            mod_name in _C_INTERNAL_NUMPY_MODS
            and isinstance(fromlist, list)
            and len(fromlist) == 0
        ):
            mod = _real_import(name, globals, locals, fromlist, 0)
            if isinstance(mod, _BlockedRuntimeModule):
                raise ImportError(f"Import of '{{name}}' is blocked by sandbox policy")
            return _SafeNumpyInternalProxy(mod)
        if _is_blocked_mod_name(mod_name):
            raise ImportError(f"Import of '{{name}}' is blocked by sandbox policy")
        if fromlist:
            for item in fromlist:
                item_s = str(item)
                if item_s == "*" or item_s.startswith("_") or item_s in _BLOCKED_MOD_ATTRS:
                    raise PermissionError(
                        f"Import member '{{mod_name}}.{{item_s}}' is blocked by sandbox policy"
                    )
                full_sub = f"{{mod_name}}.{{item_s}}"
                if any(full_sub == sub or full_sub.startswith(sub + ".") for sub in _BLOCKED_SUBMODULES):
                    raise PermissionError(
                        f"Import member '{{full_sub}}' is blocked by sandbox policy"
                    )
        mod = _real_import(name, globals, locals, fromlist, 0)
        if isinstance(mod, _BlockedRuntimeModule):
            raise ImportError(f"Import of '{{name}}' is blocked by sandbox policy")
        if isinstance(mod, _types.ModuleType):
            return _SafeModuleProxy(mod)
        return mod

    def _safe_print(*args, sep=" ", end="\\n", file=None, flush=False):
        target = _user_stdout
        text = sep.join(str(a) for a in args) + end
        if len(target.getvalue()) < 16384:
            target.write(text[:4096])

    _SAFE_BUILTIN_NAMES = (
        "__build_class__",
        "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes",
        "callable", "chr", "complex", "dict", "divmod", "enumerate", "filter",
        "float", "format", "frozenset", "hash", "hex", "int", "isinstance",
        "issubclass", "iter", "len", "list", "map", "max", "min", "next",
        "oct", "ord", "pow", "range", "repr", "reversed", "round", "set",
        "slice", "sorted", "str", "sum", "tuple", "zip",
        "staticmethod", "classmethod", "property", "super", "object",
        "Exception", "ValueError", "TypeError", "RuntimeError", "KeyError",
        "IndexError", "ZeroDivisionError", "ArithmeticError", "OverflowError",
        "StopIteration", "NotImplementedError", "AssertionError", "LookupError",
        "NameError", "AttributeError", "ImportError", "MemoryError", "RecursionError",
    )
    def _blocked_builtin(bname):
        def _raiser(*args, **kwargs):
            raise PermissionError(f"Builtin '{{bname}}' is blocked by sandbox policy")
        return _raiser

    _safe_builtins = {{k: _raw_builtins[k] for k in _SAFE_BUILTIN_NAMES if k in _raw_builtins}}
    _safe_builtins["__import__"] = _safe_import
    _safe_builtins["print"] = _safe_print
    for _b in (
        "open", "eval", "exec", "compile", "getattr", "setattr", "delattr",
        "hasattr", "globals", "locals", "vars", "dir", "type", "breakpoint",
        "input", "memoryview",
    ):
        _safe_builtins[_b] = _blocked_builtin(_b)

    init_msg = _read_frame()
    if not init_msg or init_msg.get("type") != "init":
        _write_frame({{"type": "error", "code": "INTERNAL_ERROR", "message": "Missing init frame"}})
        return

    _user_code = init_msg["code"]
    _t_compile_start = _time.monotonic()
    try:
        _compiled_user_code = compile(_user_code, "<submission>", "exec")
    except SyntaxError as exc:
        _write_frame({{"type": "error", "code": "SYNTAX_OR_AST_BAN", "message": f"SyntaxError: {{exc.msg}}"}})
        return
    _compile_s = max(0.0, _time.monotonic() - _t_compile_start)

    _BLOCKED_AUDIT_PREFIXES = (
        "os.", "subprocess.", "socket.", "urllib.", "http.", "ftplib.",
        "poplib.", "imaplib.", "smtplib.", "ssl.", "ctypes.", "_ctypes.",
        "cffi.", "winreg.", "webbrowser.", "pty.", "fcntl.", "signal.",
        "shutil.", "tempfile.", "pathlib.", "ntpath.", "posixpath.",
        "genericpath.", "sqlite3.", "multiprocessing.", "threading.",
        "concurrent.", "gc.", "timeit.", "marshal.", "pickle.", "importlib.",
        "mmap.", "_winapi.", "posix.", "nt.",
    )
    _BLOCKED_AUDIT_EVENTS = frozenset({{
        "open", "compile", "builtins.eval", "builtins.compile",
        "builtins.breakpoint", "builtins.input", "builtins.input/result",
        "eval", "sys._getframe", "sys._current_frames",
        "sys._current_exceptions", "sys.settrace", "sys.setprofile",
        "code.__new__", "function.__new__",
    }})

    def _openrsi_audit_hook(event, args):
        if event in _BLOCKED_AUDIT_EVENTS or event.startswith(_BLOCKED_AUDIT_PREFIXES):
            raise PermissionError(f"Audit blocked event: {{event}}")
        if event == "exec":
            if not (args and args[0] is _compiled_user_code):
                raise PermissionError("Audit blocked dynamic exec")
        if event == "import":
            mod_name = str(args[0]) if args else ""
            root = mod_name.split(".")[0]
            if root not in _ALLOWED_ROOTS or any(
                mod_name == sub or mod_name.startswith(sub + ".") for sub in _BLOCKED_SUBMODULES
            ):
                raise PermissionError(f"Audit blocked import: {{mod_name}}")

    sys.addaudithook(_openrsi_audit_hook)

    def _new_user_ns():
        ns = {{"__builtins__": _safe_builtins, "__name__": "__openrsi_submission__"}}
        exec(_compiled_user_code, ns)
        return ns

    _t_exec_start = _time.monotonic()
    try:
        _user_ns = _new_user_ns()
    except MemoryError as exc:
        _write_frame({{"type": "error", "code": "OOM", "message": f"MemoryError: {{exc}}"}})
        return
    except PermissionError as exc:
        _write_frame({{"type": "error", "code": "IMPORT_OR_AUDIT_VIOLATION", "message": str(exc)}})
        return
    except ImportError as exc:
        _write_frame({{"type": "error", "code": "IMPORT_OR_AUDIT_VIOLATION", "message": str(exc)}})
        return
    except Exception as exc:
        _write_frame({{"type": "error", "code": "INTERNAL_ERROR", "message": f"{{type(exc).__name__}}: {{exc}}"}})
        return
    _user_init_s = _compile_s + max(0.0, _time.monotonic() - _t_exec_start)

    _write_frame({{"type": "ready", "user_init_s": _user_init_s}})

    while True:
        msg = _read_frame()
        if msg is None or msg.get("type") == "shutdown":
            break
        if msg.get("type") != "call":
            continue
        fn_name = msg.get("fn", "")
        reset_ns = bool(msg.get("reset_ns", False))
        try:
            if reset_ns:
                _user_ns = _new_user_ns()
            fn = _user_ns.get(fn_name)
            if fn is None or not callable(fn):
                _write_frame({{"type": "error", "code": "SCHEMA_INVALID", "message": f"Missing callable '{{fn_name}}'"}})
                continue
            call_args = _decode(msg.get("args", []))
            res = fn(*call_args)
            try:
                encoded_res = _encode(res)
                _write_frame({{"type": "result", "payload": encoded_res}})
            except (ValueError, TypeError) as exc:
                msg_str = str(exc)
                err_code = (
                    "BUDGET_EXCEEDED"
                    if ("exceeds" in msg_str and "byte limit" in msg_str)
                    else "SCHEMA_INVALID"
                )
                _write_frame({{"type": "error", "code": err_code, "message": f"{{type(exc).__name__}}: {{msg_str}}"}})
                continue
        except MemoryError as exc:
            _write_frame({{"type": "error", "code": "OOM", "message": f"MemoryError: {{exc}}"}})
        except PermissionError as exc:
            _write_frame({{"type": "error", "code": "IMPORT_OR_AUDIT_VIOLATION", "message": str(exc)}})
        except ImportError as exc:
            _write_frame({{"type": "error", "code": "IMPORT_OR_AUDIT_VIOLATION", "message": str(exc)}})
        except Exception as exc:
            _write_frame({{"type": "error", "code": "INTERNAL_ERROR", "message": f"{{type(exc).__name__}}: {{exc}}"}})

_openrsi_worker_main()
"""


@dataclass
class SandboxExecStats:
    sandbox_tier: SandboxTier
    peak_rss_bytes: int
    runtime_ms: float


class SandboxProcess:
    """Managed sandboxed child process with watchdog thread."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        tier: SandboxTier,
        timeout_s: float,
        memory_mb: int,
    ) -> None:
        self.proc = proc
        self.tier = tier
        self.timeout_s = timeout_s
        self.memory_bytes = int(memory_mb) * 1024 * 1024
        self.start_time = time.monotonic()
        self._deadline_lock = threading.Lock()
        self._deadline: float | None = self.start_time + float(timeout_s)
        self.peak_rss_bytes = 0
        self.killed_reason: FailureCode | None = None
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._watchdog_loop, daemon=True)
        self._thread.start()

    def pause_timeout(self) -> None:
        with self._deadline_lock:
            self._deadline = None

    def start_timeout(self, timeout_s: float) -> None:
        with self._deadline_lock:
            self._deadline = time.monotonic() + max(0.05, float(timeout_s))

    def _watchdog_loop(self) -> None:
        while not self._stop_event.is_set():
            if self.proc.poll() is not None:
                break
            with self._deadline_lock:
                deadline = self._deadline
            if deadline is not None and time.monotonic() > deadline:
                self.killed_reason = "TIMEOUT"
                _kill_process_tree(self.proc)
                break
            if self.tier != "docker":
                rss = _get_process_rss_bytes(self.proc.pid)
                if rss > self.peak_rss_bytes:
                    self.peak_rss_bytes = rss
                if rss > self.memory_bytes:
                    self.killed_reason = "OOM"
                    _kill_process_tree(self.proc)
                    break
            self._stop_event.wait(0.015)

    def close(self) -> SandboxExecStats:
        self._stop_event.set()
        self._thread.join(timeout=1.0)
        try:
            if self.proc.poll() is None:
                self.proc.wait(timeout=2.0)
        except Exception:
            _kill_process_tree(self.proc)
        if self.proc.poll() is None:
            _kill_process_tree(self.proc)
        runtime_ms = (time.monotonic() - self.start_time) * 1000.0
        return SandboxExecStats(
            sandbox_tier=self.tier,
            peak_rss_bytes=self.peak_rss_bytes,
            runtime_ms=runtime_ms,
        )


def _apply_rlimit_data(mem_bytes: int) -> None:
    """Apply POSIX RLIMIT_DATA with a 256 MB floor (clamped to hard limit) for NumPy/SciPy."""
    if resource is None or not hasattr(resource, "RLIMIT_DATA"):
        return
    data_cap = max(int(mem_bytes), 256 * 1024 * 1024)
    _, hard_data = resource.getrlimit(resource.RLIMIT_DATA)
    if hard_data != resource.RLIM_INFINITY:
        data_cap = min(data_cap, hard_data)
    resource.setrlimit(resource.RLIMIT_DATA, (data_cap, data_cap))


def spawn_sandbox_process(
    tier: SandboxTier,
    timeout_s: float = 30.0,
    memory_mb: int = 512,
    docker_image: str = SANDBOX_IMAGE,
    *,
    preload_numpy: bool = True,
    preload_scipy: bool = True,
) -> SandboxProcess:
    """Spawn an isolated Python child process according to the active sandbox tier."""
    env = build_stripped_env()
    preexec_fn = None

    if tier == "docker":
        cmd = build_docker_command(docker_image)
    elif tier == "linux_unshare_seccomp":
        cmd = [
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--pid",
            "--fork",
            sys.executable,
            "-I",
            "-u",
            "-c",
            _LAUNCHER,
        ]
        if os.name == "posix" and resource is not None:
            mem_bytes = int(memory_mb) * 1024 * 1024
            cpu_limit = max(1, int(timeout_s) + 2)

            def _apply_limits() -> None:
                _apply_rlimit_data(mem_bytes)
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
                resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
                if hasattr(resource, "RLIMIT_NPROC"):
                    resource.setrlimit(resource.RLIMIT_NPROC, (16, 16))

            preexec_fn = _apply_limits
    else:
        cmd = [sys.executable, "-I", "-u", "-c", _LAUNCHER]
        if os.name == "posix" and resource is not None:
            mem_bytes = int(memory_mb) * 1024 * 1024
            cpu_limit = max(1, int(timeout_s) + 2)

            def _apply_posix_limits() -> None:
                _apply_rlimit_data(mem_bytes)
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
                resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

            preexec_fn = _apply_posix_limits

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        preexec_fn=preexec_fn,
    )
    bootstrap_bytes = build_worker_bootstrap(
        preload_numpy=preload_numpy,
        preload_scipy=preload_scipy,
    ).encode("utf-8")
    assert proc.stdin is not None
    import struct as _struct

    sp = SandboxProcess(proc=proc, tier=tier, timeout_s=timeout_s, memory_mb=memory_mb)
    try:
        proc.stdin.write(_struct.pack(">I", len(bootstrap_bytes)))
        proc.stdin.write(bootstrap_bytes)
        proc.stdin.flush()
    except (BrokenPipeError, OSError):
        pass

    return sp
