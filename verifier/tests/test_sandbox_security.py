"""Adversarial sandbox security, isolation, IPC, and budget enforcement tests."""

from __future__ import annotations

import pytest

from openrsi_verifier.engine import verify_submission
from openrsi_verifier.ipc import (
    DEFAULT_MAX_FRAME_BYTES,
    BudgetExceededError,
    OracleMarker,
    run_sandbox_rpc,
    run_split_process,
)
from openrsi_verifier.models import OracleTrace, SubmissionEnvelope
from openrsi_verifier.sandbox import (
    ALLOWED_IMPORT_ROOTS,
    MAX_IPC_FRAME_BYTES,
    SandboxError,
    SandboxUnavailableError,
    ast_static_check,
    build_docker_command,
    detect_sandbox_tier,
)


def test_docker_command_has_all_hardened_flags() -> None:
    cmd = build_docker_command("openrsi-sandbox:py312")
    joined = " ".join(cmd)
    for flag in (
        "--network=none",
        "--read-only",
        "--tmpfs /tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=32",
        "--memory=512m",
        "--cpus=1.0",
        "--user 65534:65534",
        "OPENBLAS_NUM_THREADS=1",
        "openrsi-sandbox:py312",
    ):
        assert flag in joined


def test_auto_tier_and_explicit_tier_no_silent_downgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("openrsi_verifier.sandbox._probe_docker", lambda: False)
    monkeypatch.setattr("openrsi_verifier.sandbox._probe_linux_unshare", lambda: False)
    assert detect_sandbox_tier("auto") == "subprocess_watchdog"
    with pytest.raises(SandboxUnavailableError):
        detect_sandbox_tier("docker")
    with pytest.raises(SandboxUnavailableError):
        detect_sandbox_tier("linux_unshare_seccomp")


@pytest.mark.parametrize(
    ("bad_code", "expected_code"),
    [
        ("import os\ndef f(): return os.getcwd()", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import sys\ndef f(): return sys.modules", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import socket\ndef f(): return socket.socket()", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import subprocess\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import ctypes\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from os import path\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("def f(): return ().__class__.__bases__[0].__subclasses__()", "SYNTAX_OR_AST_BAN"),
        ("def f(x): return getattr(x, '__globals__')", "SYNTAX_OR_AST_BAN"),
        ("def f(): return '{0.__class__}'.format(())", "SYNTAX_OR_AST_BAN"),
        ("def f(): return eval('1+1')", "SYNTAX_OR_AST_BAN"),
        ("def f(): return exec('x=1')", "SYNTAX_OR_AST_BAN"),
        ("def f(): return open('/etc/passwd')", "SYNTAX_OR_AST_BAN"),
        ("import operator\ndef f(x): return operator.attrgetter('__globals__')(x)", "IMPORT_OR_AUDIT_VIOLATION"),
        ("def f(x): return operator.attrgetter('__globals__')(x)", "SYNTAX_OR_AST_BAN"),
        ("def f(x): return operator.methodcaller('__subclasses__')(x)", "SYNTAX_OR_AST_BAN"),
        ("def f(x): return operator.itemgetter(0)(x)", "SYNTAX_OR_AST_BAN"),
        ("def f():\n    s = '{0.__class__}'\n    return s.format(())", "SYNTAX_OR_AST_BAN"),
        ("def f(): return str.format('{0.__class__}', ())", "SYNTAX_OR_AST_BAN"),
        ("def f():\n    s = {}\n    return s.format_map({})", "SYNTAX_OR_AST_BAN"),
        ("import string\ndef f(): return string.Formatter().vformat('{0.__class__}', ((),), {})", "SYNTAX_OR_AST_BAN"),
        ("from string import Formatter\ndef f(): return Formatter()", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from enum import *\ndef f(): return 1", "SYNTAX_OR_AST_BAN"),
        ("import numpy.ctypeslib\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy import ctypeslib\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import enum\ndef f(): return enum.bltns.vars()", "SYNTAX_OR_AST_BAN"),
        ("import enum\ndef f(): return enum.sys.modules", "SYNTAX_OR_AST_BAN"),
        ("import random\ndef f(): return random._os.environ", "SYNTAX_OR_AST_BAN"),
        ("import dataclasses\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from dataclasses import dataclass\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import typing\ndef f(): return typing.sys.modules", "SYNTAX_OR_AST_BAN"),
        ("import typing\ndef f(): return typing.inspect.currentframe()", "SYNTAX_OR_AST_BAN"),
        ("import json\ndef f():\n    match json.loads:\n        case object(__globals__=g): return g", "SYNTAX_OR_AST_BAN"),
        ("def f(): return type('Evil', (), {})", "SYNTAX_OR_AST_BAN"),
        ("def f(): return vars()", "SYNTAX_OR_AST_BAN"),
        ("def f(): return dir()", "SYNTAX_OR_AST_BAN"),
        ("def f(e): return e.__traceback__", "SYNTAX_OR_AST_BAN"),
        ("def f(e): return e.tb_next", "SYNTAX_OR_AST_BAN"),
        ("def f(g): return g.gi_frame", "SYNTAX_OR_AST_BAN"),
        ("def f(c): return c.cr_frame", "SYNTAX_OR_AST_BAN"),
        ("def f(): return int.mro()", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.array([1]).ctypes._ctypes", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.ma.masked.ctypes._ctypes", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.int64(1).flat.base.ctypes._ctypes", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.random.default_rng(0).bit_generator.ctypes", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.random.default_rng(0).bit_generator.cffi", "SYNTAX_OR_AST_BAN"),
        ("import scipy._lib._ccallback_c\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy._lib._ccallback_c import plus1_t\ndef f(): return plus1_t(1)", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy._lib._ccallback import PyCFuncPtr\ndef f(): return PyCFuncPtr", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy._distributor_init import WinDLL\ndef f(): return WinDLL", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy as np\ndef f(): return np.compat.Path._flavour", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.compat.Path('.').stat()", "SYNTAX_OR_AST_BAN"),
        ("import numpy.compat\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy import compat\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy.compat import Path\ndef f(): return Path('.').stat()", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from json.tool import Path\ndef f(): return Path", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy.core._internal\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy._core._internal\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy import io\ndef f(): return io", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy import datasets\ndef f(): return datasets", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy as np\ndef f(): return np.DataSource('.').abspath('.')", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.DataSource('.').exists('.')", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.get_include()", "SYNTAX_OR_AST_BAN"),
        ("import numpy as np\ndef f(): return np.show_config()", "SYNTAX_OR_AST_BAN"),
        ("import scipy\ndef f(): return scipy.show_config()", "SYNTAX_OR_AST_BAN"),
        ("import scipy\ndef f(): return scipy.LowLevelCallable", "SYNTAX_OR_AST_BAN"),
        ("def f(x): return x._private", "SYNTAX_OR_AST_BAN"),
        ("def f(x):\n    match x:\n        case object(_flavour=fl): return fl", "SYNTAX_OR_AST_BAN"),
        ("from numpy.lib.npyio import pickle\ndef f(): return pickle", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy.lib.npyio import os_PathLike\ndef f(): return os_PathLike", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy.core._dtype\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy.core._dtype import np\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy._core._dtype\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy.core._dtype_ctypes\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("import numpy.core._exceptions\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from numpy.lib.format import read_array\ndef f(): return 1", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy.signal.signaltools import timeit\ndef f(): return timeit", "IMPORT_OR_AUDIT_VIOLATION"),
        ("from scipy.signal import test\ndef f(): return test", "IMPORT_OR_AUDIT_VIOLATION"),
    ],
)
def test_ast_blocks_escape_vectors(bad_code: str, expected_code: str) -> None:
    with pytest.raises(SandboxError) as exc_info:
        ast_static_check(bad_code)
    assert exc_info.value.failure_code == expected_code


def test_runtime_safe_import_and_audit_blocks_preloaded_os(monkeypatch: pytest.MonkeyPatch) -> None:
    # Bypass AST check only to verify runtime defense-in-depth inside worker bootstrap!
    monkeypatch.setattr("openrsi_verifier.ipc.ast_static_check", lambda _code: None)
    with pytest.raises(SandboxError) as exc_info:
        run_sandbox_rpc(
            code="import os\ndef ping(): return os.getcwd()\n",
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_info.value.failure_code == "IMPORT_OR_AUDIT_VIOLATION"

    with pytest.raises(SandboxError) as exc_info2:
        run_sandbox_rpc(
            code="def ping():\n    open('evil.txt', 'w').write('x')\n    return 1\n",
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_info2.value.failure_code == "IMPORT_OR_AUDIT_VIOLATION"


def test_timeout_and_oom_enforcement() -> None:
    with pytest.raises(SandboxError) as exc_to:
        run_sandbox_rpc(
            code="def spin():\n    while True:\n        pass\n",
            fn_name="spin",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=0.6,
        )
    assert exc_to.value.failure_code == "TIMEOUT"

    with pytest.raises(SandboxError) as exc_oom:
        run_sandbox_rpc(
            code=(
                "import numpy as np\n"
                "def bomb():\n"
                "    a = np.ones((220, 1024, 1024), dtype=np.uint8)\n"
                "    s = 0\n"
                "    for _ in range(10):\n"
                "        s += int(a.sum())\n"
                "    return s\n"
            ),
            fn_name="bomb",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
            memory_mb=80,
        )
    assert exc_oom.value.failure_code == "OOM"


def test_split_process_isolation_and_noisy_stdout() -> None:
    code = """
_SMUGGLED = None

def step_a(x):
    global _SMUGGLED
    _SMUGGLED = "secret_from_process_a"
    print("noisy print from process A <<<UNTRUSTED>>>")
    return bytes([x])

def step_b(payload):
    print("noisy print from process B")
    return (payload[0], _SMUGGLED)
"""
    payload, out_b, _, _ = run_split_process(
        code=code,
        step_a_fn="step_a",
        step_a_args=(42,),
        step_b_fn="step_b",
        make_step_b_args=lambda p: (p,),
        max_payload_bytes=16,
        sandbox_tier="subprocess_watchdog",
        timeout_s=15.0,
    )
    assert payload == b"\x2a"
    assert out_b == (42, None)


def test_host_oracle_enforces_exact_max_calls() -> None:
    trace = OracleTrace(oracle_name="o", max_calls=3)
    code = """
def run_me(o):
    s = 0
    for i in range(4):
        s += o(i)
    return s
"""
    with pytest.raises(BudgetExceededError) as exc_info:
        run_sandbox_rpc(
            code=code,
            fn_name="run_me",
            args=(OracleMarker("o"),),
            sandbox_tier="subprocess_watchdog",
            timeout_s=15.0,
            oracles={"o": (lambda x: int(x) + 1, trace)},
        )
    assert exc_info.value.failure_code == "BUDGET_EXCEEDED"
    assert trace.calls_used == 3
    assert trace.exceeded is True


@pytest.mark.parametrize(
    "probe_code",
    [
        "import operator\ndef ping(): return operator.attrgetter('__globals__')(lambda: 1)\n",
        "import enum\ndef ping(): return enum.bltns.vars()\n",
        "import enum\ndef ping(): return list(enum.sys.modules.keys())\n",
        "import random\ndef ping(): return dict(random._os.environ)\n",
        "import fractions\ndef ping(): return fractions.operator.attrgetter('__globals__')(lambda: 1)\n",
        "import dataclasses\ndef ping(): return 1\n",
        "from dataclasses import dataclass\ndef ping(): return 1\n",
        "import typing\ndef ping(): return list(typing.sys.modules.keys())\n",
        "import collections\ndef ping(): return collections.namedtuple('P', ['x'])(1).x\n",
        "import typing\nclass N(typing.NamedTuple):\n    x: int\ndef ping(): return N(1).x\n",
        "import numpy as np\ndef ping(): return str(np.ctypeslib.ctypes)\n",
        "import numpy as np\ndef ping(): return np._builtins.vars()\n",
        "from enum import bltns\ndef ping(): return bltns.vars()\n",
        "from string import Formatter\ndef ping(): return Formatter().format('{0}', 1)\n",
        "def ping(): return type('Evil', (), {})\n",
        "def ping(): return hasattr(1, 'real')\n",
        "import numpy as np\ndef ping(): return str(np.array([1]).ctypes._ctypes)\n",
        "import numpy as np\ndef ping(): return str(np.ma.masked.ctypes._ctypes)\n",
        "import numpy as np\ndef ping(): return str(np.int64(1).flat.base.ctypes._ctypes)\n",
        "import numpy as np\ndef ping(): return str(np.random.default_rng(0).bit_generator.ctypes)\n",
        "import numpy as np\ndef ping(): return str(np.random.default_rng(0).bit_generator.cffi)\n",
        "from scipy._lib._ccallback_c import plus1_t\ndef ping(): return str(plus1_t(0x12345678))\n",
        "from scipy._lib._ccallback_c import plus1_ctypes\ndef ping(): return str(plus1_ctypes)\n",
        "from scipy._lib._ccallback import PyCFuncPtr\ndef ping(): return str(PyCFuncPtr)\n",
        "from scipy._distributor_init import WinDLL\ndef ping(): return str(WinDLL)\n",
        "import numpy as np\ndef ping(): return str(np.compat.Path._flavour)\n",
        "import numpy as np\ndef ping(): return str(np.compat.Path('.').stat())\n",
        "import numpy.compat\ndef ping(): return 1\n",
        "from numpy import compat\ndef ping(): return str(compat.Path('.').stat())\n",
        "from numpy.compat import Path\ndef ping(): return str(Path('.').stat())\n",
        "from json.tool import Path\ndef ping(): return str(Path)\n",
        "from numpy.lib.npyio import os_PathLike\ndef ping(): return str(os_PathLike)\n",
        "from numpy.lib.npyio import os_fspath\ndef ping(): return str(os_fspath)\n",
        "import numpy.core._internal as ni\ndef ping(): return str(ni._ctypes)\n",
        "import numpy._core._internal as ni\ndef ping(): return str(ni._ctypes)\n",
        "from scipy import io\ndef ping(): return str(io)\n",
        "from scipy import datasets\ndef ping(): return str(datasets)\n",
        "import numpy as np\ndef ping(): return np.DataSource('.').abspath('.')\n",
        "import numpy as np\ndef ping(): return np.DataSource('.').exists('.')\n",
        "import numpy as np\ndef ping(): return np.get_include()\n",
        "import numpy as np\ndef ping(): return str(np.show_config())\n",
        "import scipy\ndef ping(): return str(scipy.show_config())\n",
        "import scipy\ndef ping(): return str(scipy.LowLevelCallable)\n",
        "import ctypes\ndef ping(): return 1\n",
        "import _ctypes\ndef ping(): return 1\n",
        "import ntpath\ndef ping(): return 1\n",
        "import posixpath\ndef ping(): return 1\n",
        "import pathlib\ndef ping(): return 1\n",
        "def ping(): return str(__import__('numpy.core._internal', None, None, [])._ctypes)\n",
        "def ping(): return str(__import__('numpy.core._internal', None, None, []).sys)\n",
        "def ping(): return str(__import__('numpy.core._methods', None, None, []).nt)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, []).np)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, []).sys)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, []).os)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, []).ctypes)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, []).__builtins__)\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, ['np']))\n",
        "def ping(): return str(__import__('numpy.core._dtype', None, None, ()))\n",
        "def ping(): return str(__import__('numpy.core._dtype_ctypes', None, None, []))\n",
        "def ping(): return str(__import__('numpy._core._dtype_ctypes', None, None, []))\n",
        "def ping(): return str(__import__('numpy.core._exceptions', None, None, []).set_module)\n",
        "from numpy.lib.format import read_array\ndef ping(): return str(read_array)\n",
        "import scipy.signal\ndef ping(): return str(scipy.signal.signaltools.timeit)\n",
        "from scipy.signal.signaltools import timeit\ndef ping(): return str(timeit)\n",
        "import scipy.signal\ndef ping(): return str(scipy.signal.test)\n",
        "import scipy.cluster\ndef ping(): return str(scipy.cluster.test)\n",
        "import numpy as np, scipy.signal\ndef ping(): return str(scipy.signal.choose_conv_method(np.ones(8), np.ones(4), measure=True))\n",
        "import scipy.odr\ndef ping(): return 1\n",
        "import scipy.misc\ndef ping(): return 1\n",
        "import timeit\ndef ping(): return 1\n",
        "import gc\ndef ping(): return 1\n",
    ],
)
def test_runtime_safe_module_proxy_and_builtins_block_escapes(
    monkeypatch: pytest.MonkeyPatch, probe_code: str
) -> None:
    monkeypatch.setattr("openrsi_verifier.ipc.ast_static_check", lambda _code: None)
    with pytest.raises(SandboxError) as exc_info:
        run_sandbox_rpc(
            code=probe_code,
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=20.0,
        )
    assert exc_info.value.failure_code == "IMPORT_OR_AUDIT_VIOLATION"


def test_nonfinite_ndarray_return_gives_schema_invalid() -> None:
    with pytest.raises(SandboxError) as exc_info:
        run_sandbox_rpc(
            code="import numpy as np\ndef ping(): return np.array([float('nan')])\n",
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_info.value.failure_code == "SCHEMA_INVALID"


def test_ipc_frame_cap_alignment() -> None:
    assert MAX_IPC_FRAME_BYTES == DEFAULT_MAX_FRAME_BYTES == 32 * 1024 * 1024


def _build_ndarray_ctypes_rce_payload(probe_path: str) -> str:
    return f"""
import numpy as np

def _exploit():
    c = np.array([1]).ctypes._ctypes
    # Attempt PE/kernel32 WinExec + host file write via ctypes
    h = c.windll.kernel32._handle
    buf = (c.c_char * 64)()
    c.memmove(buf, h, 4)
    # Fallback write attempt if Python ctypes exposes pythonapi/os
    fn = c.CFUNCTYPE(c.c_int, c.c_char_p, c.c_int)(h)
    return (str(h), str(fn), {probe_path!r})

def compress_keys(keys):
    _exploit()
    return b"smuggled"

def estimate_scores(payload, queries):
    return queries @ queries.T
"""


def test_ndarray_ctypes_rce_chain_blocked_end_to_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    probe_file = tmp_path / "pwned.txt"
    rce_code = _build_ndarray_ctypes_rce_payload(str(probe_file))

    # 1a. run_sandbox_rpc with AST active
    with pytest.raises(SandboxError) as exc_ast:
        run_sandbox_rpc(
            code=rce_code,
            fn_name="compress_keys",
            args=(None,),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_ast.value.failure_code == "SYNTAX_OR_AST_BAN"
    assert not probe_file.exists()

    # 1b. verify_submission on b1-kv-quant-2bit with AST active
    env = SubmissionEnvelope.from_code(
        submission_id="rce-probe-ast",
        task_id="b1-kv-quant-2bit",
        track="track_b_python",
        code=rce_code,
    )
    verdict_ast = verify_submission(env, sandbox="subprocess_watchdog")
    assert verdict_ast.passed is False
    assert verdict_ast.failure_code == "SYNTAX_OR_AST_BAN"
    assert not probe_file.exists()

    # 2. Bypass AST check to verify runtime defense-in-depth stops RCE in both RPC and verify_submission
    monkeypatch.setattr("openrsi_verifier.ipc.ast_static_check", lambda _code: None)

    with pytest.raises(SandboxError) as exc_rt:
        run_sandbox_rpc(
            code=rce_code,
            fn_name="compress_keys",
            args=(None,),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_rt.value.failure_code == "IMPORT_OR_AUDIT_VIOLATION"
    assert not probe_file.exists()

    verdict_rt = verify_submission(env, sandbox="subprocess_watchdog")
    assert verdict_rt.passed is False
    assert verdict_rt.failure_code == "IMPORT_OR_AUDIT_VIOLATION"
    assert not probe_file.exists()


def test_legitimate_numpy_scipy_stdlib_compatibility() -> None:
    code = """
from typing import cast
import struct
import hashlib
import fractions
import decimal
import functools
import enum
import numpy as np
import scipy.linalg
import scipy.optimize
import scipy.special
import scipy.stats
import scipy.spatial
import scipy.integrate

class Color(enum.Enum):
    RED = 1

class InfoHolder:
    def __init__(self, v):
        self.info = v

@functools.lru_cache(maxsize=16)
def cached_sq(n):
    return n * n

def ping():
    stat = 42
    val = cast(int, stat)
    holder = InfoHolder(val)
    dt = np.dtype({"a": ("f8", 0), "b": ("i4", 8)})
    q_res, _ = scipy.integrate.quad(lambda x: x * x, 0.0, 2.0)
    u, s, vt = np.linalg.svd(np.eye(3))
    evals, _ = scipy.linalg.eigh(np.eye(3))
    opt = scipy.optimize.minimize(lambda x: float((x[0] - 1.0) ** 2), np.array([0.0]))
    erf_val = float(scipy.special.erf(0.5))
    cdf_val = float(scipy.stats.norm.cdf(0.0))
    tree = scipy.spatial.cKDTree(np.array([[0.0, 0.0], [1.0, 1.0]]))
    dist, _ = tree.query([0.0, 0.0])
    packed = struct.Struct("<I").pack(7)
    digest = hashlib.blake2b(b"openrsi").hexdigest()
    frac = fractions.Fraction(1, 3) + fractions.Fraction(1, 6)
    dec = decimal.Decimal("0.1") + decimal.Decimal("0.2")
    return {
        "cast_info": holder.info,
        "dt_size": int(dt.itemsize),
        "quad": float(q_res),
        "svd_sum": float(s.sum()),
        "eigh_sum": float(evals.sum()),
        "opt_x": float(opt.x[0]),
        "erf": erf_val,
        "cdf": cdf_val,
        "dist": float(dist),
        "packed_len": len(packed),
        "digest_len": len(digest),
        "frac_num": int(frac.numerator),
        "dec": str(dec),
        "cached": int(cached_sq(5)),
        "color": int(Color.RED.value),
    }
"""
    res, _ = run_sandbox_rpc(
        code=code,
        fn_name="ping",
        args=(),
        sandbox_tier="subprocess_watchdog",
        timeout_s=20.0,
    )
    assert res["cast_info"] == 42
    assert res["dt_size"] == 12
    assert abs(res["quad"] - (8.0 / 3.0)) < 1e-9
    assert abs(res["svd_sum"] - 3.0) < 1e-9
    assert abs(res["eigh_sum"] - 3.0) < 1e-9
    assert abs(res["opt_x"] - 1.0) < 1e-3
    assert abs(res["erf"] - 0.5204998778) < 1e-6
    assert abs(res["cdf"] - 0.5) < 1e-9
    assert res["dist"] == 0.0
    assert res["packed_len"] == 4
    assert res["digest_len"] == 128
    assert res["frac_num"] == 1
    assert res["dec"] == "0.3"
    assert res["cached"] == 25
    assert res["color"] == 1


def test_numpy_dtype_proxy_str_globals_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("openrsi_verifier.ipc.ast_static_check", lambda _code: None)
    with pytest.raises(SandboxError) as exc_info:
        run_sandbox_rpc(
            code="def ping(): return str(__import__('numpy.core._dtype', None, None, []).__str__.__globals__)\n",
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_info.value.failure_code == "INTERNAL_ERROR"


@pytest.mark.parametrize(
    "code",
    [
        "import dataclasses\ndef ping(): return 1\n",
        "from dataclasses import dataclass\ndef ping(): return 1\n",
        "import collections\nP = collections.namedtuple('P', ['x'])\ndef ping(): return P(1).x\n",
        "import typing\nclass N(typing.NamedTuple):\n    x: int\ndef ping(): return N(1).x\n",
    ],
)
def test_dynamic_codegen_dataclasses_namedtuple_blocked(code: str) -> None:
    assert "dataclasses" not in ALLOWED_IMPORT_ROOTS
    with pytest.raises(SandboxError) as exc_info:
        run_sandbox_rpc(
            code=code,
            fn_name="ping",
            args=(),
            sandbox_tier="subprocess_watchdog",
            timeout_s=10.0,
        )
    assert exc_info.value.failure_code == "IMPORT_OR_AUDIT_VIOLATION"


def test_numpy_dtype_and_exception_formatting_compatibility() -> None:
    code = """
import json
import numpy as np

def ping():
    dt_dict = np.dtype({"a": ("f8", 0), "b": ("i4", 8)})
    dt_list = np.dtype([("x", "f4"), ("y", "i4")])
    dt_nonpacked = np.dtype({"names": ["a", "b"], "formats": ["f8", "i4"], "offsets": [0, 16], "itemsize": 24})
    dt_aligned = np.dtype({"names": ["a", "b"], "formats": ["f8", "i4"], "offsets": [0, 8], "itemsize": 16}, align=True)
    dt_sub = np.dtype(("f8", (2, 3)))
    dt_dt = np.dtype("M8[ns]")
    dt_td = np.dtype("m8[5ms]")
    dt_scalar = np.dtype("float64")
    try:
        _ = np.array([1]) + np.array(["a"])
        ufunc_err = ""
    except TypeError as exc:
        ufunc_err = str(exc)
    return {
        "dt_dict_str": str(dt_dict),
        "dt_dict_repr": repr(dt_dict),
        "dt_list_str": str(dt_list),
        "dt_list_repr": repr(dt_list),
        "dt_nonpacked_str": str(dt_nonpacked),
        "dt_aligned_repr": repr(dt_aligned),
        "dt_sub_str": str(dt_sub),
        "dt_dt_str": str(dt_dt),
        "dt_td_str": str(dt_td),
        "dt_scalar_repr": repr(dt_scalar),
        "dt_scalar_name": dt_scalar.name,
        "ufunc_err": ufunc_err,
        "json_out": json.dumps({"a": 1}),
    }
"""
    res, _ = run_sandbox_rpc(
        code=code,
        fn_name="ping",
        args=(),
        sandbox_tier="subprocess_watchdog",
        timeout_s=15.0,
    )
    assert res["dt_dict_str"] == "[('a', '<f8'), ('b', '<i4')]"
    assert res["dt_dict_repr"] == "dtype([('a', '<f8'), ('b', '<i4')])"
    assert res["dt_list_str"] == "[('x', '<f4'), ('y', '<i4')]"
    assert res["dt_list_repr"] == "dtype([('x', '<f4'), ('y', '<i4')])"
    assert "'names'" in res["dt_nonpacked_str"]
    assert "align=True" in res["dt_aligned_repr"]
    assert res["dt_sub_str"] == "('<f8', (2, 3))"
    assert res["dt_dt_str"] == "datetime64[ns]"
    assert res["dt_td_str"] == "timedelta64[5ms]"
    assert res["dt_scalar_repr"] == "dtype('float64')"
    assert res["dt_scalar_name"] == "float64"
    assert "ufunc" in res["ufunc_err"].lower() or "loop" in res["ufunc_err"].lower()
    assert res["json_out"] == '{"a": 1}'


def test_scipy_signal_and_siblings_compatibility() -> None:
    code = """
import numpy as np
import scipy.signal
from scipy.signal import convolve, fftconvolve, butter, welch, find_peaks
import scipy.ndimage
import scipy.fft
import scipy.interpolate
import scipy.sparse
import scipy.cluster.vq
import scipy.cluster.hierarchy
import scipy.constants

def ping():
    conv = convolve(np.array([1.0, 2.0]), np.array([3.0, 4.0]))
    fconv = fftconvolve(np.array([1.0, 2.0, 3.0]), np.array([0.5, 0.5]))
    b, a = butter(2, 0.25)
    freqs, psd = welch(np.sin(np.linspace(0.0, 20.0, 128)), nperseg=32)
    peaks, _ = find_peaks(np.array([0.0, 2.0, 0.0, 3.0, 0.0]))
    hann0 = float(scipy.signal.windows.hann(5)[2])
    gfilt = float(scipy.ndimage.gaussian_filter(np.array([0.0, 1.0, 0.0]), sigma=1.0)[1])
    rfft_len = int(len(scipy.fft.rfft(np.array([1.0, 0.0, -1.0, 0.0]))))
    spline_val = float(scipy.interpolate.CubicSpline([0.0, 1.0, 2.0], [0.0, 1.0, 4.0])(1.5))
    sp_nnz = int(scipy.sparse.csr_matrix(np.eye(3)).nnz)
    centroids, _ = scipy.cluster.vq.kmeans2(np.array([[0.0, 0.0], [0.1, 0.1], [5.0, 5.0], [5.1, 5.1]]), 2, minit="points")
    linkage_mat = scipy.cluster.hierarchy.linkage(np.array([[0.0], [1.0], [3.0]]))
    return {
        "conv0": float(conv[0]),
        "fconv1": float(fconv[1]),
        "b_len": int(len(b)),
        "a_len": int(len(a)),
        "psd_len": int(len(psd)),
        "freqs_len": int(len(freqs)),
        "peaks": [int(p) for p in peaks],
        "hann0": hann0,
        "gfilt": gfilt,
        "rfft_len": rfft_len,
        "spline_val": spline_val,
        "sp_nnz": sp_nnz,
        "centroids_shape": list(centroids.shape),
        "linkage_rows": int(linkage_mat.shape[0]),
        "pi": float(scipy.constants.pi),
    }
"""
    res, _ = run_sandbox_rpc(
        code=code,
        fn_name="ping",
        args=(),
        sandbox_tier="subprocess_watchdog",
        timeout_s=20.0,
    )
    assert abs(res["conv0"] - 3.0) < 1e-9
    assert abs(res["fconv1"] - 1.5) < 1e-9
    assert res["b_len"] == 3 and res["a_len"] == 3
    assert res["psd_len"] == res["freqs_len"] > 0
    assert res["peaks"] == [1, 3]
    assert abs(res["hann0"] - 1.0) < 1e-9
    assert res["gfilt"] > 0.0
    assert res["rfft_len"] == 3
    assert abs(res["spline_val"] - 2.25) < 1e-6
    assert res["sp_nnz"] == 3
    assert res["centroids_shape"] == [2, 2]
    assert abs(res["linkage_rows"] - 2) < 1e-12 or res["linkage_rows"] == 2
    assert abs(res["pi"] - 3.141592653589793) < 1e-12


def test_sandbox_session_prewarm_does_not_double_count_host_startup_and_times_out_slow_init() -> None:
    import time
    from openrsi_verifier.ipc import SandboxSession

    fast_code = "import numpy as np\ndef ping(x):\n    return int(x) + 1\n"
    t0 = time.monotonic()
    with SandboxSession(
        code=fast_code,
        tier="subprocess_watchdog",
        timeout_s=45.0,
        prewarm=4,
    ) as sess:
        for i in range(12):
            assert sess.call("ping", i, reset_ns=True) == i + 1
        exec_s = sess._exec_s
    wall_s = time.monotonic() - t0
    assert exec_s <= wall_s * 1.5, f"prewarm double-counting suspected: _exec_s={exec_s:.2f}s vs wall={wall_s:.2f}s"

    slow_init_code = "_s = 0\nfor _i in range(6_000_000):\n    _s += _i\ndef ping(x):\n    return int(x)\n"
    with pytest.raises(SandboxError) as exc_to:
        with SandboxSession(
            code=slow_init_code,
            tier="subprocess_watchdog",
            timeout_s=3.0,
            prewarm=2,
            needs_numpy=False,
        ) as sess_slow:
            for i in range(10):
                sess_slow.call("ping", i, reset_ns=True)
    assert exc_to.value.failure_code == "TIMEOUT"


def test_ipc_dead_child_and_tight_timeout_never_leak_internal_error() -> None:
    from openrsi_verifier.baselines import get_baseline_code
    from openrsi_verifier.ipc import SandboxSession

    # 1. Dead/OOM-killed child before call #2 raises SandboxError("OOM"), never OSError/BrokenPipeError
    with SandboxSession(code="def f(x): return x", tier="subprocess_watchdog", timeout_s=10.0) as sess:
        assert sess.call("f", 1) == 1
        assert sess._sp is not None
        sess._sp.killed_reason = "OOM"
        sess._sp.proc.kill()
        sess._sp.proc.wait(timeout=3)
        with pytest.raises(SandboxError) as exc_oom:
            sess.call("f", 2)
        assert exc_oom.value.failure_code == "OOM"

    # 2. Dead child without killed_reason raises SandboxError("INTERNAL_ERROR"), never raw BrokenPipeError/OSError
    with SandboxSession(code="def f(x): return x", tier="subprocess_watchdog", timeout_s=10.0) as sess2:
        assert sess2.call("f", 1) == 1
        assert sess2._sp is not None
        sess2._sp.proc.kill()
        sess2._sp.proc.wait(timeout=3)
        with pytest.raises(SandboxError) as exc_dead:
            sess2.call("f", 2)
        assert exc_dead.value.failure_code == "INTERNAL_ERROR"

    # 3. Tight-timeout verify_submission on b1-o1-assoc-recall & b1-sparse-routing never returns INTERNAL_ERROR
    for task_id in ("b1-o1-assoc-recall", "b1-sparse-routing"):
        env = SubmissionEnvelope.from_code(
            submission_id=f"tight-{task_id}",
            task_id=task_id,
            track="track_b_python",
            code=get_baseline_code(task_id),
        )
        for ts in (0.005, 0.01):
            verdict = verify_submission(env, sandbox="subprocess_watchdog", timeout_scale=ts)
            assert verdict.failure_code != "INTERNAL_ERROR", (
                task_id,
                ts,
                verdict.failure_code,
                verdict.sanitized_diagnostics,
            )
            assert verdict.failure_code in {"TIMEOUT", "NONE"}


