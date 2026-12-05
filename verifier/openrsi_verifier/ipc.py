"""Length-prefixed binary/JSON IPC protocol, split-process isolation, and host-owned oracles."""

from __future__ import annotations

import base64
import json
import math
import struct
import threading
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, BinaryIO, Callable

import numpy as np

from openrsi_verifier.models import FailureCode, OracleTrace, SandboxTier
from openrsi_verifier.sandbox import (
    MAX_IPC_FRAME_BYTES,
    SandboxError,
    SandboxExecStats,
    SandboxProcess,
    ast_static_check,
    detect_heavy_imports,
    spawn_sandbox_process,
)

DEFAULT_MAX_FRAME_BYTES = MAX_IPC_FRAME_BYTES

_ALLOWED_NDARRAY_DTYPES: dict[str, np.dtype[Any]] = {
    "float16": np.dtype("float16"),
    "float32": np.dtype("float32"),
    "float64": np.dtype("float64"),
    "int32": np.dtype("int32"),
    "int64": np.dtype("int64"),
    "uint8": np.dtype("uint8"),
    "bool": np.dtype("bool"),
}


class BudgetExceededError(SandboxError):
    """Raised when payload size or oracle call budget is exceeded."""

    def __init__(self, message: str) -> None:
        super().__init__("BUDGET_EXCEEDED", message)


class OracleMarker:
    """Placeholder in RPC args replaced by a host-backed callable proxy in the child."""

    def __init__(self, name: str) -> None:
        self.name = name


def _reject_nonfinite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def encode_value(obj: Any) -> Any:
    """Encode Python/NumPy objects into strict finite JSON-serializable wire dicts."""
    if isinstance(obj, OracleMarker):
        return {"__oracle__": obj.name}
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("Cannot encode non-finite float")
        return obj
    if isinstance(obj, (bytes, bytearray)):
        return {"__bytes__": True, "b64": base64.b64encode(bytes(obj)).decode("ascii")}
    if isinstance(obj, np.ndarray):
        arr = np.ascontiguousarray(obj)
        dtype_name = str(arr.dtype)
        if dtype_name not in _ALLOWED_NDARRAY_DTYPES:
            raise ValueError(f"Unsupported ndarray dtype: {dtype_name}")
        if arr.dtype.kind == "f" and not np.all(np.isfinite(arr)):
            raise ValueError("Cannot encode non-finite ndarray")
        return {
            "__ndarray__": True,
            "shape": list(arr.shape),
            "dtype": dtype_name,
            "b64": base64.b64encode(arr.tobytes()).decode("ascii"),
        }
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        fv = float(obj)
        if not math.isfinite(fv):
            raise ValueError("Cannot encode non-finite numpy float")
        return fv
    if isinstance(obj, np.bool_):
        return bool(obj)
    if isinstance(obj, tuple):
        return {"__tuple__": True, "items": [encode_value(x) for x in obj]}
    if isinstance(obj, list):
        return [encode_value(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): encode_value(v) for k, v in obj.items()}
    raise TypeError(f"Unsupported IPC type: {type(obj).__name__}")


def decode_value(obj: Any, check_finite: bool = True) -> Any:
    """Decode wire representation and validate ndarray byte counts & finiteness."""
    if isinstance(obj, dict):
        if obj.get("__bytes__") is True:
            b64 = obj.get("b64")
            if not isinstance(b64, str):
                raise ValueError("Invalid __bytes__ frame")
            return base64.b64decode(b64, validate=True)
        if obj.get("__ndarray__") is True:
            dtype_str = obj.get("dtype")
            if dtype_str not in _ALLOWED_NDARRAY_DTYPES:
                raise ValueError(f"Disallowed ndarray dtype: {dtype_str!r}")
            dt = _ALLOWED_NDARRAY_DTYPES[dtype_str]
            shape_raw = obj.get("shape")
            if not isinstance(shape_raw, list) or any(
                isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in shape_raw
            ):
                raise ValueError("Invalid ndarray shape")
            shape = tuple(shape_raw)
            b64 = obj.get("b64")
            if not isinstance(b64, str):
                raise ValueError("Invalid ndarray b64")
            raw = base64.b64decode(b64, validate=True)
            expected_elems = 1
            for dim in shape:
                expected_elems *= dim
            if len(raw) != expected_elems * dt.itemsize:
                raise ValueError(
                    f"Ndarray byte length mismatch: expected {expected_elems * dt.itemsize}, got {len(raw)}"
                )
            arr = np.frombuffer(raw, dtype=dt).reshape(shape).copy()
            if check_finite and arr.dtype.kind == "f" and not np.all(np.isfinite(arr)):
                raise ValueError("Untrusted ndarray contains NaN/Inf")
            return arr
        if obj.get("__tuple__") is True:
            items = obj.get("items")
            if not isinstance(items, list):
                raise ValueError("Invalid __tuple__ frame")
            return tuple(decode_value(x, check_finite=check_finite) for x in items)
        return {k: decode_value(v, check_finite=check_finite) for k, v in obj.items()}
    if isinstance(obj, list):
        return [decode_value(x, check_finite=check_finite) for x in obj]
    if isinstance(obj, float) and check_finite and not math.isfinite(obj):
        raise ValueError("Untrusted float is non-finite")
    return obj


def pack_frame(obj: dict[str, Any]) -> bytes:
    """Serialize a dict into a 4-byte length-prefixed UTF-8 JSON frame."""
    raw = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def _read_exact(stream: BinaryIO, n: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(
    stream: BinaryIO,
    max_bytes: int = DEFAULT_MAX_FRAME_BYTES,
) -> dict[str, Any] | None:
    """Read and validate a 4-byte length-prefixed JSON frame."""
    header = _read_exact(stream, 4)
    if header is None:
        return None
    length = struct.unpack(">I", header)[0]
    if length > max_bytes:
        raise ValueError(f"IPC frame length {length} exceeds max {max_bytes}")
    payload = _read_exact(stream, length)
    if payload is None:
        return None
    obj = json.loads(payload.decode("utf-8"), parse_constant=_reject_nonfinite_json)
    if not isinstance(obj, dict):
        raise ValueError("IPC frame must decode to JSON object")
    return obj


def _write_frame(stream: BinaryIO, obj: dict[str, Any]) -> None:
    stream.write(pack_frame(obj))
    stream.flush()


class SandboxSession:
    """Context manager managing a sandboxed child process across 1+ RPC calls.

    When ``call(..., reset_ns=True)`` is invoked, the previous OS worker process is
    terminated and replaced with a fresh isolated OS worker process so no module- or
    class-level state can be smuggled across calls.
    """

    def __init__(
        self,
        *,
        code: str,
        tier: SandboxTier,
        timeout_s: float = 30.0,
        memory_mb: int = 512,
        oracles: dict[str, tuple[Callable[..., Any], OracleTrace]] | None = None,
        prewarm: int = 0,
        needs_numpy: bool = True,
    ) -> None:
        ast_static_check(code)
        self.code = code
        self.tier = tier
        self.timeout_s = timeout_s
        self.memory_mb = memory_mb
        self.oracles = oracles or {}
        uses_numpy, uses_scipy = detect_heavy_imports(code)
        self._preload_numpy = bool(needs_numpy or uses_numpy or uses_scipy)
        self._preload_scipy = bool(uses_scipy)
        self._prewarm = min(max(0, int(prewarm)), 2 if tier == "docker" else 4)
        self._sp: SandboxProcess | None = None
        self.stats: SandboxExecStats | None = None
        self._lock = threading.Lock()
        self._exec_s: float = 0.0
        self._accum_runtime_ms: float = 0.0
        self._accum_peak_rss: int = 0
        self._standby: deque[Future[tuple[SandboxProcess, float]]] = deque()
        self._reap_futures: list[Future[SandboxExecStats]] = []
        self._pool: ThreadPoolExecutor | None = None
        self._reap_pool: ThreadPoolExecutor | None = None
        self._closed = False

    def _raise_on_abort_sp(self, sp: SandboxProcess, default_msg: str) -> None:
        reason = sp.killed_reason
        if reason is not None:
            raise SandboxError(reason, f"Sandbox terminated ({reason})")
        try:
            if sp.proc.poll() is None:
                sp.proc.wait(timeout=0.5)
        except Exception:
            pass
        reason = sp.killed_reason
        if reason is not None:
            raise SandboxError(reason, f"Sandbox terminated ({reason})")
        stderr_tail = ""
        try:
            if sp.proc.poll() is not None and sp.proc.stderr is not None:
                stderr_tail = sp.proc.stderr.read(4096).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        detail = f"{default_msg}: {stderr_tail}" if stderr_tail else default_msg
        raise SandboxError("INTERNAL_ERROR", detail)

    @staticmethod
    def _close_sp(sp: SandboxProcess) -> SandboxExecStats:
        try:
            if sp.proc.stdin is not None and sp.proc.poll() is None:
                _write_frame(sp.proc.stdin, {"type": "shutdown"})
                sp.proc.stdin.close()
        except Exception:
            pass
        return sp.close()

    def _record_stats(self, st: SandboxExecStats) -> None:
        with self._lock:
            self._accum_runtime_ms += st.runtime_ms
            if st.peak_rss_bytes > self._accum_peak_rss:
                self._accum_peak_rss = st.peak_rss_bytes

    def _write_sp_frame(self, sp: SandboxProcess, obj: dict[str, Any], abort_msg: str) -> None:
        assert sp.proc.stdin is not None
        try:
            _write_frame(sp.proc.stdin, obj)
        except (BrokenPipeError, OSError):
            self._raise_on_abort_sp(sp, abort_msg)

    def _write_sp_bytes(self, sp: SandboxProcess, frame_bytes: bytes, abort_msg: str) -> None:
        assert sp.proc.stdin is not None
        try:
            sp.proc.stdin.write(frame_bytes)
            sp.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            self._raise_on_abort_sp(sp, abort_msg)

    def _read_sp_frame(self, sp: SandboxProcess, abort_msg: str) -> dict[str, Any]:
        assert sp.proc.stdout is not None
        try:
            frame = read_frame(sp.proc.stdout)
        except (BrokenPipeError, OSError):
            self._raise_on_abort_sp(sp, abort_msg)
        if frame is None:
            self._raise_on_abort_sp(sp, abort_msg)
        assert frame is not None
        return frame

    def _spawn_and_init(self) -> tuple[SandboxProcess, float]:
        with self._lock:
            remaining = self.timeout_s - self._exec_s
        if remaining <= 0.0:
            raise SandboxError("TIMEOUT", "Sandbox session timeout budget exceeded")
        sp = spawn_sandbox_process(
            tier=self.tier,
            timeout_s=remaining,
            memory_mb=self.memory_mb,
            preload_numpy=self._preload_numpy,
            preload_scipy=self._preload_scipy,
        )
        try:
            assert sp.proc.stdin is not None
            assert sp.proc.stdout is not None
            self._write_sp_frame(sp, {"type": "init", "code": self.code}, "Sandbox exited during initialization")
            ready = self._read_sp_frame(sp, "Sandbox exited during initialization")
            if ready.get("type") == "error":
                code_str: FailureCode = ready.get("code", "INTERNAL_ERROR")
                raise SandboxError(code_str, str(ready.get("message", "Init error")))
            if ready.get("type") != "ready":
                raise SandboxError("INTERNAL_ERROR", f"Unexpected handshake frame: {ready!r}")
            sp.pause_timeout()
            raw_user_init = ready.get("user_init_s", 0.0)
            try:
                user_init_s = float(raw_user_init) if raw_user_init is not None else 0.0
            except (TypeError, ValueError):
                user_init_s = 0.0
            if not math.isfinite(user_init_s) or user_init_s < 0.0:
                user_init_s = 0.0
            return sp, user_init_s
        except Exception:
            self._record_stats(self._close_sp(sp))
            raise

    def _schedule_prewarm(self) -> None:
        if self._prewarm <= 0 or self._closed:
            return
        with self._lock:
            if self._exec_s >= self.timeout_s:
                return
        if self._pool is None:
            self._pool = ThreadPoolExecutor(max_workers=self._prewarm, thread_name_prefix="openrsi-prewarm")
        while len(self._standby) < self._prewarm and not self._closed:
            with self._lock:
                if self._exec_s >= self.timeout_s:
                    break
            self._standby.append(self._pool.submit(self._spawn_and_init))

    def _recycle_worker(self) -> None:
        old_sp = self._sp
        self._sp = None
        if old_sp is not None:
            if self._reap_pool is None:
                self._reap_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="openrsi-reap")
            self._reap_futures.append(self._reap_pool.submit(self._close_sp, old_sp))
        if self._standby:
            fut = self._standby.popleft()
            sp, user_init_s = fut.result()
        else:
            sp, user_init_s = self._spawn_and_init()
        with self._lock:
            self._exec_s += user_init_s
            exceeded = self._exec_s >= self.timeout_s
        if exceeded:
            self._record_stats(self._close_sp(sp))
            raise SandboxError("TIMEOUT", "Sandbox session timeout budget exceeded")
        self._sp = sp
        self._schedule_prewarm()

    def __enter__(self) -> "SandboxSession":
        sp, user_init_s = self._spawn_and_init()
        with self._lock:
            self._exec_s += user_init_s
            exceeded = self._exec_s >= self.timeout_s
        if exceeded:
            self._record_stats(self._close_sp(sp))
            raise SandboxError("TIMEOUT", "Sandbox session timeout budget exceeded")
        self._sp = sp
        if self._prewarm > 0:
            self._schedule_prewarm()
        return self

    def _raise_on_abort(self, default_msg: str) -> None:
        assert self._sp is not None
        self._raise_on_abort_sp(self._sp, default_msg)

    def call(self, fn_name: str, *args: Any, reset_ns: bool = False) -> Any:
        if reset_ns:
            with self._lock:
                remaining = self.timeout_s - self._exec_s
            if remaining <= 0.0:
                raise SandboxError("TIMEOUT", "Sandbox session timeout budget exceeded")
            self._recycle_worker()
        assert self._sp is not None
        assert self._sp.proc.stdin is not None
        assert self._sp.proc.stdout is not None
        call_frame_bytes = pack_frame(
            {
                "type": "call",
                "fn": fn_name,
                "args": [encode_value(a) for a in args],
                "reset_ns": False,
            }
        )
        with self._lock:
            remaining = self.timeout_s - self._exec_s
        if remaining <= 0.0:
            raise SandboxError("TIMEOUT", "Sandbox session timeout budget exceeded")
        t_call = time.monotonic()
        self._sp.start_timeout(remaining)
        try:
            self._write_sp_bytes(
                self._sp,
                call_frame_bytes,
                f"Sandbox terminated while sending '{fn_name}'",
            )
            while True:
                frame = self._read_sp_frame(
                    self._sp, f"Sandbox terminated while running '{fn_name}'"
                )
                ftype = frame.get("type")
                if ftype == "oracle_call":
                    oname = str(frame.get("oracle", ""))
                    if oname not in self.oracles:
                        self._write_sp_frame(
                            self._sp,
                            {"type": "oracle_error", "message": f"Unknown oracle '{oname}'"},
                            f"Sandbox terminated while reporting unknown oracle '{oname}'",
                        )
                        raise SandboxError("SCHEMA_INVALID", f"Unknown oracle '{oname}'")
                    fn, trace = self.oracles[oname]
                    if trace.calls_used >= trace.max_calls:
                        trace.exceeded = True
                        trace.rejected_calls += 1
                        self._write_sp_frame(
                            self._sp,
                            {
                                "type": "oracle_error",
                                "message": f"Oracle '{oname}' budget exceeded ({trace.max_calls})",
                            },
                            f"Sandbox terminated while reporting oracle budget exceeded for '{oname}'",
                        )
                        raise BudgetExceededError(
                            f"Oracle '{oname}' exceeded max_calls={trace.max_calls}"
                        )
                    try:
                        decoded_args = decode_value(frame.get("args", []), check_finite=True)
                    except Exception as exc:
                        trace.rejected_calls += 1
                        self._write_sp_frame(
                            self._sp,
                            {"type": "oracle_error", "message": f"Invalid oracle args: {exc}"},
                            f"Sandbox terminated while reporting invalid oracle args for '{oname}'",
                        )
                        raise SandboxError("SCHEMA_INVALID", f"Invalid oracle args: {exc}") from exc
                    trace.calls_used += 1
                    try:
                        reply_val = fn(*decoded_args)
                    except SandboxError:
                        raise
                    except Exception as exc:
                        trace.rejected_calls += 1
                        self._write_sp_frame(
                            self._sp,
                            {"type": "oracle_error", "message": str(exc)},
                            f"Sandbox terminated while reporting oracle error for '{oname}'",
                        )
                        raise SandboxError("SCHEMA_INVALID", f"Oracle rejected input: {exc}") from exc
                    try:
                        encoded_reply = encode_value(reply_val)
                    except (ValueError, TypeError) as exc:
                        trace.rejected_calls += 1
                        self._write_sp_frame(
                            self._sp,
                            {
                                "type": "oracle_error",
                                "message": f"Oracle returned unencodable value: {exc}",
                            },
                            f"Sandbox terminated while reporting oracle encoding error for '{oname}'",
                        )
                        raise SandboxError(
                            "SCHEMA_INVALID", f"Oracle returned unencodable value: {exc}"
                        ) from exc
                    self._write_sp_frame(
                        self._sp,
                        {"type": "oracle_reply", "payload": encoded_reply},
                        f"Sandbox terminated while sending oracle reply for '{oname}'",
                    )
                elif ftype == "result":
                    try:
                        return decode_value(frame.get("payload"), check_finite=True)
                    except Exception as exc:
                        raise SandboxError("SCHEMA_INVALID", f"Invalid return value: {exc}") from exc
                elif ftype == "error":
                    fcode: FailureCode = frame.get("code", "INTERNAL_ERROR")
                    raise SandboxError(fcode, str(frame.get("message", "Execution error")))
                else:
                    raise SandboxError("INTERNAL_ERROR", f"Unexpected IPC frame type: {ftype!r}")
        finally:
            elapsed = time.monotonic() - t_call
            with self._lock:
                self._exec_s += elapsed
            if self._sp is not None:
                self._sp.pause_timeout()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._closed = True
        if self._sp is not None:
            self._record_stats(self._close_sp(self._sp))
            self._sp = None
        while self._standby:
            fut = self._standby.popleft()
            if fut.cancel():
                continue
            try:
                sp_extra, _ = fut.result()
                self._record_stats(self._close_sp(sp_extra))
            except Exception:
                pass
        for rf in self._reap_futures:
            try:
                self._record_stats(rf.result())
            except Exception:
                pass
        self._reap_futures.clear()
        if self._pool is not None:
            self._pool.shutdown(wait=True)
            self._pool = None
        if self._reap_pool is not None:
            self._reap_pool.shutdown(wait=True)
            self._reap_pool = None
        self.stats = SandboxExecStats(
            sandbox_tier=self.tier,
            peak_rss_bytes=self._accum_peak_rss,
            runtime_ms=self._accum_runtime_ms,
        )


def run_sandbox_rpc(
    *,
    code: str,
    fn_name: str,
    args: tuple[Any, ...] | list[Any],
    sandbox_tier: SandboxTier,
    timeout_s: float = 30.0,
    memory_mb: int = 512,
    oracles: dict[str, tuple[Callable[..., Any], OracleTrace]] | None = None,
) -> tuple[Any, SandboxExecStats]:
    """Run a single function call in an isolated sandbox process with optional host oracles."""
    with SandboxSession(
        code=code,
        tier=sandbox_tier,
        timeout_s=timeout_s,
        memory_mb=memory_mb,
        oracles=oracles,
    ) as session:
        result = session.call(fn_name, *args)
    assert session.stats is not None
    return result, session.stats


def run_split_process(
    *,
    code: str,
    step_a_fn: str,
    step_a_args: tuple[Any, ...] | list[Any],
    step_b_fn: str,
    make_step_b_args: Callable[[bytes], tuple[Any, ...] | list[Any]],
    max_payload_bytes: int,
    sandbox_tier: SandboxTier,
    timeout_s: float = 30.0,
    memory_mb: int = 512,
) -> tuple[bytes, Any, SandboxExecStats, SandboxExecStats]:
    """Execute Process A -> enforce payload bytes -> terminate A -> execute Process B."""
    with SandboxSession(
        code=code,
        tier=sandbox_tier,
        timeout_s=timeout_s,
        memory_mb=memory_mb,
    ) as sess_a:
        payload = sess_a.call(step_a_fn, *step_a_args)
    stats_a = sess_a.stats
    assert stats_a is not None

    if not isinstance(payload, (bytes, bytearray)):
        raise SandboxError(
            "SCHEMA_INVALID",
            f"{step_a_fn} must return bytes, got {type(payload).__name__}",
        )
    payload_bytes = bytes(payload)
    if len(payload_bytes) > max_payload_bytes:
        raise BudgetExceededError(
            f"{step_a_fn} payload {len(payload_bytes)} B exceeds max {max_payload_bytes} B"
        )

    step_b_args = make_step_b_args(payload_bytes)
    with SandboxSession(
        code=code,
        tier=sandbox_tier,
        timeout_s=timeout_s,
        memory_mb=memory_mb,
    ) as sess_b:
        output_b = sess_b.call(step_b_fn, *step_b_args)
    stats_b = sess_b.stats
    assert stats_b is not None
    return payload_bytes, output_b, stats_a, stats_b
