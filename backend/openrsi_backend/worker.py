"""Background verification worker, SSE broadcaster, artifact minting, Failure Graveyard, and Track C critiques."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, AsyncIterator

from openrsi_verifier.engine import verify_submission
from openrsi_verifier.ipc import SandboxSession
from openrsi_verifier.models import SubmissionEnvelope, VerificationResult
from openrsi_verifier.sandbox import SandboxError, ast_static_check, detect_sandbox_tier
from openrsi_verifier.tasks.registry import TASK_EVALUATORS
from sse_starlette.sse import AppStatus, EventSourceResponse, ServerSentEvent

from openrsi_backend.config import Settings, enforce_deterministic_env
from openrsi_backend.db import DatabaseManager, recompute_task_status, to_iso_z, utc_now_iso
from openrsi_backend.security import sanitize_untrusted_structure, sanitize_untrusted_text


def _bounded_counterexample(raw_ce: dict[str, Any] | None) -> dict[str, Any] | None:
    if not raw_ce or not isinstance(raw_ce, dict):
        return None
    sanitized = sanitize_untrusted_structure(raw_ce, max_str_len=512)
    if not isinstance(sanitized, dict):
        return None
    trimmed: dict[str, Any] = {}
    for k in list(sanitized.keys())[:32]:
        trimmed[str(k)] = sanitized[k]
        encoded = json.dumps(trimmed, ensure_ascii=False).encode("utf-8")
        if len(encoded) > 4096:
            trimmed.pop(str(k), None)
            break
    return trimmed if trimmed else None


def _derive_counterexample_nonce(raw_witness: Any) -> bytes | None:
    """Validate a seed/run_nonce witness returned by untrusted counterexample_code."""
    if isinstance(raw_witness, bool) or raw_witness is None:
        return None
    if isinstance(raw_witness, (bytes, bytearray)):
        raw_bytes = bytes(raw_witness)
        if not raw_bytes or len(raw_bytes) > 256:
            return None
        return hashlib.sha256(b"openrsi:v1:critique_bytes:" + raw_bytes).digest()
    if isinstance(raw_witness, int):
        return hashlib.sha256(f"openrsi:v1:critique_seed:{raw_witness}".encode("utf-8")).digest()
    if isinstance(raw_witness, str):
        s = raw_witness.strip()
        if not s or len(s) > 256:
            return None
        return hashlib.sha256(f"openrsi:v1:critique_seed:{s}".encode("utf-8")).digest()
    return None


def _extract_counterexample_witness(
    counterexample_code: str,
    *,
    tier: Any,
) -> tuple[bytes | None, str | None]:
    """Run counterexample_code in sandbox solely to extract a verifiable seed/run_nonce witness."""
    ast_static_check(counterexample_code)
    with SandboxSession(
        code=counterexample_code,
        tier=tier,
        timeout_s=10.0,
        memory_mb=256,
    ) as sess:
        for fn_name in ("get_counterexample", "counterexample_seed", "check_counterexample"):
            try:
                res = sess.call(fn_name)
            except SandboxError as exc:
                if exc.failure_code == "SCHEMA_INVALID" and "Missing callable" in exc.message:
                    continue
                raise

            if fn_name == "counterexample_seed":
                nonce = _derive_counterexample_nonce(res)
                if nonce is not None:
                    return nonce, None
                return None, "counterexample_seed() must return a non-bool int, str, or bytes seed"

            if isinstance(res, dict):
                if "run_nonce" in res and not isinstance(res["run_nonce"], bool):
                    rn = res["run_nonce"]
                    if isinstance(rn, str):
                        try:
                            raw_rn = bytes.fromhex(rn.strip())
                            if raw_rn:
                                return raw_rn[:64], None
                        except ValueError:
                            pass
                    nonce = _derive_counterexample_nonce(rn)
                    if nonce is not None:
                        return nonce, None
                if "seed" in res:
                    nonce = _derive_counterexample_nonce(res["seed"])
                    if nonce is not None:
                        return nonce, None
                return None, f"{fn_name}() dict must contain a valid 'seed' or 'run_nonce'"

            return None, (
                f"Self-asserted {fn_name}() return value cannot falsify an artifact without "
                "a verifiable seed/run_nonce witness tested by the task oracle"
            )
    return None, "counterexample_code must define get_counterexample() or counterexample_seed()"


def _run_critique_verification(
    *,
    task_id: str,
    target_envelope_json: str | None,
    counterexample_code: str | None,
    claim_type: str = "counterexample",
    settings: Settings,
) -> tuple[str, dict[str, Any]]:
    """Run deterministic re-verification / oracle-backed counterexample check in threadpool."""
    falsified = False
    details: dict[str, Any] = {"reproduced": True}

    envelope: SubmissionEnvelope | None = None
    if target_envelope_json and task_id in TASK_EVALUATORS:
        envelope = SubmissionEnvelope.model_validate_json(target_envelope_json)
        verdict = verify_submission(
            envelope,
            sandbox=settings.sandbox_tier,
            hmac_secret=settings.hmac_secret or None,
            run_nonce=secrets.token_bytes(16),
        )
        details["recheck_passed"] = verdict.passed
        details["recheck_failure_code"] = verdict.failure_code
        details["recheck_score"] = verdict.primary_score
        if not verdict.passed:
            falsified = True
            details["reproduced"] = False
        elif (
            settings.hmac_secret
            and not (counterexample_code and counterexample_code.strip())
            and claim_type in ("non_determinism", "anti_cheat", "reproducibility")
        ):
            fresh_verdict = verify_submission(
                envelope,
                sandbox=settings.sandbox_tier,
                hmac_secret=None,
                run_nonce=secrets.token_bytes(16),
            )
            details["fresh_seed_passed"] = fresh_verdict.passed
            details["fresh_seed_failure_code"] = fresh_verdict.failure_code
            details["fresh_seed_score"] = fresh_verdict.primary_score
            if not fresh_verdict.passed:
                falsified = True
                details["reproduced"] = False

    if counterexample_code and counterexample_code.strip():
        try:
            tier = detect_sandbox_tier(settings.sandbox_tier)
            ce_nonce, reject_reason = _extract_counterexample_witness(
                counterexample_code,
                tier=tier,
            )
            if ce_nonce is None:
                details["counterexample_rejected"] = sanitize_untrusted_text(
                    reject_reason or "Invalid counterexample witness", max_len=500
                )
            elif envelope is None:
                details["counterexample_rejected"] = "Target task has no registered verifier evaluator"
            else:
                ce_verdict = verify_submission(
                    envelope,
                    sandbox=settings.sandbox_tier,
                    hmac_secret=None,
                    run_nonce=ce_nonce,
                )
                details["counterexample_recheck_passed"] = ce_verdict.passed
                details["counterexample_failure_code"] = ce_verdict.failure_code
                details["counterexample_score"] = ce_verdict.primary_score
                details["counterexample_seed_commitment"] = ce_verdict.seed_commitment
                if not ce_verdict.passed:
                    falsified = True
                    details["counterexample_verified"] = True
                    details["counterexample_diagnostics"] = sanitize_untrusted_text(
                        ce_verdict.sanitized_diagnostics, max_len=500
                    )
                else:
                    details["counterexample_verified"] = False
        except SandboxError as exc:
            details["counterexample_error"] = sanitize_untrusted_text(str(exc), max_len=500)
        except Exception as exc:
            details["counterexample_runtime"] = sanitize_untrusted_text(str(exc), max_len=500)

    status = "verified_falsified" if falsified else "recorded"
    return status, details


class VerificationWorker:
    """Async queue + bounded ThreadPoolExecutor running openrsi_verifier without blocking event loop."""

    def __init__(self, settings: Settings, db: DatabaseManager) -> None:
        self.settings = settings
        self.db = db
        self._queue: asyncio.Queue[tuple[str, str] | None] = asyncio.Queue()
        self._sem = asyncio.Semaphore(settings.worker_concurrency)
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._executor = ThreadPoolExecutor(
            max_workers=settings.worker_concurrency,
            thread_name_prefix="openrsi-verify",
        )
        self._task: asyncio.Task[None] | None = None
        self.shutdown_event = asyncio.Event()
        self._subscribers: dict[str, set[asyncio.Queue[tuple[str, str] | None]]] = {}
        self._sub_lock = threading.Lock()

    async def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        enforce_deterministic_env()
        AppStatus.should_exit = False
        self.shutdown_event.clear()
        self._recover_pending_jobs()
        self._task = asyncio.create_task(self._run_loop(), name="openrsi-worker-loop")

    def _recover_pending_jobs(self) -> None:
        with self.db.connection(immediate=True) as conn:
            conn.execute("UPDATE submissions SET status = 'queued' WHERE status = 'running'")
            conn.execute("UPDATE critiques SET status = 'queued' WHERE status = 'running'")
            sub_rows = conn.execute(
                "SELECT submission_id FROM submissions WHERE status = 'queued' ORDER BY created_at ASC"
            ).fetchall()
            crit_rows = conn.execute(
                "SELECT critique_id FROM critiques WHERE status = 'queued' ORDER BY created_at ASC"
            ).fetchall()
        for r in sub_rows:
            self.enqueue_submission(r["submission_id"])
        for r in crit_rows:
            self.enqueue_critique(r["critique_id"])

    async def stop(self) -> None:
        self.shutdown_event.set()
        with self._sub_lock:
            for qset in self._subscribers.values():
                for q in list(qset):
                    try:
                        q.put_nowait(None)
                    except asyncio.QueueFull:
                        pass
            self._subscribers.clear()

        await self._queue.put(None)
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=10.0)
            except asyncio.TimeoutError:
                self._task.cancel()
                try:
                    await self._task
                except asyncio.CancelledError:
                    pass
            self._task = None

        active = list(self._active_tasks)
        if active:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*active, return_exceptions=True),
                    timeout=10.0,
                )
            except asyncio.TimeoutError:
                for t in active:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*active, return_exceptions=True)
            self._active_tasks.clear()

        self._executor.shutdown(wait=True, cancel_futures=True)
        self.db.close_all()

    def enqueue_submission(self, submission_id: str) -> None:
        self._queue.put_nowait(("submission", submission_id))

    def enqueue_critique(self, critique_id: str) -> None:
        self._queue.put_nowait(("critique", critique_id))

    def subscribe(self, submission_id: str) -> asyncio.Queue[tuple[str, str] | None]:
        q: asyncio.Queue[tuple[str, str] | None] = asyncio.Queue()
        with self._sub_lock:
            self._subscribers.setdefault(submission_id, set()).add(q)
        return q

    def unsubscribe(self, submission_id: str, q: asyncio.Queue[tuple[str, str] | None]) -> None:
        with self._sub_lock:
            qset = self._subscribers.get(submission_id)
            if qset is not None:
                qset.discard(q)
                if not qset:
                    self._subscribers.pop(submission_id, None)

    def _emit(self, submission_id: str, event: str, data: str) -> None:
        with self._sub_lock:
            targets = list(self._subscribers.get(submission_id, ()))
        for q in targets:
            try:
                q.put_nowait((event, data))
            except asyncio.QueueFull:
                pass

    def _close_subscribers(self, submission_id: str) -> None:
        with self._sub_lock:
            targets = list(self._subscribers.get(submission_id, ()))
        for q in targets:
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                pass

    async def _run_loop(self) -> None:
        while True:
            await self._sem.acquire()
            try:
                item = await self._queue.get()
            except BaseException:
                self._sem.release()
                raise
            if item is None:
                self._sem.release()
                self._queue.task_done()
                break
            if self.shutdown_event.is_set():
                self._sem.release()
                self._queue.task_done()
                continue
            kind, target_id = item
            task = asyncio.create_task(
                self._run_item(kind, target_id),
                name=f"openrsi-{kind}-{target_id}",
            )
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)

    async def _run_item(self, kind: str, target_id: str) -> None:
        try:
            if kind == "submission":
                await self._process_submission(target_id)
            elif kind == "critique":
                await self._process_critique(target_id)
        except Exception as exc:
            if kind == "submission":
                self._handle_infra_failure(target_id, exc)
            elif kind == "critique":
                self._handle_critique_failure(target_id, exc)
        finally:
            self._sem.release()
            self._queue.task_done()

    def _handle_critique_failure(self, critique_id: str, exc: Exception) -> None:
        detail = sanitize_untrusted_text(str(exc), max_len=500) or "Internal critique error"
        now_iso = utc_now_iso()
        with self.db.connection(immediate=True) as conn:
            conn.execute(
                """
                UPDATE critiques
                SET status = 'error', verdict_json = ?, resolved_at = ?
                WHERE critique_id = ?
                """,
                (json.dumps({"error": detail}, ensure_ascii=False), now_iso, critique_id),
            )

    def _handle_infra_failure(self, submission_id: str, exc: Exception) -> None:
        detail = sanitize_untrusted_text(str(exc), max_len=500) or "Internal verifier error"
        now_iso = utc_now_iso()
        with self.db.connection(immediate=True) as conn:
            conn.execute(
                """
                UPDATE submissions
                SET status = 'error', passed = 0, failure_code = 'INTERNAL_ERROR', verified_at = ?
                WHERE submission_id = ?
                """,
                (now_iso, submission_id),
            )
        self._emit(
            submission_id,
            "error",
            json.dumps({"submission_id": submission_id, "status": "error", "detail": detail}),
        )
        self._close_subscribers(submission_id)

    async def _process_submission(self, submission_id: str) -> None:
        with self.db.connection(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM submissions WHERE submission_id = ?",
                (submission_id,),
            ).fetchone()
            if row is None:
                return
            envelope = SubmissionEnvelope.model_validate_json(row["envelope_json"])
            contributor_id = int(row["contributor_id"])
            task_id = row["task_id"]
            parent_addr = row["parent_artifact_addr"]
            conn.execute(
                "UPDATE submissions SET status = 'running' WHERE submission_id = ?",
                (submission_id,),
            )

        self._emit(
            submission_id,
            "status",
            json.dumps({"submission_id": submission_id, "status": "running"}),
        )
        self._emit(
            submission_id,
            "log",
            json.dumps(
                {
                    "submission_id": submission_id,
                    "message": f"Starting verification for {task_id} on sandbox={self.settings.sandbox_tier}",
                }
            ),
        )

        # Execute verification with ZERO open SQLite connections
        loop = asyncio.get_running_loop()
        verdict: VerificationResult = await loop.run_in_executor(
            self._executor,
            lambda: verify_submission(
                envelope,
                sandbox=self.settings.sandbox_tier,
                hmac_secret=self.settings.hmac_secret or None,
                run_nonce=secrets.token_bytes(16),
            ),
        )

        verdict_dict = verdict.model_dump(mode="json")
        if isinstance(verdict_dict.get("sanitized_diagnostics"), str):
            verdict_dict["sanitized_diagnostics"] = sanitize_untrusted_text(
                verdict_dict["sanitized_diagnostics"], max_len=2000
            )
        if verdict_dict.get("counterexample_sanitized") is not None:
            verdict_dict["counterexample_sanitized"] = _bounded_counterexample(
                verdict_dict.get("counterexample_sanitized")
            )
        verdict_json_str = json.dumps(verdict_dict, ensure_ascii=False)
        canonical_verdict_bytes = json.dumps(
            verdict_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        verdict_sha256 = hashlib.sha256(canonical_verdict_bytes).hexdigest()
        verified_at_iso = to_iso_z(verdict.verified_at)

        minted_addr: str | None = None
        final_status = "passed" if verdict.passed else "failed"

        with self.db.connection(immediate=True) as conn:
            if verdict.passed:
                next_seq = (
                    conn.execute(
                        "SELECT COALESCE(MAX(seq_num), 0) + 1 FROM artifacts WHERE task_id = ?",
                        (task_id,),
                    ).fetchone()[0]
                )
                minted_addr = f"[[rsi:{task_id}:{int(next_seq):04d}]]"
                registry_path = f"registry/artifacts/{task_id}/rsi-{task_id}-{int(next_seq):04d}.json"
                conn.execute(
                    """
                    INSERT INTO artifacts (
                        artifact_addr, seq_num, submission_id, task_id, contributor_id,
                        parent_addr, code_sha256, spec_sha256, verdict_sha256,
                        primary_score, metrics_json, budget_report_json, track,
                        registry_path, created_at, falsified
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        minted_addr,
                        int(next_seq),
                        submission_id,
                        task_id,
                        contributor_id,
                        parent_addr,
                        verdict.code_sha256,
                        verdict.spec_sha256,
                        verdict_sha256,
                        float(verdict.primary_score),
                        json.dumps(verdict.metrics, ensure_ascii=False),
                        json.dumps(verdict.budget_report, ensure_ascii=False),
                        verdict.track,
                        registry_path,
                        verified_at_iso,
                    ),
                )
                conn.execute(
                    """
                    UPDATE submissions
                    SET status = 'passed', passed = 1, failure_code = ?, primary_score = ?,
                        sandbox_tier = ?, verdict_json = ?, artifact_addr = ?, verified_at = ?
                    WHERE submission_id = ?
                    """,
                    (
                        verdict.failure_code,
                        float(verdict.primary_score),
                        verdict.sandbox_tier,
                        verdict_json_str,
                        minted_addr,
                        verified_at_iso,
                        submission_id,
                    ),
                )
                conn.execute(
                    """
                    UPDATE contributors
                    SET verified_count = verified_count + 1,
                        reputation_score = reputation_score + 10.0
                    WHERE github_id = ?
                    """,
                    (contributor_id,),
                )
                recompute_task_status(conn, task_id)
            else:
                conn.execute(
                    """
                    UPDATE submissions
                    SET status = 'failed', passed = 0, failure_code = ?, primary_score = ?,
                        sandbox_tier = ?, verdict_json = ?, artifact_addr = NULL, verified_at = ?
                    WHERE submission_id = ?
                    """,
                    (
                        verdict.failure_code,
                        float(verdict.primary_score),
                        verdict.sandbox_tier,
                        verdict_json_str,
                        verified_at_iso,
                        submission_id,
                    ),
                )
                summary = sanitize_untrusted_text(
                    verdict.sanitized_diagnostics or f"Verification failed: {verdict.failure_code}",
                    max_len=2000,
                )
                ce = _bounded_counterexample(verdict.counterexample_sanitized)
                gy_id = f"gy-{uuid.uuid4().hex[:12]}"
                conn.execute(
                    """
                    INSERT INTO graveyard (
                        graveyard_id, task_id, submission_id, contributor_id,
                        failure_code, summary_sanitized, counterexample_sanitized_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        gy_id,
                        task_id,
                        submission_id,
                        contributor_id,
                        verdict.failure_code,
                        summary,
                        json.dumps(ce, ensure_ascii=False) if ce is not None else None,
                        verified_at_iso,
                    ),
                )

        self._emit(
            submission_id,
            "status",
            json.dumps(
                {
                    "submission_id": submission_id,
                    "status": final_status,
                    "artifact_addr": minted_addr,
                }
            ),
        )
        self._emit(submission_id, "verdict", verdict_json_str)
        self._close_subscribers(submission_id)

    async def _process_critique(self, critique_id: str) -> None:
        with self.db.connection(immediate=True) as conn:
            crow = conn.execute(
                """
                SELECT c.*, a.submission_id AS target_submission_id, s.envelope_json AS target_envelope_json
                FROM critiques c
                JOIN artifacts a ON c.target_artifact_addr = a.artifact_addr
                JOIN submissions s ON a.submission_id = s.submission_id
                WHERE c.critique_id = ?
                """,
                (critique_id,),
            ).fetchone()
            if crow is None:
                return
            task_id = crow["task_id"]
            target_addr = crow["target_artifact_addr"]
            target_envelope_json = crow["target_envelope_json"]
            counterexample_code = crow["counterexample_code"]
            claim_type = crow["claim_type"]
            conn.execute(
                "UPDATE critiques SET status = 'running' WHERE critique_id = ?",
                (critique_id,),
            )

        loop = asyncio.get_running_loop()
        status, details = await loop.run_in_executor(
            self._executor,
            lambda: _run_critique_verification(
                task_id=task_id,
                target_envelope_json=target_envelope_json,
                counterexample_code=counterexample_code,
                claim_type=claim_type,
                settings=self.settings,
            ),
        )
        now_iso = utc_now_iso()
        with self.db.connection(immediate=True) as conn:
            conn.execute(
                """
                UPDATE critiques
                SET status = ?, verdict_json = ?, resolved_at = ?
                WHERE critique_id = ?
                """,
                (status, json.dumps(details, ensure_ascii=False), now_iso, critique_id),
            )
            if status == "verified_falsified":
                conn.execute(
                    "UPDATE artifacts SET falsified = 1 WHERE artifact_addr = ?",
                    (target_addr,),
                )
                recompute_task_status(conn, task_id)

    def create_sse_response(self, submission_id: str) -> EventSourceResponse:
        """Create non-hanging SSE stream emitting status/log/verdict/error/heartbeat."""

        async def event_generator() -> AsyncIterator[ServerSentEvent]:
            q = self.subscribe(submission_id)
            try:
                with self.db.connection() as conn:
                    row = conn.execute(
                        "SELECT status, artifact_addr, verdict_json FROM submissions WHERE submission_id = ?",
                        (submission_id,),
                    ).fetchone()
                if row is None:
                    yield ServerSentEvent(
                        event="error",
                        data=json.dumps({"submission_id": submission_id, "error": "not_found"}),
                    )
                    return

                cur_status = row["status"]
                if cur_status in ("passed", "failed", "error"):
                    yield ServerSentEvent(
                        event="status",
                        data=json.dumps(
                            {
                                "submission_id": submission_id,
                                "status": cur_status,
                                "artifact_addr": row["artifact_addr"],
                            }
                        ),
                    )
                    if row["verdict_json"]:
                        yield ServerSentEvent(event="verdict", data=row["verdict_json"])
                    else:
                        yield ServerSentEvent(
                            event="error",
                            data=json.dumps({"submission_id": submission_id, "status": "error"}),
                        )
                    return

                yield ServerSentEvent(
                    event="status",
                    data=json.dumps({"submission_id": submission_id, "status": cur_status}),
                )

                while not self.shutdown_event.is_set():
                    try:
                        item = await asyncio.wait_for(q.get(), timeout=5.0)
                    except asyncio.TimeoutError:
                        yield ServerSentEvent(
                            event="heartbeat",
                            data=json.dumps({"ts": utc_now_iso()}),
                        )
                        continue
                    if item is None:
                        break
                    ev_name, ev_data = item
                    yield ServerSentEvent(event=ev_name, data=ev_data)
                    if ev_name in ("verdict", "error"):
                        break
            finally:
                self.unsubscribe(submission_id, q)

        return EventSourceResponse(
            event_generator(),
            ping=0,
            shutdown_event=self.shutdown_event,
        )
