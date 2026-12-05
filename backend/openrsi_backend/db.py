"""SQLite WAL database manager, schema DDL, idempotent Day-1 seeding, atomic leases, and snapshot queries."""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import HTTPException
from openrsi_verifier import __version__ as VERIFIER_VERSION
from openrsi_verifier.tasks.registry import list_task_specs

from openrsi_backend.config import Settings
from openrsi_backend.security import sanitize_untrusted_text

DAY1_BOTTLENECKS: list[dict[str, Any]] = [
    {
        "id": "B1",
        "title": "1M+ Context & Memory Wall",
        "title_zh": "百万上下文与显存墙",
        "description": "Sub-linear KV compression, O(1) associative recall, sparse block routing, and formal polytope error bounds for >1M token reasoning.",
        "description_zh": "面向百万级上下文的亚线性 KV 压缩、O(1) 联想记忆、稀疏块路由与形式化多面体误差界。",
        "spearhead": True,
        "target_metric": "2-bit KV r>=0.90, O(1) recall>=0.88, <=1% blocks, S^3 var<=0.25",
        "sota_summary": "",
        "priority_order": 1,
    },
    {
        "id": "B2",
        "title": "Continual Weight & State Adaptation",
        "title_zh": "持续学习与状态自适应",
        "description": "Sequential task adaptation without catastrophic forgetting under tight auxiliary state and gradient-step budgets.",
        "description_zh": "在严格辅助状态与步数预算下实现无灾难性遗忘的连续任务自适应。",
        "spearhead": False,
        "target_metric": "continual_score >= 0.80, aux <= 42,112 B, <= 40 steps/task",
        "sota_summary": "",
        "priority_order": 2,
    },
    {
        "id": "B3",
        "title": "Deep Multi-Step Reasoning Loop",
        "title_zh": "深度多步推理循环",
        "description": "Bounded-iteration verifiable multi-step reasoning and self-correction under strict step oracle budgets.",
        "description_zh": "在严格步数预言机预算下的有界迭代可验证多步推理与自纠错。",
        "spearhead": False,
        "target_metric": "solve_rate >= 0.90 within <= 48 step_oracle iterations",
        "sota_summary": "",
        "priority_order": 3,
    },
    {
        "id": "B4",
        "title": "Sample-Efficient Optimization",
        "title_zh": "高样本效率优化",
        "description": "Rapid non-convex/ill-conditioned optimization within an exact 80-call gradient oracle cap.",
        "description_zh": "在严格 80 次梯度预言机调用上限内实现病态与非凸优化快速收敛。",
        "spearhead": False,
        "target_metric": "worst_rel_gap <= 1e-4 within <= 80 grad_oracle calls",
        "sota_summary": "",
        "priority_order": 4,
    },
    {
        "id": "B5",
        "title": "Systematic Length Extrapolation",
        "title_zh": "系统性长度外推",
        "description": "Train on short sequences (L<=16) with <=32 KB state and generalize to L=1024 without accuracy collapse.",
        "description_zh": "在 L<=16 短序列和 <=32 KB 模型体积下训练并稳健外推至 L=1024。",
        "spearhead": False,
        "target_metric": "min_extrap_accuracy >= 0.95 up to L=1024",
        "sota_summary": "",
        "priority_order": 5,
    },
    {
        "id": "B6",
        "title": "Exact Low-Rank Tensor Multiplication",
        "title_zh": "精确低秩张量矩阵乘法分解",
        "description": "Exact rational bilinear decompositions for <3,3,3>, <3,4,5>, and <4,4,4> matrix multiplication tensors.",
        "description_zh": "求解 <3,3,3>、<3,4,5> 与 <4,4,4> 矩阵乘法的精确有理数双线性低秩分解。",
        "spearhead": False,
        "target_metric": "total_rank <= 120 with zero-tolerance Fraction verification",
        "sota_summary": "",
        "priority_order": 6,
    },
]

DAY1_DAG_EDGES: list[tuple[str, str, str]] = [
    ("b1-theory-error-bound", "b1-theory-error-bound-lean", "companion"),
    ("b1-theory-error-bound", "b1-kv-quant-2bit", "informs"),
    ("b1-kv-quant-2bit", "b1-sparse-routing", "informs"),
    ("b1-o1-assoc-recall", "b2-continual-update", "informs"),
    ("b1-sparse-routing", "b3-deep-reasoning-loop", "informs"),
    ("b4-sample-efficient-opt", "b5-length-extrapolation", "informs"),
    ("b5-length-extrapolation", "b3-deep-reasoning-loop", "informs"),
    ("b6-low-rank-tensor", "b1-kv-quant-2bit", "informs"),
]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def utc_now_iso() -> str:
    return to_iso_z(utc_now())


def parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def project_resource_footprint(budget_report: dict[str, Any] | None) -> dict[str, int | float]:
    """Project verifier budget_report onto schemas/ledger.schema.json resource_footprint."""
    report = budget_report or {}
    out: dict[str, int | float] = {}
    for int_key in ("bytes", "calls", "steps"):
        val = report.get(int_key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
            out[int_key] = max(0, int(val))
    rt = report.get("runtime_ms", 0.0)
    if not isinstance(rt, (int, float)) or isinstance(rt, bool) or not math.isfinite(float(rt)):
        rt = 0.0
    out["runtime_ms"] = max(0.0, float(rt))
    return out


class DatabaseManager:
    """Thread-safe SQLite WAL manager with explicit connection tracking for Windows cleanup."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._open_conns: set[sqlite3.Connection] = set()

    def _open_raw(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        with self._lock:
            self._open_conns.add(conn)
        return conn

    def _close_raw(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            self._open_conns.discard(conn)
        try:
            conn.close()
        except sqlite3.Error:
            pass

    @contextmanager
    def connection(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = self._open_raw()
        try:
            if immediate:
                for attempt in range(25):
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        break
                    except sqlite3.OperationalError as exc:
                        if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                            if attempt < 24:
                                time.sleep(0.02)
                                continue
                        raise
            yield conn
            if immediate and conn.in_transaction:
                conn.execute("COMMIT;")
        except BaseException:
            if immediate and conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise
        finally:
            self._close_raw(conn)

    def close_all(self) -> None:
        """Close all tracked connections and truncate WAL so Windows handles release cleanly."""
        with self._lock:
            remaining = list(self._open_conns)
            self._open_conns.clear()
        for conn in remaining:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass

        if self.db_path.exists():
            conn = None
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass


DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS contributors (
        github_id INTEGER PRIMARY KEY,
        github_login TEXT NOT NULL,
        avatar_url TEXT,
        auth_tier TEXT NOT NULL,
        reputation_score REAL NOT NULL DEFAULT 0.0,
        verified_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        github_id INTEGER NOT NULL REFERENCES contributors(github_id),
        csrf_token TEXT NOT NULL,
        auth_tier TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY,
        code_verifier TEXT NOT NULL,
        redirect_uri TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_challenges (
        challenge_id TEXT PRIMARY KEY,
        github_login TEXT NOT NULL,
        channel TEXT NOT NULL,
        nonce_token TEXT NOT NULL,
        target_ref TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS bottlenecks (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        title_zh TEXT NOT NULL,
        description TEXT NOT NULL,
        description_zh TEXT NOT NULL,
        spearhead INTEGER NOT NULL DEFAULT 0,
        target_metric TEXT NOT NULL,
        sota_summary TEXT NOT NULL DEFAULT '',
        priority_order INTEGER NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        bottleneck_id TEXT NOT NULL REFERENCES bottlenecks(id),
        title TEXT NOT NULL,
        title_zh TEXT NOT NULL,
        description TEXT NOT NULL,
        description_zh TEXT NOT NULL,
        track TEXT NOT NULL,
        claim_mode TEXT NOT NULL,
        arena_fallback INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'open',
        budget_json TEXT NOT NULL,
        api_signature_json TEXT NOT NULL,
        metrics_json TEXT NOT NULL,
        spec_sha256 TEXT NOT NULL,
        companion_task_id TEXT,
        parent_artifact_addr TEXT,
        readiness_json TEXT,
        created_by_github_id INTEGER REFERENCES contributors(github_id),
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS dag_edges (
        source TEXT NOT NULL,
        target TEXT NOT NULL,
        relation TEXT NOT NULL,
        PRIMARY KEY (source, target, relation)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS leases (
        lease_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        claimant_id INTEGER NOT NULL REFERENCES contributors(github_id),
        mode TEXT NOT NULL,
        agent_name TEXT,
        issue_number INTEGER,
        status TEXT NOT NULL,
        claimed_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        renewals INTEGER NOT NULL DEFAULT 0,
        last_renewed_at TEXT
    );
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_active_exclusive_lease
        ON leases(task_id)
        WHERE mode = 'exclusive_lease' AND status = 'active';
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_active_arena_lease
        ON leases(task_id, claimant_id)
        WHERE mode = 'arena' AND status = 'active';
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_leases_task_status ON leases(task_id, status);
    """,
    """
    CREATE TABLE IF NOT EXISTS submissions (
        submission_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        contributor_id INTEGER NOT NULL REFERENCES contributors(github_id),
        lease_id TEXT REFERENCES leases(lease_id),
        parent_artifact_addr TEXT,
        source_channel TEXT NOT NULL,
        track TEXT NOT NULL,
        agent_name TEXT,
        envelope_json TEXT NOT NULL,
        code_sha256 TEXT NOT NULL,
        status TEXT NOT NULL,
        passed INTEGER,
        failure_code TEXT,
        primary_score REAL,
        sandbox_tier TEXT,
        verdict_json TEXT,
        artifact_addr TEXT,
        created_at TEXT NOT NULL,
        verified_at TEXT
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_submissions_task_created
        ON submissions(task_id, created_at DESC);
    """,
    """
    CREATE TABLE IF NOT EXISTS artifacts (
        artifact_addr TEXT PRIMARY KEY,
        seq_num INTEGER NOT NULL,
        submission_id TEXT NOT NULL REFERENCES submissions(submission_id),
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        contributor_id INTEGER NOT NULL REFERENCES contributors(github_id),
        parent_addr TEXT,
        code_sha256 TEXT NOT NULL,
        spec_sha256 TEXT NOT NULL,
        verdict_sha256 TEXT NOT NULL,
        primary_score REAL NOT NULL,
        metrics_json TEXT NOT NULL,
        budget_report_json TEXT NOT NULL,
        track TEXT NOT NULL,
        registry_path TEXT NOT NULL,
        created_at TEXT NOT NULL,
        falsified INTEGER NOT NULL DEFAULT 0,
        UNIQUE (task_id, seq_num)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS graveyard (
        graveyard_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        submission_id TEXT NOT NULL REFERENCES submissions(submission_id),
        contributor_id INTEGER NOT NULL REFERENCES contributors(github_id),
        failure_code TEXT NOT NULL,
        summary_sanitized TEXT NOT NULL,
        counterexample_sanitized_json TEXT,
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS critiques (
        critique_id TEXT PRIMARY KEY,
        target_artifact_addr TEXT NOT NULL REFERENCES artifacts(artifact_addr),
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        author_github_id INTEGER NOT NULL REFERENCES contributors(github_id),
        claim_type TEXT NOT NULL,
        evidence_payload_json TEXT NOT NULL,
        counterexample_code TEXT,
        status TEXT NOT NULL,
        verdict_json TEXT,
        created_at TEXT NOT NULL,
        resolved_at TEXT
    );
    """,
)


def init_and_seed_db(db: DatabaseManager, settings: Settings) -> None:
    """Create schema DDL and idempotently seed bottlenecks, tasks, and DAG."""
    with db.connection(immediate=True) as conn:
        for stmt in DDL_STATEMENTS:
            conn.execute(stmt)

        existing_tasks = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        if existing_tasks > 0:
            return

        data_dir = settings.resolve_data_dir() if settings.seed_from_data_dir else None
        if data_dir and (data_dir / "tasks.json").is_file() and (data_dir / "bottlenecks.json").is_file():
            _seed_from_data_dir(conn, data_dir)
        else:
            _seed_from_verifier_catalog(conn)


def _seed_from_verifier_catalog(conn: sqlite3.Connection) -> None:
    now_iso = utc_now_iso()
    for bn in DAY1_BOTTLENECKS:
        conn.execute(
            """
            INSERT OR IGNORE INTO bottlenecks
            (id, title, title_zh, description, description_zh, spearhead, target_metric, sota_summary, priority_order)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bn["id"],
                bn["title"],
                bn["title_zh"],
                bn["description"],
                bn["description_zh"],
                1 if bn["spearhead"] else 0,
                bn["target_metric"],
                bn["sota_summary"],
                bn["priority_order"],
            ),
        )

    for spec in list_task_specs():
        conn.execute(
            """
            INSERT OR IGNORE INTO tasks (
                task_id, bottleneck_id, title, title_zh, description, description_zh,
                track, claim_mode, arena_fallback, status,
                budget_json, api_signature_json, metrics_json,
                spec_sha256, companion_task_id, parent_artifact_addr,
                readiness_json, created_by_github_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                spec.task_id,
                spec.bottleneck_id,
                spec.title,
                spec.title_zh,
                spec.description,
                spec.description_zh,
                spec.track,
                spec.claim_mode,
                1 if spec.arena_fallback else 0,
                spec.status,
                spec.budget.model_dump_json(),
                spec.api_signature.model_dump_json(),
                spec.metrics.model_dump_json(),
                spec.spec_sha256,
                spec.companion_task_id,
                spec.parent_artifact_addr,
                None,
                None,
                now_iso,
            ),
        )

    for src, dst, rel in DAY1_DAG_EDGES:
        conn.execute(
            "INSERT OR IGNORE INTO dag_edges (source, target, relation) VALUES (?, ?, ?)",
            (src, dst, rel),
        )


def _seed_from_data_dir(conn: sqlite3.Connection, data_dir: Path) -> None:
    now_iso = utc_now_iso()
    bn_doc = json.loads((data_dir / "bottlenecks.json").read_text(encoding="utf-8"))
    for idx, bn in enumerate(bn_doc.get("bottlenecks", []), start=1):
        conn.execute(
            """
            INSERT OR IGNORE INTO bottlenecks
            (id, title, title_zh, description, description_zh, spearhead, target_metric, sota_summary, priority_order)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bn["id"],
                bn["title"],
                bn["title_zh"],
                bn["description"],
                bn["description_zh"],
                1 if bn.get("spearhead") else 0,
                bn["target_metric"],
                bn.get("sota_summary", ""),
                idx,
            ),
        )

    tasks_doc = json.loads((data_dir / "tasks.json").read_text(encoding="utf-8"))
    for t in tasks_doc.get("tasks", []):
        conn.execute(
            """
            INSERT OR IGNORE INTO tasks (
                task_id, bottleneck_id, title, title_zh, description, description_zh,
                track, claim_mode, arena_fallback, status,
                budget_json, api_signature_json, metrics_json,
                spec_sha256, companion_task_id, parent_artifact_addr,
                readiness_json, created_by_github_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                t["task_id"],
                t["bottleneck_id"],
                t["title"],
                t["title_zh"],
                t["description"],
                t["description_zh"],
                t["track"],
                t["claim_mode"],
                1 if t.get("arena_fallback", True) else 0,
                t.get("status", "open"),
                json.dumps(t["budget"]),
                json.dumps(t["api_signature"]),
                json.dumps(t["metrics"]),
                t["spec_sha256"],
                t.get("companion_task_id"),
                t.get("parent_artifact_addr"),
                None,
                None,
                now_iso,
            ),
        )

    dag_path = data_dir / "dag.json"
    if dag_path.is_file():
        dag_doc = json.loads(dag_path.read_text(encoding="utf-8"))
        for edge in dag_doc.get("edges", []):
            conn.execute(
                "INSERT OR IGNORE INTO dag_edges (source, target, relation) VALUES (?, ?, ?)",
                (edge["source"], edge["target"], edge["relation"]),
            )
    else:
        for src, dst, rel in DAY1_DAG_EDGES:
            conn.execute(
                "INSERT OR IGNORE INTO dag_edges (source, target, relation) VALUES (?, ?, ?)",
                (src, dst, rel),
            )


def upsert_contributor(
    conn: sqlite3.Connection,
    *,
    github_id: int,
    github_login: str,
    avatar_url: str | None,
    auth_tier: str,
) -> None:
    now_iso = utc_now_iso()
    conn.execute(
        """
        INSERT INTO contributors (
            github_id, github_login, avatar_url, auth_tier, created_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(github_id) DO UPDATE SET
            github_login = excluded.github_login,
            avatar_url = COALESCE(excluded.avatar_url, contributors.avatar_url),
            auth_tier = excluded.auth_tier,
            last_seen_at = excluded.last_seen_at
        """,
        (github_id, github_login, avatar_url, auth_tier, now_iso, now_iso),
    )


def recompute_task_status(conn: sqlite3.Connection, task_id: str) -> str:
    """Derive canonical task status from active leases and non-falsified artifacts."""
    row = conn.execute("SELECT status FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if row is None:
        return "open"
    current_status = row["status"]
    solved = conn.execute(
        "SELECT 1 FROM artifacts WHERE task_id = ? AND falsified = 0 LIMIT 1",
        (task_id,),
    ).fetchone()
    if solved is not None:
        new_status = "solved"
    else:
        now_iso = utc_now_iso()
        active_modes = [
            r["mode"]
            for r in conn.execute(
                "SELECT mode FROM leases WHERE task_id = ? AND status = 'active' AND expires_at > ?",
                (task_id, now_iso),
            ).fetchall()
        ]
        if "exclusive_lease" in active_modes:
            new_status = "leased"
        elif "arena" in active_modes:
            new_status = "arena"
        elif current_status == "proposed":
            new_status = "proposed"
        else:
            new_status = "open"
    if new_status != current_status:
        conn.execute("UPDATE tasks SET status = ? WHERE task_id = ?", (new_status, task_id))
    return new_status


def expire_stale_leases(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    now_iso: str | None = None,
) -> list[str]:
    """Mark expired active leases as 'expired' and refresh affected task statuses."""
    ts = now_iso or utc_now_iso()
    if task_id is not None:
        expired_rows = conn.execute(
            "SELECT lease_id, task_id FROM leases WHERE task_id = ? AND status = 'active' AND expires_at <= ?",
            (task_id, ts),
        ).fetchall()
    else:
        expired_rows = conn.execute(
            "SELECT lease_id, task_id FROM leases WHERE status = 'active' AND expires_at <= ?",
            (ts,),
        ).fetchall()

    if not expired_rows:
        return []

    affected_tasks: set[str] = set()
    for r in expired_rows:
        conn.execute(
            "UPDATE leases SET status = 'expired' WHERE lease_id = ? AND status = 'active'",
            (r["lease_id"],),
        )
        affected_tasks.add(r["task_id"])

    for tid in affected_tasks:
        recompute_task_status(conn, tid)
    return [r["lease_id"] for r in expired_rows]


def expire_stale_if_needed(db: DatabaseManager, task_id: str | None = None) -> None:
    """Fast read check: only opens a BEGIN IMMEDIATE write transaction if stale active leases exist."""
    now_iso = utc_now_iso()
    with db.connection() as conn:
        if task_id is not None:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM leases WHERE task_id = ? AND status = 'active' AND expires_at <= ?",
                (task_id, now_iso),
            ).fetchone()[0]
        else:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM leases WHERE status = 'active' AND expires_at <= ?",
                (now_iso,),
            ).fetchone()[0]
    if cnt > 0:
        with db.connection(immediate=True) as conn:
            expire_stale_leases(conn, task_id=task_id, now_iso=now_iso)


def _format_lease_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "lease_id": row["lease_id"],
        "task_id": row["task_id"],
        "claimant_id": int(row["claimant_id"]),
        "claimant_login": row["claimant_login"],
        "mode": row["mode"],
        "agent_name": row["agent_name"],
        "issue_number": int(row["issue_number"]) if row["issue_number"] is not None else None,
        "status": row["status"],
        "claimed_at": row["claimed_at"],
        "expires_at": row["expires_at"],
        "renewals": int(row["renewals"]),
        "last_renewed_at": row["last_renewed_at"],
    }


def fetch_lease_by_id(conn: sqlite3.Connection, lease_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT l.*, c.github_login AS claimant_login
        FROM leases l
        JOIN contributors c ON l.claimant_id = c.github_id
        WHERE l.lease_id = ?
        """,
        (lease_id,),
    ).fetchone()
    return _format_lease_row(row) if row is not None else None


def claim_task_atomic(
    db: DatabaseManager,
    *,
    task_id: str,
    claimant_id: int,
    requested_mode: str,
    agent_name: str | None,
    ttl_seconds: int | None,
    settings: Settings,
) -> dict[str, Any]:
    mode = "exclusive_lease" if requested_mode == "exclusive" else requested_mode
    if mode not in ("exclusive_lease", "arena"):
        raise HTTPException(status_code=422, detail="mode must be 'exclusive_lease', 'exclusive', or 'arena'")

    if ttl_seconds is not None and (isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int)):
        raise HTTPException(status_code=422, detail="ttl_seconds must be an integer")
    ttl = ttl_seconds if ttl_seconds is not None else settings.default_lease_ttl_hours * 3600
    if ttl < 1 or ttl > 7 * 24 * 3600:
        raise HTTPException(status_code=422, detail="ttl_seconds must be between 1 and 604800")

    now = utc_now()
    now_iso = to_iso_z(now)
    expires_iso = to_iso_z(now + timedelta(seconds=ttl))
    lease_id = f"lease-{uuid.uuid4().hex[:12]}"

    with db.connection(immediate=True) as conn:
        expire_stale_leases(conn, task_id=task_id, now_iso=now_iso)
        task_row = conn.execute(
            "SELECT task_id, claim_mode, arena_fallback, status FROM tasks WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        if task_row is None:
            raise HTTPException(status_code=404, detail=f"Task {task_id!r} not found")

        active_leases = conn.execute(
            "SELECT lease_id, claimant_id, mode FROM leases WHERE task_id = ? AND status = 'active' AND expires_at > ?",
            (task_id, now_iso),
        ).fetchall()

        if mode == "exclusive_lease":
            if task_row["claim_mode"] == "arena":
                raise HTTPException(status_code=409, detail=f"Task {task_id!r} is arena-only")
            if any(r["mode"] == "arena" for r in active_leases):
                raise HTTPException(status_code=409, detail=f"Task {task_id!r} has active arena leases")
            if any(r["mode"] == "exclusive_lease" for r in active_leases):
                raise HTTPException(status_code=409, detail=f"Task {task_id!r} already has an active exclusive lease")
        else:
            if task_row["claim_mode"] != "arena" and not bool(task_row["arena_fallback"]):
                raise HTTPException(status_code=409, detail=f"Task {task_id!r} does not allow arena mode")
            if any(r["mode"] == "exclusive_lease" for r in active_leases):
                raise HTTPException(status_code=409, detail=f"Task {task_id!r} is exclusively leased")
            if any(r["mode"] == "arena" and int(r["claimant_id"]) == claimant_id for r in active_leases):
                raise HTTPException(status_code=409, detail="Contributor already holds an active arena lease on this task")

        clean_agent = (
            sanitize_untrusted_text(agent_name.strip(), max_len=128).strip() or None
            if isinstance(agent_name, str) and agent_name.strip()
            else None
        )
        try:
            conn.execute(
                """
                INSERT INTO leases (
                    lease_id, task_id, claimant_id, mode, agent_name, issue_number,
                    status, claimed_at, expires_at, renewals, last_renewed_at
                ) VALUES (?, ?, ?, ?, ?, NULL, 'active', ?, ?, 0, NULL)
                """,
                (lease_id, task_id, claimant_id, mode, clean_agent, now_iso, expires_iso),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Lease conflict") from exc

        recompute_task_status(conn, task_id)
        lease = fetch_lease_by_id(conn, lease_id)
        assert lease is not None
        return lease


def renew_lease_atomic(
    db: DatabaseManager,
    *,
    lease_id: str,
    actor_github_id: int,
    ttl_seconds: int | None,
    settings: Settings,
) -> dict[str, Any]:
    if ttl_seconds is not None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise HTTPException(status_code=422, detail="ttl_seconds must be an integer")
        if ttl_seconds < 1 or ttl_seconds > 7 * 24 * 3600:
            raise HTTPException(status_code=422, detail="ttl_seconds must be between 1 and 604800")

    now = utc_now()
    now_iso = to_iso_z(now)

    with db.connection(immediate=True) as conn:
        row = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Lease {lease_id!r} not found")
        if int(row["claimant_id"]) != actor_github_id:
            raise HTTPException(status_code=403, detail="Only the lease owner can renew this lease")
        expire_stale_leases(conn, task_id=row["task_id"], now_iso=now_iso)
        refreshed = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if refreshed is None or refreshed["status"] != "active":
            raise HTTPException(status_code=409, detail="Lease is not active")
        if int(refreshed["renewals"]) >= settings.max_lease_renewals:
            raise HTTPException(
                status_code=409,
                detail=f"Renewal limit ({settings.max_lease_renewals}) reached",
            )
        if ttl_seconds is not None:
            ttl = ttl_seconds
        else:
            anchor_iso = refreshed["last_renewed_at"] or refreshed["claimed_at"]
            prev_ttl = int(round((parse_iso(refreshed["expires_at"]) - parse_iso(anchor_iso)).total_seconds()))
            ttl = min(7 * 24 * 3600, prev_ttl) if prev_ttl >= 1 else settings.default_lease_ttl_hours * 3600
        new_expires_iso = to_iso_z(now + timedelta(seconds=ttl))
        conn.execute(
            """
            UPDATE leases
            SET renewals = renewals + 1,
                expires_at = ?,
                last_renewed_at = ?
            WHERE lease_id = ? AND status = 'active'
            """,
            (new_expires_iso, now_iso, lease_id),
        )
        lease = fetch_lease_by_id(conn, lease_id)
        assert lease is not None
        return lease


def release_lease_atomic(
    db: DatabaseManager,
    *,
    lease_id: str,
    actor_github_id: int,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    with db.connection(immediate=True) as conn:
        row = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Lease {lease_id!r} not found")
        if int(row["claimant_id"]) != actor_github_id:
            raise HTTPException(status_code=403, detail="Only the lease owner can release this lease")
        expire_stale_leases(conn, task_id=row["task_id"], now_iso=now_iso)
        refreshed = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if refreshed is None or refreshed["status"] != "active":
            raise HTTPException(status_code=409, detail="Lease is already inactive")
        conn.execute(
            "UPDATE leases SET status = 'released' WHERE lease_id = ? AND status = 'active'",
            (lease_id,),
        )
        recompute_task_status(conn, row["task_id"])
        lease = fetch_lease_by_id(conn, lease_id)
        assert lease is not None
        return lease


def _best_artifact_by_task(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    task_dirs = {
        r["task_id"]: json.loads(r["metrics_json"]).get("direction", "max")
        for r in conn.execute("SELECT task_id, metrics_json FROM tasks").fetchall()
    }
    rows = conn.execute(
        """
        SELECT a.artifact_addr, a.task_id, a.primary_score, a.created_at, a.budget_report_json
        FROM artifacts a
        WHERE a.falsified = 0
        ORDER BY a.created_at ASC
        """
    ).fetchall()
    best: dict[str, dict[str, Any]] = {}
    for r in rows:
        tid = r["task_id"]
        direction = task_dirs.get(tid, "max")
        score = float(r["primary_score"])
        fp = project_resource_footprint(json.loads(r["budget_report_json"]))
        cur = best.get(tid)
        if cur is None:
            best[tid] = {
                "artifact_addr": r["artifact_addr"],
                "primary_score": score,
                "runtime_ms": fp["runtime_ms"],
            }
            continue
        better = (
            (score < cur["primary_score"])
            if direction == "min"
            else (score > cur["primary_score"])
        )
        if better or (score == cur["primary_score"] and fp["runtime_ms"] < cur["runtime_ms"]):
            best[tid] = {
                "artifact_addr": r["artifact_addr"],
                "primary_score": score,
                "runtime_ms": fp["runtime_ms"],
            }
    return best


def fetch_tasks_list(
    conn: sqlite3.Connection,
    *,
    bottleneck_id: str | None = None,
    track: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    now = utc_now()
    now_iso = to_iso_z(now)
    since_24h = to_iso_z(now - timedelta(hours=24))
    best_by_task = _best_artifact_by_task(conn)

    active_leases_rows = conn.execute(
        """
        SELECT l.lease_id, l.task_id, l.claimant_id, l.mode, c.github_login AS claimant_login
        FROM leases l
        JOIN contributors c ON l.claimant_id = c.github_id
        WHERE l.status = 'active' AND l.expires_at > ?
        ORDER BY l.claimed_at ASC
        """,
        (now_iso,),
    ).fetchall()
    exclusive_by_task: dict[str, sqlite3.Row] = {}
    lease_count_by_task: dict[str, int] = {}
    for lr in active_leases_rows:
        tid = lr["task_id"]
        lease_count_by_task[tid] = lease_count_by_task.get(tid, 0) + 1
        if lr["mode"] == "exclusive_lease" and tid not in exclusive_by_task:
            exclusive_by_task[tid] = lr

    sub_counts_rows = conn.execute(
        "SELECT task_id, COUNT(*) AS cnt FROM submissions WHERE created_at >= ? GROUP BY task_id",
        (since_24h,),
    ).fetchall()
    sub_count_by_task = {r["task_id"]: int(r["cnt"]) for r in sub_counts_rows}

    query = "SELECT * FROM tasks WHERE 1=1"
    params: list[Any] = []
    if bottleneck_id:
        query += " AND bottleneck_id = ?"
        params.append(bottleneck_id)
    if track:
        query += " AND track = ?"
        params.append(track)
    if status:
        query += " AND status = ?"
        params.append(status)
    query += " ORDER BY bottleneck_id ASC, task_id ASC"

    tasks_out: list[dict[str, Any]] = []
    for row in conn.execute(query, params).fetchall():
        tid = row["task_id"]
        metrics = json.loads(row["metrics_json"])
        best = best_by_task.get(tid)
        metrics["sota_value"] = best["primary_score"] if best else metrics.get("sota_value")
        excl = exclusive_by_task.get(tid)
        crowding = lease_count_by_task.get(tid, 0) + sub_count_by_task.get(tid, 0)
        tasks_out.append(
            {
                "task_id": tid,
                "bottleneck_id": row["bottleneck_id"],
                "title": row["title"],
                "title_zh": row["title_zh"],
                "description": row["description"],
                "description_zh": row["description_zh"],
                "track": row["track"],
                "claim_mode": row["claim_mode"],
                "arena_fallback": bool(row["arena_fallback"]),
                "status": row["status"],
                "active_lease_id": excl["lease_id"] if excl else None,
                "active_claimant_login": excl["claimant_login"] if excl else None,
                "active_claimant_id": int(excl["claimant_id"]) if excl else None,
                "crowding_score": crowding,
                "budget": json.loads(row["budget_json"]),
                "api_signature": json.loads(row["api_signature_json"]),
                "metrics": metrics,
                "spec_sha256": row["spec_sha256"],
                "companion_task_id": row["companion_task_id"],
                "parent_artifact_addr": row["parent_artifact_addr"],
            }
        )
    return tasks_out


def fetch_bottlenecks_section(conn: sqlite3.Connection) -> dict[str, Any]:
    now_iso = utc_now_iso()
    bn_rows = conn.execute("SELECT * FROM bottlenecks ORDER BY priority_order ASC").fetchall()
    task_rows = conn.execute("SELECT task_id, bottleneck_id, status FROM tasks ORDER BY task_id ASC").fetchall()
    best_by_task = _best_artifact_by_task(conn)

    tasks_by_bn: dict[str, list[sqlite3.Row]] = {}
    for tr in task_rows:
        tasks_by_bn.setdefault(tr["bottleneck_id"], []).append(tr)

    items: list[dict[str, Any]] = []
    for bn in bn_rows:
        bid = bn["id"]
        tlist = tasks_by_bn.get(bid, [])
        tids = [t["task_id"] for t in tlist]
        solved_cnt = sum(1 for t in tlist if t["status"] == "solved" or t["task_id"] in best_by_task)
        progress = round((solved_cnt / max(1, len(tlist))) * 100.0, 2) if tlist else 0.0
        sota_parts = [
            f"{tid}: {best_by_task[tid]['primary_score']:.4g}"
            for tid in tids
            if tid in best_by_task
        ]
        items.append(
            {
                "id": bid,
                "title": bn["title"],
                "title_zh": bn["title_zh"],
                "description": bn["description"],
                "description_zh": bn["description_zh"],
                "spearhead": bool(bn["spearhead"]),
                "target_metric": bn["target_metric"],
                "sota_summary": ", ".join(sota_parts) if sota_parts else (bn["sota_summary"] or ""),
                "task_ids": tids,
                "progress_pct": progress,
            }
        )

    return {
        "schema_version": "openrsi.bottlenecks.v1",
        "updated_at": now_iso,
        "bottlenecks": items,
    }


def fetch_dag_section(conn: sqlite3.Connection) -> dict[str, Any]:
    now_iso = utc_now_iso()
    best_by_task = _best_artifact_by_task(conn)
    task_rows = conn.execute("SELECT * FROM tasks ORDER BY bottleneck_id ASC, task_id ASC").fetchall()
    nodes: list[dict[str, Any]] = []
    for tr in task_rows:
        tid = tr["task_id"]
        best = best_by_task.get(tid)
        nodes.append(
            {
                "id": tid,
                "task_id": tid,
                "bottleneck_id": tr["bottleneck_id"],
                "label": tr["title"],
                "label_zh": tr["title_zh"],
                "status": tr["status"],
                "track": tr["track"],
                "sota_score": best["primary_score"] if best else None,
                "artifact_addr": best["artifact_addr"] if best else None,
            }
        )
    edges = [
        {"source": r["source"], "target": r["target"], "relation": r["relation"]}
        for r in conn.execute("SELECT source, target, relation FROM dag_edges ORDER BY source, target").fetchall()
    ]
    return {
        "schema_version": "openrsi.dag.v1",
        "updated_at": now_iso,
        "nodes": nodes,
        "edges": edges,
    }


def fetch_leases_section(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    task_id: str | None = None,
    status: str | None = None,
    claimant_id: int | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    query = """
        SELECT l.*, c.github_login AS claimant_login
        FROM leases l
        JOIN contributors c ON l.claimant_id = c.github_id
        WHERE 1=1
    """
    params: list[Any] = []
    if task_id:
        query += " AND l.task_id = ?"
        params.append(task_id)
    if status:
        query += " AND l.status = ?"
        params.append(status)
    if claimant_id is not None:
        query += " AND l.claimant_id = ?"
        params.append(claimant_id)
    query += " ORDER BY l.claimed_at DESC"
    rows = conn.execute(query, params).fetchall()
    return {
        "schema_version": "openrsi.leases.v1",
        "updated_at": now_iso,
        "default_ttl_hours": settings.default_lease_ttl_hours,
        "max_renewals": settings.max_lease_renewals,
        "leases": [_format_lease_row(r) for r in rows],
    }


def compute_leaderboard(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    bottleneck_id: str | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    query = """
        SELECT a.*, c.github_login AS contributor_login, t.metrics_json AS task_metrics_json,
               t.bottleneck_id AS bottleneck_id
        FROM artifacts a
        JOIN contributors c ON a.contributor_id = c.github_id
        JOIN tasks t ON a.task_id = t.task_id
        WHERE a.falsified = 0
    """
    params: list[Any] = []
    if task_id:
        query += " AND a.task_id = ?"
        params.append(task_id)
    if bottleneck_id:
        query += " AND t.bottleneck_id = ?"
        params.append(bottleneck_id)
    query += " ORDER BY a.created_at ASC"

    rows = conn.execute(query, params).fetchall()
    by_task: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        tid = r["task_id"]
        task_metrics = json.loads(r["task_metrics_json"])
        direction = task_metrics.get("direction", "max")
        raw_metrics = json.loads(r["metrics_json"])
        secondary: dict[str, float | int | bool] = {}
        for k, v in raw_metrics.items():
            if isinstance(v, bool):
                secondary[str(k)] = v
            elif isinstance(v, int):
                secondary[str(k)] = v
            elif isinstance(v, float) and math.isfinite(v):
                secondary[str(k)] = v
        footprint = project_resource_footprint(json.loads(r["budget_report_json"]))
        entry = {
            "task_id": tid,
            "artifact_addr": r["artifact_addr"],
            "submission_id": r["submission_id"],
            "contributor_id": int(r["contributor_id"]),
            "contributor_login": r["contributor_login"],
            "track": r["track"],
            "primary_score": float(r["primary_score"]),
            "secondary_metrics": secondary,
            "resource_footprint": footprint,
            "is_sota": False,
            "is_pareto": False,
            "verified_at": r["created_at"],
            "_direction": direction,
        }
        by_task.setdefault(tid, []).append(entry)

    pareto_frontiers: dict[str, list[str]] = {}
    all_entries: list[dict[str, Any]] = []

    for tid, items in by_task.items():
        direction = items[0]["_direction"]
        # Determine SOTA
        best_idx = 0
        for idx in range(1, len(items)):
            cur = items[idx]
            best = items[best_idx]
            if direction == "min":
                better = cur["primary_score"] < best["primary_score"]
            else:
                better = cur["primary_score"] > best["primary_score"]
            if better or (
                cur["primary_score"] == best["primary_score"]
                and cur["resource_footprint"]["runtime_ms"] < best["resource_footprint"]["runtime_ms"]
            ):
                best_idx = idx
        items[best_idx]["is_sota"] = True

        # Determine Pareto frontier (minimize oriented score + runtime_ms + optional bytes/calls)
        def _vec(item: dict[str, Any]) -> tuple[float, float, int, int]:
            score_obj = item["primary_score"] if direction == "min" else -item["primary_score"]
            fp = item["resource_footprint"]
            return (
                score_obj,
                float(fp.get("runtime_ms", 0.0)),
                int(fp.get("bytes", 0)),
                int(fp.get("calls", 0)),
            )

        vectors = [_vec(it) for it in items]
        frontier_addrs: list[str] = []
        for i, vi in enumerate(vectors):
            dominated = False
            for j, vj in enumerate(vectors):
                if i == j:
                    continue
                if all(vj[k] <= vi[k] for k in range(4)) and any(vj[k] < vi[k] for k in range(4)):
                    dominated = True
                    break
            if not dominated:
                items[i]["is_pareto"] = True
                frontier_addrs.append(items[i]["artifact_addr"])
        pareto_frontiers[tid] = frontier_addrs

        for item in items:
            item.pop("_direction", None)
            all_entries.append(item)

    all_entries.sort(key=lambda e: (e["task_id"], not e["is_sota"], e["verified_at"]))
    return {
        "schema_version": "openrsi.leaderboard.v1",
        "updated_at": now_iso,
        "entries": all_entries,
        "pareto_frontiers": pareto_frontiers,
    }


def fetch_artifacts_section(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    contributor_id: int | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    query = """
        SELECT a.*, c.github_login AS contributor_login
        FROM artifacts a
        JOIN contributors c ON a.contributor_id = c.github_id
        WHERE 1=1
    """
    params: list[Any] = []
    if task_id:
        query += " AND a.task_id = ?"
        params.append(task_id)
    if contributor_id is not None:
        query += " AND a.contributor_id = ?"
        params.append(contributor_id)
    query += " ORDER BY a.created_at DESC"
    rows = conn.execute(query, params).fetchall()

    critiques_rows = conn.execute(
        "SELECT critique_id, target_artifact_addr FROM critiques ORDER BY created_at ASC"
    ).fetchall()
    cids_by_addr: dict[str, list[str]] = {}
    for cr in critiques_rows:
        cids_by_addr.setdefault(cr["target_artifact_addr"], []).append(cr["critique_id"])

    artifacts_out: list[dict[str, Any]] = []
    for r in rows:
        raw_metrics = json.loads(r["metrics_json"])
        clean_metrics: dict[str, float | int | bool] = {}
        for k, v in raw_metrics.items():
            if isinstance(v, (bool, int)):
                clean_metrics[str(k)] = v
            elif isinstance(v, float) and math.isfinite(v):
                clean_metrics[str(k)] = v
        artifacts_out.append(
            {
                "artifact_addr": r["artifact_addr"],
                "task_id": r["task_id"],
                "submission_id": r["submission_id"],
                "contributor_id": int(r["contributor_id"]),
                "contributor_login": r["contributor_login"],
                "parent_addr": r["parent_addr"],
                "code_sha256": r["code_sha256"],
                "spec_sha256": r["spec_sha256"],
                "verdict_sha256": r["verdict_sha256"],
                "primary_score": float(r["primary_score"]),
                "metrics": clean_metrics,
                "registry_path": r["registry_path"],
                "created_at": r["created_at"],
                "falsified": bool(r["falsified"]),
                "critique_ids": cids_by_addr.get(r["artifact_addr"], []),
            }
        )

    return {
        "schema_version": "openrsi.artifacts.v1",
        "updated_at": now_iso,
        "artifacts": artifacts_out,
    }


def fetch_graveyard_section(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    failure_code: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    query = """
        SELECT g.*, c.github_login AS contributor_login
        FROM graveyard g
        JOIN contributors c ON g.contributor_id = c.github_id
        WHERE 1=1
    """
    params: list[Any] = []
    if task_id:
        query += " AND g.task_id = ?"
        params.append(task_id)
    if failure_code:
        query += " AND g.failure_code = ?"
        params.append(failure_code)
    query += " ORDER BY g.created_at DESC"
    if limit is not None and limit > 0:
        query += " LIMIT ?"
        params.append(limit)
    rows = conn.execute(query, params).fetchall()
    entries = [
        {
            "graveyard_id": r["graveyard_id"],
            "task_id": r["task_id"],
            "submission_id": r["submission_id"],
            "contributor_id": int(r["contributor_id"]),
            "contributor_login": r["contributor_login"],
            "failure_code": r["failure_code"],
            "summary_sanitized": r["summary_sanitized"][:2000],
            "counterexample_sanitized": (
                json.loads(r["counterexample_sanitized_json"])
                if r["counterexample_sanitized_json"]
                else None
            ),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    return {
        "schema_version": "openrsi.graveyard.v1",
        "updated_at": now_iso,
        "entries": entries,
    }


def fetch_submissions_recent_section(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    contributor_id: int | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    capped_limit = max(1, min(100, limit))
    query = """
        SELECT s.*, c.github_login AS contributor_login
        FROM submissions s
        JOIN contributors c ON s.contributor_id = c.github_id
        WHERE s.status IN ('passed', 'failed') AND s.verified_at IS NOT NULL
    """
    params: list[Any] = []
    if task_id:
        query += " AND s.task_id = ?"
        params.append(task_id)
    if contributor_id is not None:
        query += " AND s.contributor_id = ?"
        params.append(contributor_id)
    query += " ORDER BY s.verified_at DESC LIMIT ?"
    params.append(capped_limit)
    rows = conn.execute(query, params).fetchall()
    items = [
        {
            "submission_id": r["submission_id"],
            "task_id": r["task_id"],
            "contributor_id": int(r["contributor_id"]),
            "contributor_login": r["contributor_login"],
            "track": r["track"],
            "source_channel": r["source_channel"],
            "passed": bool(r["passed"]),
            "failure_code": r["failure_code"] or "INTERNAL_ERROR",
            "primary_score": float(r["primary_score"]) if r["primary_score"] is not None else 0.0,
            "artifact_addr": r["artifact_addr"],
            "sandbox_tier": r["sandbox_tier"] or "subprocess_watchdog",
            "verified_at": r["verified_at"],
        }
        for r in rows
    ]
    return {
        "schema_version": "openrsi.submissions_recent.v1",
        "updated_at": now_iso,
        "submissions": items,
    }


def fetch_status_section(conn: sqlite3.Connection) -> dict[str, Any]:
    now_iso = utc_now_iso()
    bn_cnt = conn.execute("SELECT COUNT(*) FROM bottlenecks").fetchone()[0]
    tasks_total = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
    tasks_open = conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'open'").fetchone()[0]
    active_leases = conn.execute(
        "SELECT COUNT(*) FROM leases WHERE status = 'active' AND expires_at > ?",
        (now_iso,),
    ).fetchone()[0]
    verified_artifacts = conn.execute(
        "SELECT COUNT(*) FROM artifacts WHERE falsified = 0"
    ).fetchone()[0]
    graveyard_entries = conn.execute("SELECT COUNT(*) FROM graveyard").fetchone()[0]
    critiques_cnt = conn.execute("SELECT COUNT(*) FROM critiques").fetchone()[0]
    return {
        "schema_version": "openrsi.status.v1",
        "updated_at": now_iso,
        "ledger_commit": "live-sqlite",
        "platform_mode": "live",
        "counts": {
            "bottlenecks": int(bn_cnt),
            "tasks_total": int(tasks_total),
            "tasks_open": int(tasks_open),
            "active_leases": int(active_leases),
            "verified_artifacts": int(verified_artifacts),
            "graveyard_entries": int(graveyard_entries),
            "critiques": int(critiques_cnt),
        },
        "verifier_versions": {
            "kernel": f"openrsi-verifier=={VERIFIER_VERSION}",
            "sandbox_image": "openrsi-sandbox:py312",
            "lean_toolchain": "leanprover/lean4:v4.36.0",
        },
    }


def build_snapshot(db: DatabaseManager, settings: Settings) -> dict[str, Any]:
    """Build complete 9-section snapshot matching schemas/ledger.schema.json 1:1."""
    expire_stale_if_needed(db)
    with db.connection() as conn:
        tasks_list = fetch_tasks_list(conn)
        return {
            "status": fetch_status_section(conn),
            "bottlenecks": fetch_bottlenecks_section(conn),
            "dag": fetch_dag_section(conn),
            "tasks": {
                "schema_version": "openrsi.tasks.v1",
                "updated_at": utc_now_iso(),
                "tasks": tasks_list,
            },
            "leases": fetch_leases_section(conn, settings),
            "leaderboard": compute_leaderboard(conn),
            "artifacts": fetch_artifacts_section(conn),
            "graveyard": fetch_graveyard_section(conn),
            "submissions_recent": fetch_submissions_recent_section(conn, limit=100),
        }
