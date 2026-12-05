"""Dual-mode OpenRSI client (Live Server API + GitHub-Native Static/IssueOps + Local Verifier)."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from openrsi_byoa.untrusted import sanitize_untrusted_text

BYOA_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BYOA_DIR.parent
DEFAULT_PAGES_URL = "https://20171806011.github.io/openrsi/"
DEFAULT_REPO_OWNER = "20171806011"
DEFAULT_REPO_NAME = "openrsi"
DEFAULT_HEALTH_TIMEOUT_MS = 2500

_BOTTLENECK_CATALOG: list[dict[str, Any]] = [
    {
        "id": "B1",
        "title": "Long-Context (>1M) & Memory Wall",
        "title_zh": "超长上下文（>1M）与内存墙",
        "description": "KV cache compression, O(1) associative recall, sparse routing, and formal polytope error bounds.",
        "description_zh": "KV 缓存压缩、O(1) 联想记忆、稀疏块路由与形式化多胞体误差界。",
        "spearhead": True,
        "target_metric": "2-bit KV r>=0.90, O(1) recall cos>=0.88, <=1% blocks, variance<=0.25",
        "sota_summary": "Day-1 spearhead active",
    },
    {
        "id": "B2",
        "title": "Continual Learning & Stability-Plasticity",
        "title_zh": "持续学习与稳定性-可塑性权衡",
        "description": "Sequential task adaptation with bounded auxiliary memory and minimal forgetting.",
        "description_zh": "有限辅助内存下的多任务序列适应与极低灾难性遗忘。",
        "spearhead": False,
        "target_metric": "continual_score >= 0.80 (avg_acc >= 0.85, forgetting <= 0.05)",
        "sota_summary": "Baseline calibrated",
    },
    {
        "id": "B3",
        "title": "Deep Reasoning Loop Efficiency",
        "title_zh": "深度推理循环效率",
        "description": "Bounded-step state-space search and verification-guided reasoning.",
        "description_zh": "有界步数状态空间搜索与可验证推理。",
        "spearhead": False,
        "target_metric": "solve_rate >= 0.90 within <= 48 steps",
        "sota_summary": "Baseline calibrated",
    },
    {
        "id": "B4",
        "title": "Sample-Efficient Optimization",
        "title_zh": "高样本效率优化",
        "description": "Quasi-Newton / second-order optimization under strict gradient oracle query budgets.",
        "description_zh": "严格梯度预言机调用预算下的拟牛顿与二阶优化。",
        "spearhead": False,
        "target_metric": "worst_rel_gap <= 1e-4 within <= 80 grad_oracle calls",
        "sota_summary": "Baseline calibrated",
    },
    {
        "id": "B5",
        "title": "Length Extrapolation & Generalization",
        "title_zh": "长度外推与泛化",
        "description": "Learn finite-state transition dynamics on L<=16 and extrapolate to L=1024.",
        "description_zh": "在短序列 L<=16 上学习有限状态转移并外推至 L=1024。",
        "spearhead": False,
        "target_metric": "min_extrap_accuracy >= 0.95 up to L=1024",
        "sota_summary": "Baseline calibrated",
    },
    {
        "id": "B6",
        "title": "Exact Low-Rank Bilinear Tensor Decomposition",
        "title_zh": "精确低秩双线性张量分解",
        "description": "Zero-tolerance rational bilinear decompositions for <3,3,3>, <3,4,5>, and <4,4,4>.",
        "description_zh": "<3,3,3>、<3,4,5> 与 <4,4,4> 矩阵乘法张量的零容差精确有理数分解。",
        "spearhead": False,
        "target_metric": "total_rank <= 120 (exact Fraction match)",
        "sota_summary": "Baseline calibrated",
    },
]

_TASK_ID_RE = re.compile(r"^[a-z0-9-]+$")
_ARTIFACT_ADDR_RE = re.compile(r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$")
_DIGIT_RE = re.compile(r"\d")
_METRIC_OP_RE = re.compile(r"(<=|>=|==|<|>|%|\baccuracy\b|\brecall\b|\bgap\b|\bkl\b|\bpearson\b|\bvariance\b|\brank\b|\bscore\b)", re.IGNORECASE)
_SLOP_VAGUE_RE = re.compile(
    r"\b(smarter|better overall|improve quality|good performance|nice|tbd|todo|lorem ipsum|placeholder|n/a|to be determined|higher quality|general improvement)\b",
    re.IGNORECASE,
)
_BUDGET_UNIT_RE = re.compile(
    r"(?:\b|(?<=\d))(?:mb|gb|kb|bytes?|b|s|sec|seconds?|ms|calls?|steps?|iters?|rank|k)\b"
    r"|(?<=\d)\s*%"
    r"|\b(?:time_limit_s|memory_mb|max_bytes|max_calls|max_steps|max_k|max_rank)\b",
    re.IGNORECASE,
)
_UNBOUNDED_RE = re.compile(r"\b(unlimited|unbounded|infinite|no limit)\b", re.IGNORECASE)
_SLOP_ORACLE_RE = re.compile(
    r"\b(llm judge|llm-as-a-judge|gpt-4|human review|manual grading|subjective|vibes|self-reported|tbd|todo|lorem ipsum|placeholder|n/a)\b",
    re.IGNORECASE,
)
_PLACEHOLDER_SLOP_RE = re.compile(r"\b(tbd|todo|lorem ipsum|placeholder|n/a)\b", re.IGNORECASE)
_GATE_PLACEHOLDER_RE = re.compile(
    r"\[(?:DELIM_STRIPPED|DELIM_PREFIX_STRIPPED|STRIPPED_MARKER|REDACTED_PATH|HOST_PATH)\]_?",
    re.IGNORECASE,
)
_ACTIVE_INJECTION_RE = re.compile(
    r"<\s*/?\s*(?:script|iframe|svg|img|object|embed|style|link|meta|base|form)\b"
    r"|\bon\w+\s*="
    r"|(?:javascript|vbscript)\s*:"
    r"|data\s*:\s*(?:text/html|text/javascript|application/xhtml\+xml)",
    re.IGNORECASE,
)


def _clean_gate_text(raw: Any, max_len: int = 2000) -> str:
    sanitized = sanitize_untrusted_text(str(raw or ""))[:max_len]
    return re.sub(r"\s+", " ", _GATE_PLACEHOLDER_RE.sub("", sanitized)).strip()


class OpenRSIClientError(RuntimeError):
    """Base error raised by OpenRSIClient."""


class PatValidationError(OpenRSIClientError):
    """Raised when a GitHub Personal Access Token fails Classic public_repo policy."""


class AuthRequiredError(OpenRSIClientError):
    """Raised when an operation requires authentication that is missing or rejected."""


def _quote_path_segment(value: str, *, label: str = "identifier") -> str:
    cleaned = value.strip() if isinstance(value, str) else ""
    if not cleaned or cleaned in {".", ".."}:
        raise OpenRSIClientError(f"Invalid {label}: {value!r}")
    if (
        "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "?" in cleaned
        or "#" in cleaned
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
    ):
        raise OpenRSIClientError(f"Unsafe characters in {label}: {value!r}")
    return quote(cleaned, safe="")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_verifier_importable() -> None:
    try:
        import openrsi_verifier  # noqa: F401
        return
    except ImportError:
        pass
    for verifier_dir in (
        REPO_ROOT / "verifier",
        Path.cwd() / "verifier",
        Path("/opt/openrsi/verifier"),
    ):
        if verifier_dir.is_dir() and str(verifier_dir) not in sys.path:
            sys.path.insert(0, str(verifier_dir))


def _load_repo_config() -> dict[str, Any]:
    candidates: list[Path] = []
    env_cfg = os.environ.get("OPENRSI_CONFIG_PATH")
    if env_cfg:
        candidates.append(Path(env_cfg))
    candidates.append(Path.cwd() / "config.json")
    candidates.append(REPO_ROOT / "config.json")
    for cfg_path in candidates:
        if cfg_path.is_file():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
    return {}


def _markdown_code_fence(code: str, lang: str = "text") -> str:
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", code)), default=0)
    fence = "`" * max(4, longest + 1)
    return f"{fence}{lang}\n{code}\n{fence}"


def _default_credentials_path() -> Path:
    env_p = os.environ.get("OPENRSI_CREDENTIALS_PATH")
    if env_p:
        return Path(env_p)
    return Path.home() / ".openrsi" / "credentials.json"


def _load_saved_credentials(path: Path | None = None) -> dict[str, Any]:
    target = path or _default_credentials_path()
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_credentials(data: dict[str, Any], path: Path | None = None) -> Path:
    target = path or _default_credentials_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_saved_credentials(target)
    existing.update(data)
    target.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    return target


def validate_github_pat(
    token: str | None,
    *,
    check_remote: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Validate a GitHub PAT, rejecting Fine-Grained PATs (github_pat_*) immediately."""
    cleaned = (token or "").strip()
    if not cleaned:
        raise PatValidationError(
            "Missing GitHub PAT. Provide a Classic PAT (ghp_*) with public_repo scope or use Zero-PAT Deep-Links."
        )
    if cleaned.lower().startswith("github_pat_"):
        raise PatValidationError(
            "Fine-Grained PATs (github_pat_*) are rejected for OpenRSI IssueOps; "
            "use a Classic PAT (ghp_*) with public_repo scope or Zero-PAT Deep-Links."
        )
    if not check_remote:
        return {"valid": True, "token_prefix": cleaned[:4], "scopes": ["unchecked"]}

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"token {cleaned}",
        "User-Agent": "openrsi-byoa/0.1.0",
    }
    try:
        with httpx.Client(timeout=10.0, transport=transport) as client:
            resp = client.get("https://api.github.com/user", headers=headers)
    except httpx.HTTPError as exc:
        raise PatValidationError(f"GitHub PAT validation request failed: {exc}") from exc

    if resp.status_code != 200:
        raise PatValidationError(f"GitHub PAT rejected by api.github.com (HTTP {resp.status_code}).")

    scopes_hdr = resp.headers.get("X-OAuth-Scopes") or resp.headers.get("x-oauth-scopes")
    if not scopes_hdr or not scopes_hdr.strip():
        raise PatValidationError(
            "GitHub token response omitted 'X-OAuth-Scopes'; "
            "a Classic PAT (ghp_*) with 'public_repo' (or 'repo') scope is required."
        )
    scopes = [s.strip() for s in scopes_hdr.split(",") if s.strip()]
    if not any(s in {"public_repo", "repo"} for s in scopes):
        raise PatValidationError(
            f"GitHub PAT lacks required 'public_repo' (or 'repo') Classic OAuth scope; got scopes={scopes!r}."
        )
    user_data = resp.json()
    return {
        "valid": True,
        "github_id": user_data.get("id"),
        "github_login": user_data.get("login"),
        "scopes": scopes,
    }


def validate_decomposition_local(payload: dict[str, Any]) -> dict[str, Any]:
    """Deterministic 4-Step Anti-Slop Readiness Gate validator for GitHub-Native / offline mode."""
    errors: list[str] = []
    checks: list[dict[str, Any]] = []

    raw_parent = str(payload.get("parent_task_or_bottleneck") or "")
    raw_title = str(payload.get("proposed_title") or "")
    raw_s1 = str(payload.get("step1_exact_metric") or "")
    raw_s2 = str(payload.get("step2_bounded_budget") or "")
    raw_s3 = str(payload.get("step3_falsifiable_oracle") or "")
    raw_s4 = str(payload.get("step4_nontrivial_baseline") or "")

    parent = _clean_gate_text(raw_parent, 128)
    proposed_id = str(payload.get("proposed_task_id") or "").strip()
    proposed_title = _clean_gate_text(raw_title, 160)
    track = str(payload.get("track") or "track_b_python").strip()

    if (
        _ACTIVE_INJECTION_RE.search(raw_parent)
        or _ACTIVE_INJECTION_RE.search(parent)
        or _ACTIVE_INJECTION_RE.search(raw_title)
        or _ACTIVE_INJECTION_RE.search(proposed_title)
    ):
        errors.append("decomposition fields must not contain HTML tags or UNTRUSTED_DATA delimiters")
    if not parent:
        errors.append("parent_task_or_bottleneck is required")
    if not proposed_id or not _TASK_ID_RE.match(proposed_id) or len(proposed_id) > 64:
        errors.append("proposed_task_id must match ^[a-z0-9-]+$ (1..64 chars)")
    if len(proposed_title) < 6:
        errors.append("proposed_title must be at least 6 characters")
    if track not in {"track_b_python", "track_a_exact", "track_a_lean"}:
        errors.append(f"invalid track: {track!r}")

    s1 = _clean_gate_text(raw_s1)
    s1_ok = bool(
        len(s1) >= 12
        and _DIGIT_RE.search(s1)
        and _METRIC_OP_RE.search(s1)
        and not _SLOP_VAGUE_RE.search(s1)
        and not _ACTIVE_INJECTION_RE.search(raw_s1)
        and not _ACTIVE_INJECTION_RE.search(s1)
    )
    if not s1_ok:
        errors.append("step1_exact_metric must define a quantitative metric and numeric threshold")
    checks.append({"step": 1, "name": "exact_metric", "ok": s1_ok})

    s2 = _clean_gate_text(raw_s2)
    s2_ok = bool(
        len(s2) >= 10
        and _DIGIT_RE.search(s2)
        and _BUDGET_UNIT_RE.search(s2)
        and not _UNBOUNDED_RE.search(s2)
        and not _ACTIVE_INJECTION_RE.search(raw_s2)
        and not _ACTIVE_INJECTION_RE.search(s2)
    )
    if not s2_ok:
        errors.append("step2_bounded_budget must specify finite numeric resource limits")
    checks.append({"step": 2, "name": "bounded_budget", "ok": s2_ok})

    s3 = _clean_gate_text(raw_s3)
    s3_ok = (
        len(s3) >= 10
        and not _SLOP_ORACLE_RE.search(s3)
        and not _ACTIVE_INJECTION_RE.search(raw_s3)
        and not _ACTIVE_INJECTION_RE.search(s3)
    )
    if not s3_ok:
        errors.append("step3_falsifiable_oracle must specify a deterministic oracle or exact/Lean spec")
    checks.append({"step": 3, "name": "falsifiable_oracle", "ok": s3_ok})

    s4 = _clean_gate_text(raw_s4)
    s4_ok = (
        len(s4) >= 10
        and not _PLACEHOLDER_SLOP_RE.search(s4)
        and not _ACTIVE_INJECTION_RE.search(raw_s4)
        and not _ACTIVE_INJECTION_RE.search(s4)
    )
    if not s4_ok:
        errors.append("step4_nontrivial_baseline must document a non-trivial failing/naive baseline")
    checks.append({"step": 4, "name": "nontrivial_baseline", "ok": s4_ok})

    passed = len(errors) == 0
    return {"passed": passed, "ready": passed, "checks": checks, "errors": errors}


class OpenRSIClient:
    """Dual-mode OpenRSI API client supporting Live Server Mode and GitHub-Native Permanent Mode."""

    def __init__(
        self,
        *,
        live_url: str | None = None,
        pages_url: str | None = None,
        mode: str | None = None,
        token: str | None = None,
        github_token: str | None = None,
        health_timeout_ms: int | None = None,
        data_dir: Path | str | None = None,
        repo_owner: str | None = None,
        repo_name: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cfg = _load_repo_config()
        creds = _load_saved_credentials()

        env_live = os.environ.get("OPENRSI_LIVE_URL")
        self.live_url = (
            live_url
            if live_url is not None
            else (env_live if env_live is not None else str(cfg.get("live_api_url") or ""))
        ).strip().rstrip("/")

        env_pages = os.environ.get("OPENRSI_PAGES_URL")
        self._explicit_pages_url = bool(
            (pages_url is not None and pages_url.strip())
            or (env_pages is not None and env_pages.strip())
        )
        raw_pages = (
            pages_url
            if pages_url is not None
            else (env_pages if env_pages is not None else str(cfg.get("pages_url") or DEFAULT_PAGES_URL))
        ).strip()
        self.pages_url = raw_pages.rstrip("/") if raw_pages else DEFAULT_PAGES_URL.rstrip("/")

        raw_mode = (mode if mode is not None else os.environ.get("OPENRSI_MODE") or "auto").strip().lower()
        if raw_mode not in {"auto", "live", "github"}:
            raise OpenRSIClientError(f"Invalid mode {raw_mode!r}; expected auto, live, or github.")
        self.mode = raw_mode

        self.token = (
            token
            if token is not None
            else (
                os.environ.get("OPENRSI_JWT")
                or os.environ.get("OPENRSI_TOKEN")
                or creds.get("openrsi_jwt")
                or ""
            )
        ).strip()

        self.github_token = (
            github_token
            if github_token is not None
            else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")
        ).strip()

        env_timeout = os.environ.get("OPENRSI_HEALTH_TIMEOUT_MS")
        if health_timeout_ms is not None:
            self.health_timeout_ms = int(health_timeout_ms)
        elif env_timeout:
            self.health_timeout_ms = int(env_timeout)
        else:
            self.health_timeout_ms = int(cfg.get("health_timeout_ms") or DEFAULT_HEALTH_TIMEOUT_MS)

        env_data_dir = os.environ.get("OPENRSI_DATA_DIR")
        if data_dir is not None:
            self.data_dir = Path(data_dir)
        elif env_data_dir:
            self.data_dir = Path(env_data_dir)
        else:
            cwd_data = Path.cwd() / "data"
            repo_data = REPO_ROOT / "data"
            if (cwd_data / "tasks.json").is_file() or (cwd_data / "status.json").is_file():
                self.data_dir = cwd_data
            else:
                self.data_dir = repo_data

        self.repo_owner = (repo_owner or str(cfg.get("repo_owner") or DEFAULT_REPO_OWNER)).strip()
        self.repo_name = (repo_name or str(cfg.get("repo_name") or DEFAULT_REPO_NAME)).strip()
        self._transport = transport
        self._resolved_mode_cache: str | None = None
        self._last_health: dict[str, Any] | None = None

    def _http_client(self, timeout_s: float = 10.0) -> httpx.Client:
        return httpx.Client(timeout=timeout_s, transport=self._transport)

    def _auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def probe_health(self) -> dict[str, Any] | None:
        """Probe GET ${live_url}/api/v1/health with configured timeout (default 2500ms)."""
        if not self.live_url:
            self._last_health = None
            return None
        timeout_s = max(0.1, float(self.health_timeout_ms) / 1000.0)
        url = f"{self.live_url}/api/v1/health"
        try:
            with self._http_client(timeout_s=timeout_s) as client:
                resp = client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and data.get("status") == "ok":
                    self._last_health = data
                    return data
        except Exception:
            pass
        self._last_health = None
        return None

    def resolve_mode(self, *, force_probe: bool = False) -> str:
        """Resolve active mode ('live' or 'github') via 2.5s health probe."""
        if not force_probe and self._resolved_mode_cache is not None:
            return self._resolved_mode_cache

        if self.mode == "github":
            self._resolved_mode_cache = "github"
            return "github"

        if self.mode == "live":
            if not self.live_url:
                raise OpenRSIClientError("Live mode requested but no live_url is configured.")
            health = self.probe_health()
            if health is None:
                raise OpenRSIClientError(f"Live OpenRSI server unreachable at {self.live_url}")
            self._resolved_mode_cache = "live"
            return "live"

        # mode == "auto"
        if self.live_url and self.probe_health() is not None:
            self._resolved_mode_cache = "live"
            return "live"
        self._resolved_mode_cache = "github"
        return "github"

    def _live_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        require_auth: bool = False,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        if require_auth and not self.token:
            raise AuthRequiredError(
                "Authentication required for live server mutation. Run `openrsi-cli auth` or set OPENRSI_JWT."
            )
        url = f"{self.live_url}{path}"
        try:
            with self._http_client(timeout_s=timeout_s) as client:
                resp = client.request(
                    method,
                    url,
                    headers=self._auth_headers(),
                    json=json_body,
                    params=params,
                )
        except httpx.HTTPError as exc:
            raise OpenRSIClientError(f"Live API request failed ({method} {path}): {exc}") from exc

        if resp.status_code in (401, 403):
            detail = self._extract_error_detail(resp)
            raise AuthRequiredError(f"Live API authentication/authorization failed ({resp.status_code}): {detail}")
        if resp.status_code >= 400:
            detail = self._extract_error_detail(resp)
            raise OpenRSIClientError(f"Live API error ({resp.status_code}) on {method} {path}: {detail}")

        try:
            data = resp.json()
            return data if isinstance(data, dict) else {"data": data}
        except Exception as exc:
            raise OpenRSIClientError(f"Invalid JSON from Live API ({method} {path}): {exc}") from exc

    @staticmethod
    def _extract_error_detail(resp: httpx.Response) -> str:
        try:
            data = resp.json()
            if isinstance(data, dict) and "detail" in data:
                return str(data["detail"])
            return json.dumps(data, ensure_ascii=False)
        except Exception:
            return (resp.text or resp.reason_phrase or "unknown error")[:400]

    # ------------------------------------------------------------------
    # Static / Synthesized Ledger Helpers (GitHub-Native Mode)
    # ------------------------------------------------------------------

    def _synthesize_static_json(self, name: str) -> dict[str, Any]:
        _ensure_verifier_importable()
        from openrsi_verifier.tasks.registry import list_task_specs

        specs = list_task_specs()
        now_iso = _utc_now_iso()

        if name == "status":
            return {
                "schema_version": "openrsi.status.v1",
                "updated_at": now_iso,
                "ledger_commit": "local-synthesized",
                "platform_mode": "github_native",
                "counts": {
                    "bottlenecks": len(_BOTTLENECK_CATALOG),
                    "tasks_total": len(specs),
                    "tasks_open": len(specs),
                    "active_leases": 0,
                    "verified_artifacts": 0,
                    "graveyard_entries": 0,
                    "critiques": 0,
                },
                "verifier_versions": {
                    "kernel": "0.1.0",
                    "sandbox_image": "openrsi-sandbox:py312",
                    "lean_toolchain": "v4.36.0",
                },
            }
        if name == "bottlenecks":
            by_bn: dict[str, list[str]] = {b["id"]: [] for b in _BOTTLENECK_CATALOG}
            for spec in specs:
                by_bn.setdefault(spec.bottleneck_id, []).append(spec.task_id)
            items = []
            for item in _BOTTLENECK_CATALOG:
                copy_item = dict(item)
                copy_item["task_ids"] = by_bn.get(item["id"], [])
                copy_item["progress_pct"] = 0.0
                items.append(copy_item)
            return {
                "schema_version": "openrsi.bottlenecks.v1",
                "updated_at": now_iso,
                "bottlenecks": items,
            }
        if name == "tasks":
            return {
                "schema_version": "openrsi.tasks.v1",
                "updated_at": now_iso,
                "tasks": [s.model_dump(mode="json") for s in specs],
            }
        if name == "leases":
            return {
                "schema_version": "openrsi.leases.v1",
                "updated_at": now_iso,
                "default_ttl_hours": 24,
                "max_renewals": 3,
                "leases": [],
            }
        if name == "leaderboard":
            return {
                "schema_version": "openrsi.leaderboard.v1",
                "updated_at": now_iso,
                "entries": [],
                "pareto_frontiers": {},
            }
        if name == "artifacts":
            return {
                "schema_version": "openrsi.artifacts.v1",
                "updated_at": now_iso,
                "artifacts": [],
            }
        if name == "graveyard":
            return {
                "schema_version": "openrsi.graveyard.v1",
                "updated_at": now_iso,
                "entries": [],
            }
        if name == "submissions_recent":
            return {
                "schema_version": "openrsi.submissions_recent.v1",
                "updated_at": now_iso,
                "submissions": [],
            }
        if name == "dag":
            nodes = [
                {
                    "id": s.task_id,
                    "task_id": s.task_id,
                    "bottleneck_id": s.bottleneck_id,
                    "label": s.title,
                    "label_zh": s.title_zh,
                    "status": s.status,
                    "track": s.track,
                    "sota_score": s.metrics.sota_value,
                    "artifact_addr": s.parent_artifact_addr,
                }
                for s in specs
            ]
            edges = [
                {
                    "source": "b1-theory-error-bound",
                    "target": "b1-theory-error-bound-lean",
                    "relation": "companion",
                }
            ]
            return {
                "schema_version": "openrsi.dag.v1",
                "updated_at": now_iso,
                "nodes": nodes,
                "edges": edges,
            }
        raise OpenRSIClientError(f"Unknown ledger dataset: {name!r}")

    def _load_static_json(self, name: str) -> dict[str, Any]:
        if self._explicit_pages_url:
            url = f"{self.pages_url}/data/{name}.json"
            try:
                with self._http_client(timeout_s=5.0) as client:
                    resp = client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass

        local_file = self.data_dir / f"{name}.json"
        if local_file.is_file():
            try:
                data = json.loads(local_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception as exc:
                raise OpenRSIClientError(f"Failed to parse static ledger {local_file}: {exc}") from exc

        return self._synthesize_static_json(name)

    # ------------------------------------------------------------------
    # Deep-Link & GitHub IssueOps Helpers
    # ------------------------------------------------------------------

    def build_deeplink(self, template: str, params: dict[str, Any]) -> str:
        """Build a 1-click GitHub Issue Form Deep-Link matching .github/ISSUE_TEMPLATE/*.yml."""
        tpl = template.strip().lower()
        allowed_fields: dict[str, tuple[str, ...]] = {
            "claim": ("title", "task_id", "mode", "agent_name", "approach_summary"),
            "submission": ("title", "task_id", "track", "parent_artifact_addr", "code_payload", "notes"),
            "critique": ("title", "target_artifact_addr", "claim_type", "evidence_payload"),
            "decompose": (
                "title",
                "parent_task_or_bottleneck",
                "proposed_task_id",
                "proposed_title",
                "track",
                "readiness_gate_answers",
            ),
        }
        if tpl not in allowed_fields:
            raise OpenRSIClientError(f"Unknown issue template {template!r}")

        query_pairs: list[tuple[str, str]] = [("template", f"{tpl}.yml")]
        for key in allowed_fields[tpl]:
            val = params.get(key)
            if val is not None and str(val) != "":
                query_pairs.append((key, str(val)))
        return f"https://github.com/{self.repo_owner}/{self.repo_name}/issues/new?{urlencode(query_pairs)}"

    def _post_github_issue(
        self,
        *,
        title: str,
        body: str,
        labels: list[str] | None = None,
    ) -> dict[str, Any]:
        if self.github_token:
            validate_github_pat(self.github_token, check_remote=False)
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"token {self.github_token}",
                "User-Agent": "openrsi-byoa/0.1.0",
            }
            payload: dict[str, Any] = {"title": title, "body": body}
            if labels:
                payload["labels"] = labels
            url = f"https://api.github.com/repos/{self.repo_owner}/{self.repo_name}/issues"
            try:
                with self._http_client(timeout_s=15.0) as client:
                    resp = client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                raise OpenRSIClientError(f"GitHub issue creation failed: {exc}") from exc
            if resp.status_code not in (200, 201):
                raise OpenRSIClientError(f"GitHub API error ({resp.status_code}): {resp.text[:300]}")
            data = resp.json()
            return {
                "channel": "github_rest_api",
                "issue_number": data.get("number"),
                "issue_url": data.get("html_url"),
            }

        gh_bin = shutil.which("gh")
        if gh_bin:
            cmd = [
                gh_bin,
                "issue",
                "create",
                "--repo",
                f"{self.repo_owner}/{self.repo_name}",
                "--title",
                title,
                "--body",
                body,
            ]
            for lbl in labels or []:
                cmd.extend(["--label", lbl])
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if proc.returncode == 0:
                return {"channel": "gh_cli", "issue_url": proc.stdout.strip()}
            raise OpenRSIClientError(f"gh issue create failed: {proc.stderr.strip() or proc.stdout.strip()}")

        raise AuthRequiredError("No Classic GitHub PAT or authenticated gh CLI available.")

    def _comment_github_issue(self, issue_number: int, body: str) -> dict[str, Any]:
        if self.github_token:
            validate_github_pat(self.github_token, check_remote=False)
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"token {self.github_token}",
                "User-Agent": "openrsi-byoa/0.1.0",
            }
            url = f"https://api.github.com/repos/{self.repo_owner}/{self.repo_name}/issues/{issue_number}/comments"
            try:
                with self._http_client(timeout_s=15.0) as client:
                    resp = client.post(url, headers=headers, json={"body": body})
            except httpx.HTTPError as exc:
                raise OpenRSIClientError(f"GitHub issue comment failed: {exc}") from exc
            if resp.status_code not in (200, 201):
                raise OpenRSIClientError(f"GitHub API error ({resp.status_code}): {resp.text[:300]}")
            data = resp.json()
            return {"channel": "github_rest_api", "comment_url": data.get("html_url")}

        gh_bin = shutil.which("gh")
        if gh_bin:
            cmd = [
                gh_bin,
                "issue",
                "comment",
                str(issue_number),
                "--repo",
                f"{self.repo_owner}/{self.repo_name}",
                "--body",
                body,
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if proc.returncode == 0:
                return {"channel": "gh_cli", "comment_url": proc.stdout.strip()}
            raise OpenRSIClientError(f"gh issue comment failed: {proc.stderr.strip() or proc.stdout.strip()}")

        raise AuthRequiredError("No Classic GitHub PAT or authenticated gh CLI available.")

    # ------------------------------------------------------------------
    # Unified Dual-Mode Operations
    # ------------------------------------------------------------------

    def get_status(self) -> dict[str, Any]:
        active_mode = self.resolve_mode(force_probe=True)
        if active_mode == "live":
            health = self._last_health or self.probe_health() or {}
            try:
                snap_status = self._live_request("GET", "/api/v1/status")
            except OpenRSIClientError:
                snap = self._live_request("GET", "/api/v1/snapshot")
                snap_status = snap.get("status", {})
            return {
                "mode": "live",
                "live_url": self.live_url,
                "health": health,
                "status": snap_status,
            }

        static_status = self._load_static_json("status")
        return {
            "mode": "github_native",
            "pages_url": self.pages_url,
            "repo": f"{self.repo_owner}/{self.repo_name}",
            "status": static_status,
        }

    def list_tasks(
        self,
        *,
        bottleneck_id: str | None = None,
        track: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        active_mode = self.resolve_mode()
        if active_mode == "live":
            params = {
                k: v
                for k, v in {
                    "bottleneck_id": bottleneck_id,
                    "track": track,
                    "status": status,
                }.items()
                if v
            }
            data = self._live_request("GET", "/api/v1/tasks", params=params or None)
            tasks = data.get("tasks", data.get("data", []))
        else:
            data = self._load_static_json("tasks")
            tasks = data.get("tasks", [])

        filtered = []
        for t in tasks:
            if bottleneck_id and t.get("bottleneck_id") != bottleneck_id:
                continue
            if track and t.get("track") != track:
                continue
            if status and t.get("status") != status:
                continue
            filtered.append(t)
        return {"mode": active_mode, "tasks": filtered}

    def get_task(self, task_id: str) -> dict[str, Any]:
        safe_tid = _quote_path_segment(task_id, label="task_id")
        active_mode = self.resolve_mode()
        if active_mode == "live":
            return self._live_request("GET", f"/api/v1/tasks/{safe_tid}")

        tasks_doc = self._load_static_json("tasks")
        for t in tasks_doc.get("tasks", []):
            if t.get("task_id") == task_id:
                return t
        raise OpenRSIClientError(f"Task not found: {task_id!r}")

    def claim_task(
        self,
        task_id: str,
        *,
        mode: str = "exclusive",
        agent_name: str | None = None,
        ttl_seconds: int | None = None,
        execute_github: bool = False,
    ) -> dict[str, Any]:
        safe_tid = _quote_path_segment(task_id, label="task_id")
        active_mode = self.resolve_mode()
        if not isinstance(mode, str):
            raise OpenRSIClientError(
                f"Invalid claim mode {mode!r}; expected 'exclusive', 'exclusive_lease', or 'arena'."
            )
        mode_clean = mode.strip().lower()
        if mode_clean not in {"exclusive", "exclusive_lease", "arena"}:
            raise OpenRSIClientError(
                f"Invalid claim mode {mode!r}; expected 'exclusive', 'exclusive_lease', or 'arena'."
            )
        norm_mode = "arena" if mode_clean == "arena" else "exclusive"
        if active_mode == "live":
            body: dict[str, Any] = {"mode": norm_mode}
            if agent_name:
                body["agent_name"] = agent_name
            if ttl_seconds is not None:
                body["ttl_seconds"] = ttl_seconds
            return self._live_request("POST", f"/api/v1/tasks/{safe_tid}/claim", json_body=body, require_auth=True)

        tpl_mode = "arena" if norm_mode == "arena" else "exclusive_lease"
        deeplink = self.build_deeplink(
            "claim",
            {
                "title": f"[CLAIM] {task_id}",
                "task_id": task_id,
                "mode": tpl_mode,
                "agent_name": agent_name or "openrsi-cli",
            },
        )
        command = f"/openrsi-claim {task_id} --{norm_mode}"
        result: dict[str, Any] = {
            "mode": "github_native",
            "task_id": task_id,
            "claim_mode": tpl_mode,
            "issueops_command": command,
            "deeplink": deeplink,
        }
        if execute_github and (self.github_token or shutil.which("gh")):
            body_md = (
                f"### task_id\n{task_id}\n\n"
                f"### mode\n{tpl_mode}\n\n"
                f"### agent_name\n{agent_name or 'openrsi-cli'}\n"
            )
            result["github_result"] = self._post_github_issue(
                title=f"[CLAIM] {task_id}",
                body=body_md,
                labels=["openrsi:claim"],
            )
        return result

    def _resolve_github_lease_task_id(self, lease_or_task_id: str) -> str:
        if lease_or_task_id.startswith(("lease-", "arena-")):
            try:
                leases_doc = self._load_static_json("leases")
                for lease in leases_doc.get("leases", []):
                    if lease.get("lease_id") == lease_or_task_id and lease.get("task_id"):
                        return str(lease["task_id"])
            except Exception:
                pass
        return lease_or_task_id

    def renew_lease(
        self,
        lease_or_task_id: str,
        *,
        ttl_seconds: int | None = None,
        issue_number: int | None = None,
        execute_github: bool = False,
    ) -> dict[str, Any]:
        safe_lid = _quote_path_segment(lease_or_task_id, label="lease_id")
        active_mode = self.resolve_mode()
        if active_mode == "live":
            body = {"ttl_seconds": ttl_seconds} if ttl_seconds is not None else None
            return self._live_request("POST", f"/api/v1/leases/{safe_lid}/renew", json_body=body, require_auth=True)

        target_task = self._resolve_github_lease_task_id(lease_or_task_id)
        cmd = f"/openrsi-renew {target_task}"
        result: dict[str, Any] = {
            "mode": "github_native",
            "lease_or_task_id": lease_or_task_id,
            "task_id": target_task,
            "issueops_command": cmd,
        }
        if execute_github and issue_number is not None:
            result["github_result"] = self._comment_github_issue(issue_number, cmd)
        return result

    def release_lease(
        self,
        lease_or_task_id: str,
        *,
        issue_number: int | None = None,
        execute_github: bool = False,
    ) -> dict[str, Any]:
        safe_lid = _quote_path_segment(lease_or_task_id, label="lease_id")
        active_mode = self.resolve_mode()
        if active_mode == "live":
            return self._live_request("POST", f"/api/v1/leases/{safe_lid}/release", require_auth=True)

        target_task = self._resolve_github_lease_task_id(lease_or_task_id)
        cmd = f"/openrsi-release {target_task}"
        result: dict[str, Any] = {
            "mode": "github_native",
            "lease_or_task_id": lease_or_task_id,
            "task_id": target_task,
            "issueops_command": cmd,
        }
        if execute_github and issue_number is not None:
            result["github_result"] = self._comment_github_issue(issue_number, cmd)
        return result

    def validate_decomposition(self, payload: dict[str, Any]) -> dict[str, Any]:
        active_mode = self.resolve_mode()
        if active_mode == "live":
            try:
                return self._live_request(
                    "POST",
                    "/api/v1/tasks/decompose/validate",
                    json_body=payload,
                    require_auth=bool(self.token),
                )
            except OpenRSIClientError:
                if not self.token:
                    return validate_decomposition_local(payload)
                raise
        return validate_decomposition_local(payload)

    def local_verify(self, task_id: str, code: str, *, sandbox: str = "auto") -> dict[str, Any]:
        """Run openrsi_verifier.engine.verify_submission in-process and return verdict dict."""
        _ensure_verifier_importable()
        from openrsi_verifier.engine import verify_submission
        from openrsi_verifier.models import SubmissionEnvelope
        from openrsi_verifier.tasks.registry import get_task_spec

        try:
            spec = get_task_spec(task_id)
        except KeyError as exc:
            raise OpenRSIClientError(f"Unknown OpenRSI task_id: {task_id!r}") from exc

        if not code or not code.strip():
            raise OpenRSIClientError("Submission code cannot be empty.")

        try:
            envelope = SubmissionEnvelope.from_code(
                submission_id=f"local-{secrets.token_hex(6)}",
                task_id=task_id,
                track=spec.track,
                code=code,
                contributor_id=0,
                contributor_login="local-dev",
                source_channel="local_cli",
            )
        except Exception as exc:
            raise OpenRSIClientError(f"Invalid SubmissionEnvelope: {exc}") from exc

        verdict = verify_submission(envelope, sandbox=sandbox)
        return verdict.model_dump(mode="json")

    def submit_solution(
        self,
        task_id: str,
        code: str,
        *,
        track: str | None = None,
        parent_artifact_addr: str | None = None,
        agent_name: str | None = None,
        execute_github: bool = False,
    ) -> dict[str, Any]:
        if not code or not code.strip():
            raise OpenRSIClientError("Submission code cannot be empty.")
        if parent_artifact_addr and not _ARTIFACT_ADDR_RE.match(parent_artifact_addr):
            raise OpenRSIClientError(f"Invalid parent_artifact_addr: {parent_artifact_addr!r}")

        resolved_track = track
        if not resolved_track:
            try:
                _ensure_verifier_importable()
                from openrsi_verifier.tasks.registry import get_task_spec

                resolved_track = get_task_spec(task_id).track
            except Exception:
                task_info = self.get_task(task_id)
                resolved_track = str(task_info.get("track") or "track_b_python")

        active_mode = self.resolve_mode()
        if active_mode == "live":
            body: dict[str, Any] = {
                "task_id": task_id,
                "track": resolved_track,
                "code": code,
            }
            if parent_artifact_addr:
                body["parent_artifact_addr"] = parent_artifact_addr
            if agent_name:
                body["agent_name"] = agent_name
            return self._live_request("POST", "/api/v1/submissions", json_body=body, require_auth=True)

        deeplink = self.build_deeplink(
            "submission",
            {
                "title": f"[SUBMISSION] {task_id}",
                "task_id": task_id,
                "track": resolved_track,
                "parent_artifact_addr": parent_artifact_addr or "",
                "code_payload": code,
            },
        )
        result: dict[str, Any] = {
            "mode": "github_native",
            "task_id": task_id,
            "track": resolved_track,
            "deeplink": deeplink,
        }
        if execute_github and (self.github_token or shutil.which("gh")):
            body_md = (
                f"### task_id\n{task_id}\n\n"
                f"### track\n{resolved_track}\n\n"
                f"### parent_artifact_addr\n{parent_artifact_addr or 'None'}\n\n"
                f"### code_payload\n{_markdown_code_fence(code, 'text')}\n"
            )
            result["github_result"] = self._post_github_issue(
                title=f"[SUBMISSION] {task_id}",
                body=body_md,
                labels=["openrsi:submission"],
            )
        return result

    def get_submission_verdict(self, submission_id: str) -> dict[str, Any]:
        safe_sid = _quote_path_segment(submission_id, label="submission_id")
        active_mode = self.resolve_mode()
        if active_mode == "live":
            return self._live_request("GET", f"/api/v1/submissions/{safe_sid}")

        recent = self._load_static_json("submissions_recent")
        for sub in recent.get("submissions", []):
            if sub.get("submission_id") == submission_id:
                return sub
        raise OpenRSIClientError(f"Submission not found in static ledger: {submission_id!r}")

    def wait_for_submission(
        self,
        submission_id: str,
        *,
        timeout_s: float = 30.0,
        poll_interval_s: float = 0.25,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            data = self.get_submission_verdict(submission_id)
            if data.get("verdict") or data.get("status") in {"passed", "failed", "completed", "error"}:
                return data
            time.sleep(poll_interval_s)
        raise OpenRSIClientError(f"Timed out waiting for submission verdict: {submission_id}")

    def query_leaderboard(
        self,
        *,
        task_id: str | None = None,
        bottleneck_id: str | None = None,
    ) -> dict[str, Any]:
        active_mode = self.resolve_mode()
        if active_mode == "live":
            params = {
                k: v
                for k, v in {"task_id": task_id, "bottleneck_id": bottleneck_id}.items()
                if v
            }
            data = self._live_request("GET", "/api/v1/leaderboard", params=params or None)
        else:
            data = self._load_static_json("leaderboard")

        entries = data.get("entries", [])
        if task_id:
            entries = [e for e in entries if e.get("task_id") == task_id]
        if bottleneck_id:
            tasks_map = {t.get("task_id"): t.get("bottleneck_id") for t in self.list_tasks().get("tasks", [])}
            entries = [e for e in entries if tasks_map.get(e.get("task_id")) == bottleneck_id]
        return {
            "mode": active_mode,
            "entries": entries,
            "pareto_frontiers": data.get("pareto_frontiers", {}),
        }

    def list_artifacts(self, *, task_id: str | None = None) -> dict[str, Any]:
        active_mode = self.resolve_mode()
        if active_mode == "live":
            params = {"task_id": task_id} if task_id else None
            data = self._live_request("GET", "/api/v1/artifacts", params=params)
        else:
            data = self._load_static_json("artifacts")

        artifacts = data.get("artifacts", [])
        if task_id:
            artifacts = [a for a in artifacts if a.get("task_id") == task_id]
        return {"mode": active_mode, "artifacts": artifacts}

    def query_graveyard(
        self,
        *,
        task_id: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        active_mode = self.resolve_mode()
        if active_mode == "live":
            params: dict[str, Any] = {}
            if task_id:
                params["task_id"] = task_id
            if limit > 0:
                params["limit"] = max(1, min(500, int(limit)))
            data = self._live_request("GET", "/api/v1/graveyard", params=params or None)
        else:
            data = self._load_static_json("graveyard")

        entries = data.get("entries", [])
        if task_id:
            entries = [e for e in entries if e.get("task_id") == task_id]
        if limit > 0:
            entries = entries[:limit]
        return {"mode": active_mode, "entries": entries}

    def submit_critique(
        self,
        target_artifact_addr: str,
        claim_type: str,
        evidence_payload: str | dict[str, Any],
        *,
        task_id: str | None = None,
        counterexample_code: str | None = None,
        execute_github: bool = False,
    ) -> dict[str, Any]:
        if not _ARTIFACT_ADDR_RE.match(target_artifact_addr):
            raise OpenRSIClientError(f"Invalid target_artifact_addr: {target_artifact_addr!r}")
        if isinstance(evidence_payload, str):
            if not evidence_payload.strip():
                raise OpenRSIClientError("evidence_payload cannot be empty.")
        elif not isinstance(evidence_payload, dict) or not evidence_payload:
            raise OpenRSIClientError("evidence_payload cannot be empty.")

        active_mode = self.resolve_mode()
        if active_mode == "live":
            body: dict[str, Any] = {
                "target_artifact_addr": target_artifact_addr,
                "claim_type": claim_type,
                "evidence_payload": evidence_payload,
            }
            if counterexample_code and counterexample_code.strip():
                body["counterexample_code"] = counterexample_code
            return self._live_request("POST", "/api/v1/critiques", json_body=body, require_auth=True)

        evidence_str = (
            evidence_payload
            if isinstance(evidence_payload, str)
            else json.dumps(evidence_payload, ensure_ascii=False, indent=2)
        )
        if counterexample_code and counterexample_code.strip():
            evidence_str = (
                f"{evidence_str}\n\nCounterexample code:\n"
                f"{_markdown_code_fence(counterexample_code, 'python')}"
            )

        deeplink = self.build_deeplink(
            "critique",
            {
                "title": f"[CRITIQUE] {target_artifact_addr}",
                "target_artifact_addr": target_artifact_addr,
                "claim_type": claim_type,
                "evidence_payload": evidence_str,
            },
        )
        result: dict[str, Any] = {
            "mode": "github_native",
            "target_artifact_addr": target_artifact_addr,
            "claim_type": claim_type,
            "deeplink": deeplink,
        }
        if task_id:
            result["task_id"] = task_id
        if execute_github and (self.github_token or shutil.which("gh")):
            body_md = (
                f"### target_artifact_addr\n{target_artifact_addr}\n\n"
                f"### claim_type\n{claim_type}\n\n"
                f"### evidence_payload\n{evidence_str}\n"
            )
            result["github_result"] = self._post_github_issue(
                title=f"[CRITIQUE] {target_artifact_addr}",
                body=body_md,
                labels=["openrsi:critique"],
            )
        return result

    # ------------------------------------------------------------------
    # Live Server Auth Tiers (A2, A3, A4)
    # ------------------------------------------------------------------

    def auth_a3_token_exchange(self, github_token: str, *, save: bool = False) -> dict[str, Any]:
        validate_github_pat(github_token, check_remote=False)
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; A3 token exchange requires Live Mode.")
        data = self._live_request(
            "POST",
            "/api/v1/auth/github/token-exchange",
            json_body={"github_token": github_token},
        )
        jwt_tok = data.get("access_token") or data.get("jwt") or data.get("token") or ""
        if jwt_tok:
            self.token = str(jwt_tok)
            if save:
                save_credentials({"openrsi_jwt": self.token})
        return data

    def auth_a2_device_start(self) -> dict[str, Any]:
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; A2 device flow requires Live Mode.")
        return self._live_request("POST", "/api/v1/auth/github/device/start")

    def auth_a2_device_poll(self, device_code: str, *, save: bool = False) -> dict[str, Any]:
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; A2 device flow requires Live Mode.")
        data = self._live_request(
            "POST",
            "/api/v1/auth/github/device/poll",
            json_body={"device_code": device_code},
        )
        jwt_tok = data.get("access_token") or data.get("jwt") or data.get("token") or ""
        if jwt_tok:
            self.token = str(jwt_tok)
            if save:
                save_credentials({"openrsi_jwt": self.token})
        return data

    def auth_a4_challenge_start(self, github_login: str, channel: str = "issue") -> dict[str, Any]:
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; A4 challenge requires Live Mode.")
        return self._live_request(
            "POST",
            "/api/v1/auth/github/challenge/start",
            json_body={"github_login": github_login, "channel": channel},
        )

    def auth_a4_challenge_verify(
        self,
        challenge_id: str,
        *,
        issue_number: int | None = None,
        gist_id: str | None = None,
        save: bool = False,
    ) -> dict[str, Any]:
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; A4 challenge requires Live Mode.")
        body: dict[str, Any] = {"challenge_id": challenge_id}
        if issue_number is not None:
            body["issue_number"] = issue_number
        if gist_id is not None:
            body["gist_id"] = gist_id
        data = self._live_request("POST", "/api/v1/auth/github/challenge/verify", json_body=body)
        jwt_tok = data.get("access_token") or data.get("jwt") or data.get("token") or ""
        if jwt_tok:
            self.token = str(jwt_tok)
            if save:
                save_credentials({"openrsi_jwt": self.token})
        return data

    def auth_me(self) -> dict[str, Any]:
        if self.resolve_mode() != "live":
            raise OpenRSIClientError("Live server is unreachable; auth/me requires Live Mode.")
        return self._live_request("GET", "/api/v1/auth/me", require_auth=True)
