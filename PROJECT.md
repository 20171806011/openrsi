# Project: OpenRSI (Open Recursive Self-Improvement Network Platform)

**Authoritative Request**: `.agents/teamwork/ORIGINAL_REQUEST.md`
**Target Public URLs**:
- Repository: `https://github.com/20171806011/openrsi`
- GitHub Pages Portal & Static API: `https://20171806011.github.io/openrsi/`

---

## Architecture

OpenRSI is a dual-mode, cheat-resistant, GitHub-native + portable live-server platform enabling public contributors and BYOA (Bring Your Own Agent) clients to claim decomposed LLM bottleneck tasks (B1–B6, spearheading B1 >1M Context & Memory Wall), submit algorithmic/mathematical/formal solutions, and receive deterministic automated verification.

```text
                        ┌──────────────────────────────────────────────┐
                        │   Public Web SPA (frontend/, React+TS+Vite)  │
                        │   HashRouter, base:'./', EN/ZH, F01–F18      │
                        └─────────┬──────────────────────────┬─────────┘
             2.5s /api/v1/health  │ (Live Mode)              │ (GitHub-Native Mode)
                                  ▼                          ▼
┌────────────────────────────────────┐       ┌────────────────────────────────────────┐
│ Portable Live Server (backend/)    │       │ GitHub Permanent Core (.github/, data/)│
│ FastAPI + SQLite WAL + Worker +    │       │ Issue Forms + IssueOps + Pages Static  │
│ SSE + Streamable HTTP /mcp + A1-A4 │       │ API (./data/*.json) + registry/        │
└─────────────────┬──────────────────┘       └───────────────────┬────────────────────┘
                  │                                              │
                  │       Shared Canonical Schemas (schemas/)    │
                  │       openrsi.submission.v1 / verdict.v1     │
                  ▼                                              ▼
               ┌────────────────────────────────────────────────────┐
               │ Multi-Track Verification Kernel (verifier/)        │
               │ OPENBLAS_NUM_THREADS=1, 3-Tier Sandbox (Docker ->  │
               │ Linux unshare+seccomp -> Subprocess/Audit/Watchdog)│
               │ Split-Proc IPC, Host Oracles, Anti-Cheat Seeds     │
               │ 9 Calibrated Day-1 Tasks (B1–B6) + Lean 4 Checker  │
               └────────────────────────────────────────────────────┘
                                         ▲
                                         │
               ┌─────────────────────────┴──────────────────────────┐
               │ BYOA Suite (byoa/): /join.txt, openrsi-cli,        │
               │ stdio openrsi-mcp (12 tools + 4 resources),        │
               │ Dockerfile.agent, openrsi-local-check.sh, RefAgent │
               └────────────────────────────────────────────────────┘
```

### Key Architectural Invariants
1. **Immutable Numeric Identity**: Every contributor, lease, submission, artifact, graveyard entry, and critique is keyed on immutable numeric `github_id` (`int`), never mutable `github_login`. Upstream GitHub tokens in A1–A3 are discarded immediately after `GET /user`.
2. **Two-Stage CI Trust Boundary**: Untrusted submission code executes ONLY in `sandbox_verify` / `sandbox_verify_lean4` (`permissions: {}`, zero `secrets.*`, read-only cache, hardened Docker flags `--network=none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=32 --memory=512m --cpus=1.0 --user 65534:65534`). Only `verdict.json` (`retention-days: 1`) crosses to `publish_verdict` on `main`. Zero `pull_request_target`, zero `${{ github.event.* }}` shell interpolation.
3. **Dual-Mode Parity**: `GET /api/v1/snapshot` and `./data/*.json` share exact canonical schemas (`schemas/ledger.schema.json`). The SPA (`frontend/`) and CLI/MCP (`byoa/`) probe `GET ${liveApiUrl}/api/v1/health` with a 2500ms timeout and seamlessly operate in Live Server Mode or GitHub-Native Permanent Mode.
4. **Prompt-Injection & XSS Isolation**: All user-authored fields serialized to `/mcp`, `openrsi-mcp`, or agent-facing exports are framed in per-response `<<<UNTRUSTED_DATA_<nonce>>>...<<<END_UNTRUSTED_DATA_<nonce>>>` boundaries with delimiter stripping. Frontend renders all untrusted text strictly via React escaping and protocol-allowlisted links (`http:`/`https:` only).
5. **Windows Local + Linux CI Dual Support**: Local Windows (`Python 3.12.7`, `Node v26.7.0`, `Lean v4.36.0`, no local Docker) executes Tier 3 (`subprocess_watchdog` with guarded POSIX imports and UTF-8 paths), while `ubuntu-latest` CI validates Tier 1 hardened Docker (`openrsi-sandbox:py312`) and `Dockerfile.agent` / `docker-compose.yml`.

---

## Feature Inventory

Every requirement from `ORIGINAL_REQUEST.md` is assigned to a milestone below. Zero features are unassigned.

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Canonical JSON Schemas | `submission.v1`, `verdict.v1`, `config.v1`, `ledger` (9 `data/*.json` files) JSON Schemas + Pydantic v2 models | M1 | R1, R2, R3 |
| 2 | Verifier Kernel & Deterministic Runtime | `openrsi_verifier` engine with `OPENBLAS_NUM_THREADS=1`, `PYTHONHASHSEED=0`, `SubmissionEnvelope` -> `VerificationResult` | M1 | R3 |
| 3 | 3-Tier Auto-Detected Sandbox | Tier 1 Docker (`openrsi-sandbox:py312` hardened flags), Tier 2 Linux `unshare`+seccomp, Tier 3 Windows-safe `subprocess_watchdog` + AST ban + `sys.addaudithook` | M1 | R2, R3 |
| 4 | Split-Process IPC & Host Oracles | Separate encoder/decoder OS processes over stdin/stdout framing; host-owned budget counters (`grad_oracle`, `step_oracle`, `task_oracle`, block oracle) | M1 | R3 |
| 5 | HMAC & Procedural Anti-Cheat Seeds | Public deterministic seed + HMAC hidden seed + zero-secret procedural per-run `run_nonce` seed commitment | M1 | R3 |
| 6 | Task 1: `b1-kv-quant-2bit` | Split-proc, `<= 2.00 bpc + 256B`, `compress_keys`/`estimate_scores`, calibrated baseline + fail/cheat tests | M1 | R3.1 |
| 7 | Task 2: `b1-o1-assoc-recall` | Split-proc + per-chunk checkpoint, `<= 65,536 B`, `init_state`/`update_chunk`/`query_state` | M1 | R3.2 |
| 8 | Task 3: `b1-sparse-routing` | Split-proc + block oracle, `<= 1%` blocks & `<= 2.5%` index, `build_index`/`select_blocks` | M1 | R3.3 |
| 9 | Task 4a & 4b: `b1-theory-error-bound` + `-lean` | `track_a_exact` rational $S^3$ polytope $K \le 256$ variance $\le 0.25$ + `track_a_lean` zero-Mathlib Lean `v4.36.0` (`Spec.lean` SHA-256 lock, lexical ban, `#print axioms` whitelist) | M1 | R2, R3.4 |
| 10 | Task 5: `b2-continual-update` | Checkpoint split-proc + `task_oracle`, `aux <= 42,112 B`, `<= 40` steps/task, `init_learner`/`adapt_task`/`predict_task` | M1 | R3.5 |
| 11 | Task 6: `b3-deep-reasoning-loop` | Bounded `<= 48` `step_oracle` iters, `solve_reasoning_chain` | M1 | R3.6 |
| 12 | Task 7: `b4-sample-efficient-opt` | Exact `<= 80` `grad_oracle` calls, `optimize` | M1 | R3.7 |
| 13 | Task 8: `b5-length-extrapolation` | Split-proc, fit $L \le 16$, model $\le 32$ KB, eval $L \in \{16,64,256,1024\}$, `fit`/`predict` | M1 | R3.8 |
| 14 | Task 9: `b6-low-rank-tensor` | Zero-tolerance `fractions.Fraction` exact rational `<3,3,3>` ($R\le 23$), `<3,4,5>` ($R\le 48$), `<4,4,4>` ($R\le 49$) | M1 | R3.9 |
| 15 | Public Repo Core & Day-1 Seeded Ledger | `data/*.json` (all 9 files), `registry/` (with genuine M1-verified Day-1 baseline artifacts), `submissions/`, `config.json`, `join.txt`, `.gitattributes` | M2 | R1 |
| 16 | Issue Forms & IssueOps Write Bus | `.github/ISSUE_TEMPLATE/{claim,submission,critique,decompose,config}.yml` + `/openrsi-claim`, `/openrsi-renew`, `/openrsi-release`, `[CLAIM]`, `[SUBMISSION]`, `[CRITIQUE]`, `[DECOMPOSE]`, PRs under `submissions/<task_id>/...`, Exclusive + Arena Mode | M2 | R1 |
| 17 | Hardened Two-Stage Workflows | `openrsi-desk-ops.yml`, `openrsi-verify-submission.yml`, `openrsi-verify-lean4.yml`, `openrsi-lease-janitor.yml`, `pages.yml` (`build_type: "workflow"`), `ci-tests.yml`, serialized `openrsi-ledger` concurrency + rebase-retry | M2 | R1, R2 |
| 18 | Static Workflow & Schema Audit | `scripts/audit_workflows.py` & `scripts/validate_schemas.py` verifying zero `pull_request_target`, zero `${{ github.event.* }}` shell interp, `permissions: {}`, zero secrets, hardened Docker flags | M2 | R2, Acceptance |
| 19 | FastAPI + SQLite WAL Live Server | `backend/` with `/api/v1/*`, `/api/v1/snapshot`, `/docs`, `/join.txt`, background verifier worker, Docker Compose stack | M3 | R4 |
| 20 | 4-Tier Progressive GitHub Auth (`A1`–`A4`) | `A1` OAuth+PKCE, `A2` Device Flow relay, `A3` Token Exchange (discard GH token), `A4` Zero-Token Issue/Gist Challenge — keyed on numeric `github_id` | M3 | R4 |
| 21 | Atomic Leases, Arena Mode & SSE Stream | SQLite `BEGIN IMMEDIATE` + partial unique indexes, renewal/release, SSE `/api/v1/submissions/{id}/stream` | M3 | R4 |
| 22 | Stateless HTTP `/mcp` & Server Security | Streamable HTTP `/mcp` (12 tools + 4 resources), `UNTRUSTED_DATA` nonces, `X-OpenRSI-CSRF`, explicit CORS, sliding-window rate limits | M3 | R4 |
| 23 | Web SPA Core & Dual-Mode Bootstrap (F01, F14, F16, F17) | React+TS+Vite (`HashRouter`, `base: './'`, EN/ZH bilingual), `config.json` 2.5s health probe, `LiveApiProvider` vs `GitHubStaticProvider`, Live SSE/poller telemetry, Static JSON ledger viewer | M4 | R5 |
| 24 | Bottlenecks, DAG & Anti-Slop Decompose (F02, F03, F04, F05) | B1–B6 Bottleneck Map, Interactive SVG Research DAG, AI Problem Decomposition + 4-Step Anti-Slop Readiness Gate, Task Desk & Crowding-Aware Dispatch | M4 | R5 |
| 25 | Claiming, Auth & BYOA Hub (F06, F07, F08) | Exclusive/Arena Claiming, A1–A4 Auth UI + Zero-PAT Deep-Links + `sessionStorage` Classic PAT with `github_pat_` Fine-Grained PAT guard, BYOA Hub | M4 | R5 |
| 26 | Leaderboard, Registry, Graveyard, Critiques, Export & XSS Isolation (F09–F13, F15) | SOTA Pareto plot, `[[rsi:...]]` Artifact Registry & Fork lineage, Failure Graveyard, Track C Critiques, Dual-Helix Trajectory Export, XSS & `UNTRUSTED_DATA` isolation | M4 | R5 |
| 27 | BYOA CLI, `openrsi-mcp` & Agent Suite | Dual-mode `openrsi-cli`, local `stdio` `openrsi-mcp` (12 tools + 4 resources), `/join.txt`, `Dockerfile.agent`, `openrsi-local-check.sh`, `reference_agent.py` | M5 | R5 |
| 28 | Independent E2E Test Suite (Tiers 1–4) | Requirement-driven opaque-box test infrastructure (`TEST_INFRA.md`, `tests/e2e/`, `TEST_READY.md`) covering all features, boundaries, pairwise combos, and workflows | E2E Track | Dual Track |
| 29 | Tier 1–4 Pass & Tier 5 Adversarial Hardening | 100% Tier 1–4 pass + white-box Tier 5 adversarial coverage hardening (XSS, `UNTRUSTED_DATA`, sandbox escapes) | M6 | Final Milestone, Acceptance |
| 30 | Public GitHub + Pages Deployment & Live IssueOps E2E (F18) | Create/push `20171806011/openrsi`, deploy `https://20171806011.github.io/openrsi/` (HTTP 200), execute real `[CLAIM]` & `[SUBMISSION]` IssueOps -> Docker Actions -> `[[rsi:...]]` -> live Pages leaderboard | M6 | R1, R2, Acceptance |

---

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Verification Kernel & Schemas (`schemas/`, `verifier/`) | Canonical JSON schemas (`schemas/*.json`), `openrsi_verifier` engine, 3-tier sandbox + `Dockerfile.sandbox`, split-proc IPC, host oracles, HMAC/procedural seeds, all 9 Day-1 tasks + `b1-theory-error-bound-lean` (`Spec.lean` + local Lean v4.36.0 test), unit + adversarial sandbox tests | none | DONE (225 passed, Lean 4.36.0 verified, Gate PASS; conv: 08d686d4-e8bb-41f9-aede-520a076adfd9) |
| E2E | E2E Testing Track (`tests/e2e/`, `TEST_INFRA.md`, `TEST_READY.md`) | Independent opaque-box test suite (Tiers 1–4) derived from `ORIGINAL_REQUEST.md` & Feature Inventory | none (runs in parallel with M1–M5) | DONE (406 tests across Tiers 1-4, TEST_READY.md published, Gate PASS; conv: 44afbfd9-6ad6-4bb4-9e59-65122dd4ecdf) |
| M2 | GitHub Permanent Core, IssueOps & Hardened Workflows (`.github/`, `data/`, `registry/`, `scripts/`) | `.github/ISSUE_TEMPLATE/`, all 5 workflows + `ci-tests.yml`, `scripts/ci/*`, `scripts/audit_workflows.py`, `scripts/validate_schemas.py`, `scripts/seed_day1_ledger.py`, Day-1 verified `data/*.json` & `registry/`, `config.json`, `join.txt`, static audit tests | M1 | DONE (50 unit + 41 R1/R2 E2E + 7 Tier3/4 passed, audit_workflows & validate_schemas exit 0, Gate PASS; conv: a8c78baf-40ab-4c22-990c-c02508a029fa) |
| M3 | Portable Live Server (`backend/`) | FastAPI + SQLite WAL, `A1`–`A4` auth (`github_id`), atomic exclusive/Arena leases, SSE verification stream, stateless Streamable HTTP `/mcp` (12 tools + 4 resources), `UNTRUSTED_DATA` nonces, CSRF/CORS/rate-limits, Docker Compose, `backend/tests/` | M1 | DONE (21/21 backend + 64/64 R4 E2E passed, compileall 0, Gate PASS; conv: 7eeb6d72-069f-4af4-b516-6969e83e5698) |
| M4 | Unified Dual-Mode Web SPA (`frontend/`) | React+TS+Vite (`HashRouter`, `base: './'`, EN/ZH), F01–F18, `config.json` 2.5s health probe, LiveApiProvider + GitHubStaticProvider, Zero-PAT Deep-Links, `sessionStorage` Classic PAT + FG-PAT guard, XSS/`UNTRUSTED_DATA` isolation, `npm run typecheck && npm run build` + tests | M1 (schemas) | DONE (typecheck + build ok, 32/32 Vitest + 77/77 R5/T3/T4 E2E passed, Gate PASS; conv: d7578aa9-773c-439f-a5d3-2e87035ac876) |
| M5 | BYOA Integration Suite (`byoa/`) | Dual-mode `openrsi-cli`, local `stdio` `openrsi-mcp` (12 tools + 4 resources), `byoa/join.txt`, `Dockerfile.agent`, `openrsi-local-check.sh`, `reference_agent.py`, `byoa/tests/` | M1 (verifier) | DONE (28/28 byoa/tests + 40/40 non-parity E2E passed, Gate PASS; conv: b5ccf4dc-fd33-40b1-a11b-227a59f45f06) |
| M6 | Final Milestone: E2E Pass, Tier 5 Hardening & Public Live Deployment | Phase 1: 100% Tier 1–4 E2E pass; Phase 2: Tier 5 adversarial hardening; Phase 3: Push `20171806011/openrsi`, deploy `https://20171806011.github.io/openrsi/`, execute live public `[CLAIM]` + `[SUBMISSION]` IssueOps verification end-to-end | M1, M2, M3, M4, M5, E2E (`TEST_READY.md`) | IN_PROGRESS (conv: 402d3def-8f82-4bb5-90f4-a1849b3f11b9) |

---

## Interface Contracts

### 1. Canonical Envelope & Verdict (`schemas/submission.v1.schema.json` & `schemas/verdict.v1.schema.json`)
- **`SubmissionEnvelope` (`openrsi.submission.v1`)**:
  - `schema_version`: `"openrsi.submission.v1"`
  - `submission_id`: `str`
  - `task_id`: `str`
  - `track`: `"track_b_python" | "track_a_exact" | "track_a_lean"`
  - `contributor_id`: `int` (immutable GitHub numeric ID; `0` allowed only in local offline CLI check)
  - `contributor_login`: `str`
  - `source_channel`: `"github_issue" | "github_pr" | "live_api" | "local_cli"`
  - `issue_number`: `int | null`
  - `parent_artifact_addr`: `str | null`
  - `code`: `str` (max 262,144 bytes UTF-8)
  - `code_sha256`: `str` (hex SHA-256 of canonical UTF-8 `code`)
  - `submitted_at`: ISO-8601 UTC datetime
- **`VerificationResult` (`openrsi.verdict.v1`)**:
  - `schema_version`: `"openrsi.verdict.v1"`
  - `submission_id`: `str`
  - `task_id`: `str`
  - `track`: `"track_b_python" | "track_a_exact" | "track_a_lean"`
  - `code_sha256`: `str`
  - `spec_sha256`: `str`
  - `passed`: `bool`
  - `failure_code`: `"NONE" | "SYNTAX_OR_AST_BAN" | "IMPORT_OR_AUDIT_VIOLATION" | "TIMEOUT" | "OOM" | "BUDGET_EXCEEDED" | "ACCURACY_BELOW_THRESHOLD" | "EXACT_MISMATCH" | "ANTI_CHEAT_FAIL" | "LEAN_SPEC_MISMATCH" | "LEAN_LEXICAL_BAN" | "LEAN_AXIOM_VIOLATION" | "SCHEMA_INVALID" | "INTERNAL_ERROR"`
  - `primary_score`: `float` (finite)
  - `metrics`: `dict[str, float | int | bool]` (all floats finite)
  - `budget_report`: `dict[str, int | float]`
  - `sandbox_tier`: `"docker" | "linux_unshare_seccomp" | "subprocess_watchdog"`
  - `seed_commitment`: `str`
  - `sanitized_diagnostics`: `str` (max 2,000 chars, sanitized)
  - `counterexample_sanitized`: `dict | null` (bounded, sanitized)
  - `verified_at`: ISO-8601 UTC datetime

### 2. Artifact Addressing & Ledger Parity (`data/*.json` ↔ `/api/v1/snapshot`)
- Immutable Artifact Address format: `[[rsi:<task_id>:<seq4>]]` (e.g., `[[rsi:b1-kv-quant-2bit:0001]]`), stored with `code_sha256`, `spec_sha256`, and `verdict_sha256` under `registry/artifacts/<task_id>/rsi-<task_id>-<seq4>.json`.
- Canonical 9 `data/*.json` files (each carrying `schema_version` + `updated_at` UTC):
  `status.json`, `bottlenecks.json`, `dag.json`, `tasks.json`, `leases.json`, `leaderboard.json`, `artifacts.json`, `graveyard.json`, `submissions_recent.json`.
- `GET /api/v1/snapshot` returns `{ status, bottlenecks, dag, tasks, leases, leaderboard, artifacts, graveyard, submissions_recent }` matching `schemas/ledger.schema.json` 1:1.

### 3. Verifier Python & CLI Contract
- Python API: `openrsi_verifier.engine.verify_submission(envelope: SubmissionEnvelope, sandbox: str = "auto", hmac_secret: str | None = None) -> VerificationResult`
- CLI API: `python -m openrsi_verifier.cli verify --envelope <path> --out <path> --sandbox <auto|docker|linux_unshare_seccomp|subprocess_watchdog>` (exit `0` when `verdict.json` written cleanly; non-zero on invalid envelope/infra crash).
- Task registry: `openrsi_verifier.tasks.registry` maps all 10 `task_id`s (`9` core Day-1 tasks + `b1-theory-error-bound-lean`) 1:1 with `data/tasks.json`.

### 4. Backend REST, SSE, Auth & MCP Contract
- `GET /api/v1/health` → `{ status: "ok", mode: "live", version, sandbox_tier, auth_tiers, ledger_hash, timestamp }`
- Auth (`A1`–`A4`): returns `HttpOnly; SameSite=Lax` cookie + `csrf_token` + HS256 JWT (`sub: str(github_id)`). Cookie mutations require `X-OpenRSI-CSRF`; `Authorization: Bearer <jwt>` is exempt from cookie CSRF.
- MCP (`POST /mcp` Streamable HTTP & `openrsi-mcp` `stdio`): exact **12 tools** (`openrsi_get_status`, `openrsi_list_tasks`, `openrsi_get_task`, `openrsi_claim_task`, `openrsi_renew_or_release_lease`, `openrsi_validate_decomposition`, `openrsi_local_verify`, `openrsi_submit_solution`, `openrsi_get_submission_verdict`, `openrsi_query_leaderboard`, `openrsi_query_graveyard`, `openrsi_submit_critique`) and **4 resources** (`openrsi://join`, `openrsi://skills/task-solver`, `openrsi://skills/anti-slop-gate`, `openrsi://policy/untrusted-data`).

### 5. Frontend `config.json` & GitHub-Native Mode
- `config.json`: `{ schema_version: "openrsi.config.v1", repo_owner: "20171806011", repo_name: "openrsi", pages_url: "https://20171806011.github.io/openrsi/", live_api_url: "", health_timeout_ms: 2500, default_mode: "github_native", cors_enabled: true }`.
- Deep-Links match `.github/ISSUE_TEMPLATE/*.yml` field IDs (`task_id`, `mode`, `agent_name`, `track`, `parent_artifact_addr`, `code_payload`, `target_artifact_addr`, `claim_type`, `evidence_payload`, `parent_task_or_bottleneck`, `proposed_task_id`, `proposed_title`, `readiness_gate_answers`).

---

## Code Layout

```text
C:\Users\李则徐\.gemini\antigravity\scratch\openrsi\
├── .gitattributes
├── .gitignore
├── README.md
├── PROJECT.md
├── config.json
├── join.txt
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── config.yml
│   │   ├── claim.yml
│   │   ├── submission.yml
│   │   ├── critique.yml
│   │   └── decompose.yml
│   └── workflows/
│       ├── openrsi-desk-ops.yml
│       ├── openrsi-verify-submission.yml
│       ├── openrsi-verify-lean4.yml
│       ├── openrsi-lease-janitor.yml
│       ├── pages.yml
│       └── ci-tests.yml
├── schemas/
│   ├── submission.v1.schema.json
│   ├── verdict.v1.schema.json
│   ├── config.schema.json
│   └── ledger.schema.json
├── data/
│   ├── status.json
│   ├── bottlenecks.json
│   ├── dag.json
│   ├── tasks.json
│   ├── leases.json
│   ├── leaderboard.json
│   ├── artifacts.json
│   ├── graveyard.json
│   └── submissions_recent.json
├── registry/
│   ├── specs/<task_id>/...
│   ├── artifacts/<task_id>/...
│   ├── submissions/...
│   ├── critiques/...
│   └── decompositions/...
├── submissions/
│   └── <task_id>/...
├── verifier/
│   ├── pyproject.toml
│   ├── docker/Dockerfile.sandbox
│   ├── openrsi_verifier/
│   └── tests/
├── backend/
│   ├── pyproject.toml
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── .env.example
│   ├── openrsi_backend/
│   └── tests/
├── frontend/
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── index.html
│   ├── public/
│   ├── src/
│   └── tests/
├── byoa/
│   ├── pyproject.toml
│   ├── Dockerfile.agent
│   ├── join.txt
│   ├── openrsi-local-check.sh
│   ├── openrsi_byoa/
│   └── tests/
├── scripts/
│   ├── ci/
│   ├── audit_workflows.py
│   ├── validate_schemas.py
│   └── seed_day1_ledger.py
└── tests/
    └── e2e/
```
