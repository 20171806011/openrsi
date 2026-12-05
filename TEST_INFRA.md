# OpenRSI E2E Testing Infrastructure (`TEST_INFRA.md`)

**Authoritative Sources**:
- `.agents/teamwork/ORIGINAL_REQUEST.md`
- `PROJECT.md` (§ Feature Inventory & § Interface Contracts)

---

## 1. Test Philosophy & Opaque-Box Governance

1. **Requirement-Driven, Opaque-Box Only**: Every test in `tests/e2e/` is derived strictly from `ORIGINAL_REQUEST.md` and `PROJECT.md § Interface Contracts`. Tests interact exclusively through documented public interfaces:
   - **R3 Verifier**: `openrsi_verifier.engine.verify_submission(...)`, `openrsi_verifier.tasks.registry`, and `python -m openrsi_verifier.cli verify ...` (stdout, exit codes, `verdict.json` files).
   - **R1/R2 Public Core & CI**: `schemas/*.json`, `data/*.json`, `config.json`, `join.txt`, `.gitattributes`, `.github/ISSUE_TEMPLATE/*.yml`, `.github/workflows/*.yml`, `scripts/audit_workflows.py`, `scripts/validate_schemas.py`, and isolated `tmp_path` dry runs of `scripts/ci/*.py`.
   - **R4 Live Server**: HTTP/ASGI endpoints (`/api/v1/*`, `/docs`, `/openapi.json`, `/join.txt`, SSE `/api/v1/submissions/{id}/stream`, stateless Streamable HTTP `/mcp`), HTTP status codes, headers (`X-OpenRSI-CSRF`, CORS, `Retry-After`, security headers), and read-only SQLite token non-persistence verification.
   - **R5 Web SPA**: `npm run typecheck`, `npm run build`, assembled `/openrsi/` static bundle (`dist/` + `data/*.json` + `config.json` + `join.txt`), and Playwright DOM / ARIA / `sessionStorage` / `localStorage` / console / dialog / network-route assertions.
   - **R5 BYOA Suite**: `openrsi-cli` subprocess calls, real JSON-RPC 2.0 `mcp.client.stdio.stdio_client` sessions (`12` tools + `4` resources), `openrsi-local-check.sh` via Git Bash, `Dockerfile.agent` structural verification, and `reference_agent.py`.
2. **Zero Internal Coupling & Zero Implementation Modification**:
   - `tests/e2e/` **NEVER** imports private internal helpers from `verifier/`, `backend/`, `frontend/src/`, or `byoa/`, and **NEVER** modifies any file outside `TEST_INFRA.md` and `tests/e2e/**`.
3. **Zero Silent Skips at Gate (`--e2e-require-all`)**:
   - Top-level module imports of M1–M5 packages and module-level `pytest.skip(..., allow_module_level=True)` are **prohibited** so `pytest --collect-only tests/e2e` always discovers 100% of test items.
   - During parallel pre-landing execution, missing milestone files/packages skip cleanly at fixture evaluation time (`require_path`, `require_package`, `require_backend`, `require_frontend`, `require_byoa`).
   - Passing `--e2e-require-all` (or setting `OPENRSI_E2E_REQUIRE_ALL=1`) turns every missing milestone dependency into an immediate `pytest.fail(...)`, enforcing zero skips for the Milestone 6 Gate.

---

## 2. Test Architecture & Execution Commands

### 2.1 Four-Tier Test Hierarchy
| Marker | Tier | Purpose | Minimum Target (`N = 27`) |
|---|---|---|---|
| `tier1` | **Tier 1 — Feature Coverage** | Primary happy-path behavior & contract compliance for every feature `#1`–`#27` | `>= 135` (`>= 5` per feature) |
| `tier2` | **Tier 2 — Boundary & Security** | Boundary values, negative inputs, race conditions, budget/timeout/AST/XSS/`UNTRUSTED_DATA`/CSRF/rate-limit enforcement | `>= 135` (`>= 5` per feature) |
| `tier3` | **Tier 3 — Cross-Feature Pairwise** | Cross-module pairwise integrations (Verifier ↔ Backend ↔ Ledger, Auth ↔ Lease ↔ MCP, SPA ↔ Live/Static ↔ Issue Forms, BYOA ↔ Backend/Static) | `>= 27` |
| `tier4` | **Tier 4 — Real-World Scenarios** | Full multi-step end-to-end platform workflows across all layers | `>= 14` |
| **Total** | **All Tiers** | Complete E2E verification suite (`TEST_READY.md` gate) | `>= 311` |

Auxiliary markers registered in `tests/e2e/conftest.py`:
- Requirement tracks: `r1`, `r2`, `r3`, `r4`, `r5`
- Environment capabilities: `lean4`, `playwright`, `docker_only`, `slow`

### 2.2 Standard Pytest Commands
```powershell
# 1. Collection audit (always exits 0, pre- or post-landing)
pytest --collect-only -q tests/e2e
pytest --collect-only -q -m tier1 tests/e2e
pytest --collect-only -q -m tier2 tests/e2e
pytest --collect-only -q -m tier3 tests/e2e
pytest --collect-only -q -m tier4 tests/e2e

# 2. Pre-landing incremental run (skips unlanded milestones cleanly)
pytest tests/e2e -v

# 3. Milestone 6 Gate run (zero skips allowed for M1-M5; fails loudly if anything missing)
pytest tests/e2e -v --e2e-require-all

# 4. Run individual tiers or requirement tracks
pytest tests/e2e -v -m tier1
pytest tests/e2e -v -m tier2
pytest tests/e2e -v -m tier3
pytest tests/e2e -v -m tier4
pytest tests/e2e -v -m "r1 or r2 or r3"
pytest tests/e2e -v -m r4
pytest tests/e2e -v -m r5
```

### 2.3 Pass / Fail Semantics
- **Pass**: All executed assertions succeed (`exit 0`). In M6 (`--e2e-require-all`), `0` skips (except hardware-impossible `docker_only` on local Windows where Docker Desktop is absent, which runs live on `ubuntu-latest` CI).
- **Fail**: Any assertion mismatch, unexpected HTTP 500, `WinError 32` teardown leak, non-zero script exit on valid data, XSS dialog/script execution, `UNTRUSTED_DATA` breakout, or missing milestone under `--e2e-require-all`.

---

## 3. Full Feature Coverage Inventory (Features `#1`–`#27`)

| # | Product Feature (`PROJECT.md`) | Source | Test Module(s) | Tier 1 | Tier 2 | Tier 3 / 4 |
|---|---|---|---|---|---|---|
| 1 | Canonical JSON Schemas (`submission.v1`, `verdict.v1`, `config.v1`, `ledger`) & Pydantic v2 | R1, R2, R3 | `test_r3_schemas_and_kernel.py` | `>= 5` | `>= 5` | T3, T4 |
| 2 | Verifier Kernel & Deterministic Runtime (`OPENBLAS_NUM_THREADS=1`, `PYTHONHASHSEED=0`) | R3 | `test_r3_schemas_and_kernel.py` | `>= 5` | `>= 5` | T3, T4 |
| 3 | 3-Tier Auto-Detected Sandbox (`docker` / `unshare`+seccomp / `subprocess_watchdog` + AST + audit) | R2, R3 | `test_r3_schemas_and_kernel.py` | `>= 5` | `>= 5` | T3, T4 |
| 4 | Split-Process IPC & Host-Owned Budget Oracles (`grad_oracle`, `step_oracle`, `task_oracle`, block) | R3 | `test_r3_schemas_and_kernel.py` | `>= 5` | `>= 5` | T3, T4 |
| 5 | HMAC Hidden Seeds & Procedural Zero-Secret Anti-Cheat Seed Commitments | R3 | `test_r3_schemas_and_kernel.py` | `>= 5` | `>= 5` | T3, T4 |
| 6 | Task 1: `b1-kv-quant-2bit` (split-proc, `<= 2.00 bpc + 256B`) | R3.1 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 7 | Task 2: `b1-o1-assoc-recall` (checkpoint split-proc, `<= 65,536 B`) | R3.2 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 8 | Task 3: `b1-sparse-routing` (block oracle, `<= 1%` blocks, `<= 2.5%` index) | R3.3 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 9 | Task 4a & 4b: `b1-theory-error-bound` + `-lean` ($S^3$ polytope $K \le 256$ + Lean `v4.36.0`) | R2, R3.4 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 10 | Task 5: `b2-continual-update` (`aux <= 42,112 B`, `<= 40` steps/task) | R3.5 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 11 | Task 6: `b3-deep-reasoning-loop` (`<= 48` `step_oracle` iters) | R3.6 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 12 | Task 7: `b4-sample-efficient-opt` (exact `<= 80` `grad_oracle` calls) | R3.7 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 13 | Task 8: `b5-length-extrapolation` (`L <= 16` fit, `<= 32 KB`, `L in {16,64,256,1024}`) | R3.8 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 14 | Task 9: `b6-low-rank-tensor` (exact `Fraction` `<3,3,3>`, `<3,4,5>`, `<4,4,4>`) | R3.9 | `test_r3_tasks_b1_b6.py` | `>= 5` | `>= 5` | T3, T4 |
| 15 | Public Repo Core & Day-1 Seeded Ledger (`data/*.json`, `registry/`, `config.json`, `join.txt`) | R1 | `test_r1_r2_public_core_and_workflows.py` | `>= 5` | `>= 5` | T3, T4 |
| 16 | Issue Forms & IssueOps Write Bus (`.github/ISSUE_TEMPLATE/`, commands, PRs, Exclusive + Arena) | R1 | `test_r1_r2_public_core_and_workflows.py` | `>= 5` | `>= 5` | T3, T4 |
| 17 | Hardened Two-Stage Workflows (`desk-ops`, `verify-submission`, `verify-lean4`, `lease-janitor`, `pages`) | R1, R2 | `test_r1_r2_public_core_and_workflows.py` | `>= 5` | `>= 5` | T3, T4 |
| 18 | Static Workflow & Schema Audit (`audit_workflows.py`, `validate_schemas.py`, security invariants) | R2 | `test_r1_r2_public_core_and_workflows.py` | `>= 5` | `>= 5` | T3, T4 |
| 19 | FastAPI + SQLite WAL Live Server (`/api/v1/*`, `/snapshot`, `/docs`, `/join.txt`, Docker Compose) | R4 | `test_r4_backend_system.py` | `>= 6` | `>= 6` | T3, T4 |
| 20 | 4-Tier Progressive GitHub Auth (`A1`–`A4`, numeric `github_id`, zero GH token persistence) | R4 | `test_r4_backend_auth.py` | `>= 6` | `>= 7` | T3, T4 |
| 21 | Atomic Leases (`BEGIN IMMEDIATE`), Arena Mode, SSE Stream, Artifacts, Graveyard, Critiques, Export | R4 | `test_r4_backend_leases_sse.py` | `>= 6` | `>= 7` | T3, T4 |
| 22 | Stateless HTTP `/mcp` (`12` tools + `4` resources), `UNTRUSTED_DATA` nonces, CSRF, CORS, Rate Limits | R4 | `test_r4_backend_mcp_security.py` | `>= 5` | `>= 7` | T3, T4 |
| 23 | Web SPA Core, Dual-Mode 2.5s Bootstrap, Bilingual EN/ZH & Telemetry (`F01`, `F14`, `F16`, `F17`) | R5 | `test_r5_spa_core.py` | `>= 11` | `>= 8` | T3, T4 |
| 24 | Bottlenecks, Interactive DAG, 4-Step Anti-Slop Decompose & Task Desk (`F02`–`F05`) | R5 | `test_r5_spa_views.py` | `>= 8` | `>= 7` | T3, T4 |
| 25 | Claiming, Auth UI (`A1`–`A4`), Zero-PAT Deep-Links, Classic PAT Guard, Profile (`#/profile/<id>`) & BYOA Hub (`F06`–`F08`) | R5 | `test_r5_spa_auth_byoa.py` | `>= 10` | `>= 6` | T3, T4 |
| 26 | Leaderboard, Registry `[[rsi:...]]`, Graveyard, Critiques, Dual-Helix Export & XSS Isolation (`F09`–`F13`, `F15`) | R5 | `test_r5_spa_security_export.py` | `>= 9` | `>= 8` | T3, T4 |
| 27 | BYOA Suite (`openrsi-cli`, `stdio` `openrsi-mcp` 12+4, `/join.txt`, `Dockerfile.agent`, `.sh`, `reference_agent.py`) | R5 | `test_r5_byoa.py` | `>= 29` | `>= 12` | T3, T4 |

### 3.1 Complete `tests/e2e/` Module Inventory (`14` Test Modules, `17` `.py` Files Total)
- **Shared Fixtures & Payloads (`3` support files)**:
  - `tests/e2e/__init__.py`
  - `tests/e2e/conftest.py` (milestone gates, `backend_env_factory`, `live_server`, `spa_port` CORS coordination, `spa_static_server`, `playwright_browser`, `open_stdio_mcp_session`)
  - `tests/e2e/_payloads.py` (self-contained calibrated Day-1 payloads, exact $S^3$ polytope & Lean 4 B4-orbit proof, AlphaTensor decompositions, XSS/Anti-Slop cases)
- **Tier 1 & Tier 2 Feature Modules (`12` modules, `361` tests: `187` Tier 1 + `174` Tier 2)**:
  - `test_r1_r2_public_core_and_workflows.py`, `test_r3_schemas_and_kernel.py`, `test_r3_tasks_b1_b6.py`, `test_r4_backend_system.py`, `test_r4_backend_auth.py`, `test_r4_backend_leases_sse.py`, `test_r4_backend_mcp_security.py`, `test_r5_spa_core.py`, `test_r5_spa_views.py`, `test_r5_spa_auth_byoa.py`, `test_r5_spa_security_export.py`, `test_r5_byoa.py`
- **Tier 3 Cross-Feature Pairwise Module (`tests/e2e/test_tier3_cross_feature.py`, `30` tests)**:
  - Verifier ↔ Schemas/Sandbox/Lean4 (`test_t3_01`–`test_t3_03`)
  - Backend ↔ Ledger/Auth/SSE/HTTP-MCP/Lineage/Critiques/Decompose/Export (`test_t3_04`–`test_t3_15`)
  - SPA ↔ Live/Static/IssueForms/XSS (`test_t3_16`–`test_t3_20`, `test_t3_30`)
  - BYOA CLI/MCP ↔ Backend/Static/Verifier (`test_t3_21`–`test_t3_24`)
  - IssueOps/CI/Audit ↔ Schemas/Verifier (`test_t3_25`–`test_t3_29`)
- **Tier 4 Real-World Scenario Module (`tests/e2e/test_tier4_scenarios.py`, `15` tests)**

---

## 4. Real-World Application Scenarios (Tier 4)

Covered in `tests/e2e/test_tier4_scenarios.py` (15 end-to-end scenarios):
1. `test_t4_01_exclusive_vs_arena_multi_agent_contention`: Concurrent exclusive lease race + release + multi-agent Arena ranking.
2. `test_t4_02_reference_agent_autonomous_rsi_loop_against_live_server`: Autonomous `reference_agent.py` lifecycle against live server.
3. `test_t4_03_browser_dual_mode_graceful_degradation_and_export`: Playwright SPA Live Mode → EN/ZH + Export → backend offline → 2.5s probe fallback → Anti-Slop Deep-Link.
4. `test_t4_04_mcp_agent_solve_debug_and_critique_loop`: Real `stdio` `openrsi-mcp` agent reads skills, diagnoses failure via `openrsi_local_verify`, repairs, submits, and inspects graveyard.
5. `test_t4_05_fork_and_improve_lineage_and_track_c_falsification`: Fork-and-improve `parent_artifact_addr` lineage + Track C critique falsification.
6. `test_t4_06_issueops_python_submission_end_to_end_dry_run`: Full `[CLAIM]` + `[SUBMISSION]` → `openrsi_verifier.cli` → `publish_verdict` → `[[rsi:...]]` ledger update.
7. `test_t4_07_issueops_lean4_proof_and_tamper_rejection_dry_run`: Zero-Mathlib Lean `v4.36.0` proof pass + `Spec.lean` tamper / `sorry` rejection.
8. `test_t4_08_lease_lifecycle_renew_expire_janitor_reclaim`: Renewal cap enforcement + TTL expiration + `lease_janitor` reclamation.
9. `test_t4_09_anti_slop_decomposition_to_task_to_verified_submission`: 4-step Anti-Slop decomposition → DAG/task creation → claim decomposed task & verify parent-task solution.
10. `test_t4_10_end_to_end_xss_and_prompt_injection_defense`: End-to-end `<script>` / `javascript:` / `<<<END_UNTRUSTED_DATA_...>>>` sanitization across Backend, `/mcp`, `openrsi-mcp`, and Playwright SPA.
11. `test_t4_11_auth_tier_equivalence_and_github_login_rename_resilience`: `A3` + `A4` identity continuity under immutable `github_id` across `github_login` rename with zero stored GH tokens.
12. `test_t4_12_b1_spearhead_all_four_tasks_verified_pipeline`: All 4 B1 spearhead tasks (`b1-kv-quant-2bit`, `b1-o1-assoc-recall`, `b1-sparse-routing`, `b1-theory-error-bound`) verified via Live Server + SSE.
13. `test_t4_13_b2_through_b6_cross_track_full_ledger_and_export`: All 5 B2–B6 tasks verified end-to-end + Dual-Helix JSON/Markdown/CSV export.
14. `test_t4_14_server_defense_in_depth_csrf_cors_ratelimit_sandbox`: Combined CSRF `403`, CORS origin block, `429 Retry-After` rate limiting, and sandbox AST/timeout rejection.
15. `test_t4_15_github_pages_static_bundle_and_cli_parity`: Built Pages bundle (`dist/` + `data/` + `config.json` + `join.txt`) parity between Playwright SPA and `openrsi-cli`.

---

## 5. Windows Python 3.12 Environment & Compatibility Notes

1. **Non-ASCII Workspace Path (`C:\Users\李则徐\...`)**:
   - `deterministic_env` forces `PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`, `PYTHONHASHSEED=0`, `OPENBLAS_NUM_THREADS=1`, `OMP_NUM_THREADS=1`, `MKL_NUM_THREADS=1`, `VECLIB_MAXIMUM_THREADS=1`, `NUMEXPR_NUM_THREADS=1`.
   - All file I/O and `subprocess.run` calls specify explicit `encoding="utf-8", errors="replace"`.
2. **Absence of Local Docker on Windows**:
   - Tier 1 Docker container execution (`openrsi-sandbox:py312`) is gated by `docker_daemon_available()` (executed in `ubuntu-latest` CI; flagged `docker_only`).
   - All local Windows runtime verification executes cleanly under Tier 3 `subprocess_watchdog`, while hardened Docker flags (`--network=none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=32 --memory=512m --cpus=1.0 --user 65534:65534`) and `Dockerfile`s are validated statically.
3. **SQLite WAL `WinError 32` Teardown Hygiene**:
   - `win_sqlite_db` and `backend_env_factory` / `live_server` enforce ASGI lifespan exit, explicit connection closing, `PRAGMA wal_checkpoint(TRUNCATE)` when inspecting DBs, `gc.collect()`, and bounded retry unlink on `-wal`/`-shm` sidecars.
4. **Git Bash Resolution**:
   - Because `bash` is not on default Windows `PATH`, `find_bash_executable()` resolves `C:\Program Files\Git\bin\bash.exe` / `C:\Program Files\Git\usr\bin\bash.exe` (ignoring `System32\bash.exe` WSL stub) to run `byoa/openrsi-local-check.sh`.
5. **Playwright Browser Channel Fallback**:
   - Because `$env:LOCALAPPDATA\ms-playwright` has no downloaded Chromium binary locally, `playwright_launch_kwargs()` probes bundled Chromium first and falls back to installed Windows `channel="msedge"` or `channel="chrome"` (`headless=True`).
6. **Lean `v4.36.0` Toolchain**:
   - Verified locally at `C:\lean4\elan\bin\lean.exe` (`leanprover/lean4:v4.36.0`), executing zero-Mathlib compilation and `#print axioms` checks natively on Windows.

---

## 6. Coverage Threshold Summary

- **Product Features (`N`)**: `27` (`#1`–`#27` in `PROJECT.md § Feature Inventory`).
- **Minimum Floor**:
  - Each feature `#1`–`#27`: `>= 5` Tier 1 and `>= 5` Tier 2 tests.
  - Platform totals: `Tier 1 >= 135`, `Tier 2 >= 135`, `Tier 3 >= 27`, `Tier 4 >= 14`, **`Total >= 311`**.
- **Collected Suite Totals**: `406` tests across `14` `test_*.py` modules (`187` Tier 1, `174` Tier 2, `30` Tier 3 in `test_tier3_cross_feature.py`, `15` Tier 4 in `test_tier4_scenarios.py`) with zero stub/facade assertions.
