# E2E Test Suite Ready

## Test Runner

- **Command**: `pytest tests/e2e -v --e2e-require-all`
- **Expected**: All tests pass with exit code `0` (`0` silent skips under `--e2e-require-all`, with `docker_only` `test_T1_SB05_docker_tier_runtime` running on `ubuntu-latest` CI when Docker Desktop is absent locally on Windows).

## Coverage Summary

| Tier | Count | Description |
|---|---:|---|
| 1. Feature Coverage | 187 | >= 5 happy-path & contract tests per feature (#1-#27) |
| 2. Boundary & Corner | 174 | >= 5 boundary, negative & security tests per feature (#1-#27) |
| 3. Cross-Feature | 30 | Pairwise cross-module integrations (Verifier, Backend, Ledger, Auth, MCP, SPA, BYOA, CI) |
| 4. Real-World Application | 15 | Full multi-step end-to-end user & agent workflows |
| **Total** | **406** | Complete requirement-driven opaque-box E2E suite across 14 `test_*.py` modules |

## Feature Checklist

| Feature | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---:|---:|:---:|:---:|
| #1 Canonical JSON Schemas (`submission.v1`, `verdict.v1`, `config.v1`, `ledger`) & Pydantic v2 | 11 | 7 | ✓ | ✓ |
| #2 Verifier Kernel & Deterministic Runtime (`OPENBLAS_NUM_THREADS=1`, `PYTHONHASHSEED=0`) | 5 | 5 | ✓ | ✓ |
| #3 3-Tier Auto-Detected Sandbox (`docker` / `unshare`+seccomp / `subprocess_watchdog` + AST + audit) | 5 | 10 | ✓ | ✓ |
| #4 Split-Process IPC & Host-Owned Budget Oracles (`grad_oracle`, `step_oracle`, `task_oracle`, block) | 5 | 5 | ✓ | ✓ |
| #5 HMAC Hidden Seeds & Procedural Zero-Secret Anti-Cheat Seed Commitments | 5 | 5 | ✓ | ✓ |
| #6 Task 1: `b1-kv-quant-2bit` (split-proc, `<= 2.00 bpc + 256B`) | 5 | 5 | ✓ | ✓ |
| #7 Task 2: `b1-o1-assoc-recall` (checkpoint split-proc, `<= 65,536 B`) | 5 | 5 | - | ✓ |
| #8 Task 3: `b1-sparse-routing` (block oracle, `<= 1%` blocks, `<= 2.5%` index) | 5 | 5 | - | ✓ |
| #9 Task 4a & 4b: `b1-theory-error-bound` + `-lean` ($S^3$ polytope $K \le 256$ + Lean `v4.36.0`) | 5 | 13 | ✓ | ✓ |
| #10 Task 5: `b2-continual-update` (`aux <= 42,112 B`, `<= 40` steps/task) | 5 | 5 | - | ✓ |
| #11 Task 6: `b3-deep-reasoning-loop` (`<= 48` `step_oracle` iters) | 5 | 5 | - | ✓ |
| #12 Task 7: `b4-sample-efficient-opt` (exact `<= 80` `grad_oracle` calls) | 5 | 5 | ✓ | ✓ |
| #13 Task 8: `b5-length-extrapolation` (`L <= 16` fit, `<= 32 KB`, `L in {16,64,256,1024}`) | 5 | 5 | - | ✓ |
| #14 Task 9: `b6-low-rank-tensor` (exact `Fraction` `<3,3,3>`, `<3,4,5>`, `<4,4,4>`) | 5 | 6 | - | ✓ |
| #15 Public Repo Core & Day-1 Seeded Ledger (`data/*.json`, `registry/`, `config.json`, `join.txt`) | 5 | 5 | ✓ | ✓ |
| #16 Issue Forms & IssueOps Write Bus (`.github/ISSUE_TEMPLATE/`, commands, PRs, Exclusive + Arena) | 5 | 5 | ✓ | ✓ |
| #17 Hardened Two-Stage Workflows (`desk-ops`, `verify-submission`, `verify-lean4`, `lease-janitor`, `pages`) | 6 | 5 | ✓ | ✓ |
| #18 Static Workflow & Schema Audit (`audit_workflows.py`, `validate_schemas.py`, security invariants) | 5 | 5 | ✓ | ✓ |
| #19 FastAPI + SQLite WAL Live Server (`/api/v1/*`, `/snapshot`, `/docs`, `/join.txt`, Docker Compose) | 6 | 6 | ✓ | ✓ |
| #20 4-Tier Progressive GitHub Auth (`A1`–`A4`, numeric `github_id`, zero GH token persistence) | 6 | 7 | ✓ | ✓ |
| #21 Atomic Leases (`BEGIN IMMEDIATE`), Arena Mode, SSE Stream, Artifacts, Graveyard, Critiques, Export | 6 | 7 | ✓ | ✓ |
| #22 Stateless HTTP `/mcp` (`12` tools + `4` resources), `UNTRUSTED_DATA` nonces, CSRF, CORS, Rate Limits | 5 | 7 | ✓ | ✓ |
| #23 Web SPA Core, Dual-Mode 2.5s Bootstrap, Bilingual EN/ZH & Telemetry (`F01`, `F14`, `F16`, `F17`) | 11 | 8 | ✓ | ✓ |
| #24 Bottlenecks, Interactive DAG, 4-Step Anti-Slop Decompose & Task Desk (`F02`–`F05`) | 8 | 7 | ✓ | ✓ |
| #25 Claiming, Auth UI (`A1`–`A4`), Zero-PAT Deep-Links, Classic PAT Guard, Profile & BYOA Hub (`F06`–`F08`) | 10 | 6 | ✓ | ✓ |
| #26 Leaderboard, Registry `[[rsi:...]]`, Graveyard, Critiques, Dual-Helix Export & XSS Isolation (`F09`–`F13`, `F15`) | 9 | 8 | ✓ | ✓ |
| #27 BYOA Suite (`openrsi-cli`, `stdio` `openrsi-mcp` 12+4, `/join.txt`, `Dockerfile.agent`, `.sh`, `reference_agent.py`) | 29 | 12 | ✓ | ✓ |

*(Note: Tier 1 = `187`, Tier 2 = `174`, Tier 3 = `30`, Tier 4 = `15`; Total = `406` across `14` `test_*.py` modules under `tests/e2e/`. Features `#7`, `#8`, `#10`, `#11`, `#13`, `#14` are exercised end-to-end in Tier 4 (`test_t4_12` and `test_t4_13`) rather than dedicated pairwise calls in `test_tier3_cross_feature.py`.)*

## Gate & Handoff Notes for Milestone 6

- **Iteration 4 Gate Result — PASS**:
  - `e2e_reviewer_r4_1` (`5b5dc1c1`): `APPROVE`
  - `e2e_reviewer_r4_2` (`23209b61`): `APPROVE`
  - `e2e_challenger_r4_1` (`ddf69856`): `APPROVE`
  - `e2e_challenger_r4_2` (`85a71d48`): `APPROVE`
  - `e2e_auditor_r4` (`1936561c`): `CLEAN` (`17` `.py` files, `14` test modules, `406` tests, `0` AST/anti-vacuity violations, `162` M1/Tier-3 live checks + `41` M2 checks verified).
- **M6 Integration Notes (from `e2e_auditor_r4/handoff.md`)**:
  1. **Five cross-milestone M3/M4/M5 items observed on newly-landed disk tracks (`-m "not r3"`)** to align prior to the Milestone 6 `--e2e-require-all` gate:
     - `test_f27_t1_join_txt_parity_and_required_sections`: parity divergence between M2 root `join.txt` and M5 `byoa/join.txt`.
     - `test_f23_t1_typecheck_passes` & `test_f23_t1_vite_build_relative_assets_utf8_path`: `'tsc'` / `'vite'` unavailable locally because `frontend/node_modules` has not yet been installed (`npm ci` / `npm install` needed in `frontend/`).
     - `test_t4_08_lease_lifecycle_renew_expire_janitor_reclaim`: M3 backend returned `409` after `ttl_seconds=1` + `1.3s` sleep (lease claim/expiration alignment).
     - `test_t4_11_auth_tier_equivalence_and_github_login_rename_resilience`: M3 backend returned `422 {"detail":"Invalid GitHub login format"}` on `"renamed_handle"` (underscore in GitHub login validation).
  2. **`test_t4_09_anti_slop_decomposition_to_task_to_verified_submission` parent-task submission check**: Step 4 claims the newly decomposed task (`b4-t4-sub-opt`) to verify Task Desk claimability, then claims and submits a verified solution against the registered Day-1 parent task (`b4-sample-efficient-opt`), because `openrsi_verifier.engine.verify_submission` (`verifier/openrsi_verifier/engine.py`) maps only the 10 registered Day-1 tasks.
  3. **`docker_only` CI expectation**: `test_T1_SB05_docker_tier_runtime` (`@pytest.mark.docker_only`) skips locally on Windows when Docker Desktop is absent and is expected to execute live in `ubuntu-latest` CI against `openrsi-sandbox:py312`.
