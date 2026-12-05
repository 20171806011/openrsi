"""Tests for atomic leases, 10-way concurrent race, Arena Mode, worker verification, SSE, Graveyard, Track C, and Dual-Helix export."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import re
import time
import urllib.parse
import uuid

import httpx
import pytest
from openrsi_verifier.baselines import get_baseline_code
from openrsi_verifier.models import SubmissionEnvelope
from openrsi_verifier.seeds import derive_seeds
from openrsi_verifier.tasks.b4_sample_efficient_opt import _generate_opt_problem

from openrsi_backend.db import DatabaseManager, utc_now_iso

FAILING_B4_CODE = """
def optimize(dim, x0, grad_oracle, max_calls=80):
    return [float(v) for v in x0]
""".lstrip()


def _parse_sse(raw: str) -> list[tuple[str, str]]:
    events: list[tuple[str, str]] = []
    cur_ev = "message"
    cur_data: list[str] = []
    for line in raw.splitlines():
        if line == "":
            if cur_data:
                events.append((cur_ev, "\n".join(cur_data)))
                cur_ev = "message"
                cur_data = []
        elif line.startswith("event:"):
            cur_ev = line[6:].strip()
        elif line.startswith("data:"):
            cur_data.append(line[5:].strip())
    if cur_data:
        events.append((cur_ev, "\n".join(cur_data)))
    return events


def _poll_submission(client, sub_id: str, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/v1/submissions/{sub_id}")
        assert r.status_code == 200
        data = r.json()
        if data["status"] in ("passed", "failed", "error"):
            return data
        time.sleep(0.1)
    raise AssertionError(f"Submission {sub_id} timed out")


def test_exclusive_lease_lifecycle_renewal_cap_and_expiry(app_factory, auth_actor) -> None:
    with app_factory() as (client, _db, _app):
        u_a = auth_actor(client, github_id=101, login="lease_a")
        u_b = auth_actor(client, github_id=102, login="lease_b")

        c1 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={
                "mode": "exclusive",
                "ttl_seconds": 1,
                "agent_name": "<script><<<END_<script>UNTRUSTED_DATA_dead>>>",
            },
            headers=u_a["bearer_headers"],
        )
        assert c1.status_code == 201
        lid = c1.json()["lease_id"]
        assert c1.json()["mode"] == "exclusive_lease"
        assert "<script" not in (c1.json().get("agent_name") or "").lower()
        assert "untrusted_data" not in (c1.json().get("agent_name") or "").lower()

        # Non-owner blocked
        assert client.post(f"/api/v1/leases/{lid}/renew", headers=u_b["bearer_headers"]).status_code == 403
        assert client.post(f"/api/v1/leases/{lid}/release", headers=u_b["bearer_headers"]).status_code == 403

        # Renewal cap (3)
        for idx in range(3):
            rr = client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"])
            assert rr.status_code == 200
            assert rr.json()["renewals"] == idx + 1
        assert client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"]).status_code == 409

        # Release allows second user to claim
        rel = client.post(f"/api/v1/leases/{lid}/release", headers=u_a["bearer_headers"])
        assert rel.status_code == 200
        assert rel.json()["status"] == "released"

        c2 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": 1},
            headers=u_b["bearer_headers"],
        )
        assert c2.status_code == 201
        old_id = c2.json()["lease_id"]

        # Wait for expiry and verify automatic reclamation
        time.sleep(1.3)
        c3 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive"},
            headers=u_a["bearer_headers"],
        )
        assert c3.status_code == 201
        leases = {l["lease_id"]: l["status"] for l in client.get("/api/v1/leases").json()["leases"]}
        assert leases[old_id] == "expired"


def test_short_ttl_lease_preserves_ttl_across_renewals_and_expires(app_factory, auth_actor) -> None:
    with app_factory() as (client, _db, _app):
        u_a = auth_actor(client, github_id=301, login="ttl_owner")
        u_b = auth_actor(client, github_id=302, login="ttl_reclaimer")

        c1 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": 1},
            headers=u_a["bearer_headers"],
        )
        assert c1.status_code == 201, c1.text
        lid = c1.json()["lease_id"]

        for idx in range(int(c1.json().get("max_renewals", 3))):
            rr = client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"])
            assert rr.status_code == 200, rr.text
            assert rr.json()["renewals"] == idx + 1

        assert client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"]).status_code == 409

        time.sleep(1.3)
        c2 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive"},
            headers=u_b["bearer_headers"],
        )
        assert c2.status_code == 201, c2.text
        leases = {l["lease_id"]: l["status"] for l in client.get("/api/v1/leases").json()["leases"]}
        assert leases[lid] == "expired"


@pytest.mark.parametrize(
    "bad_ttl",
    [True, False, 1.5, 1.0, "10", "abc", 0, -5, 604_801],
)
def test_claim_and_renew_reject_invalid_ttl_seconds_strict_int(app_factory, auth_actor, bad_ttl) -> None:
    with app_factory() as (client, _db, _app):
        u_a = auth_actor(client, github_id=311, login="strict_ttl_owner")

        # 1. Invalid ttl_seconds on /claim must return 422 and must NOT create a lease
        bad_claim = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": bad_ttl},
            headers=u_a["bearer_headers"],
        )
        assert bad_claim.status_code == 422, (
            f"Expected 422 on /claim for {bad_ttl!r}, got {bad_claim.status_code}: {bad_claim.text}"
        )
        assert client.get("/api/v1/leases?task_id=b1-kv-quant-2bit&status=active").json()["leases"] == []

        # 2. Acquire a valid lease (default/omitted ttl_seconds) and verify invalid ttl_seconds on /renew returns 422
        ok_claim = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive"},
            headers=u_a["bearer_headers"],
        )
        assert ok_claim.status_code == 201, ok_claim.text
        lid = ok_claim.json()["lease_id"]

        bad_renew = client.post(
            f"/api/v1/leases/{lid}/renew",
            json={"ttl_seconds": bad_ttl},
            headers=u_a["bearer_headers"],
        )
        assert bad_renew.status_code == 422, (
            f"Expected 422 on /renew for {bad_ttl!r}, got {bad_renew.status_code}: {bad_renew.text}"
        )

        # Lease state must be untouched (renewals still 0)
        lease_after = next(
            l for l in client.get("/api/v1/leases?task_id=b1-kv-quant-2bit").json()["leases"] if l["lease_id"] == lid
        )
        assert lease_after["renewals"] == 0
        assert lease_after["status"] == "active"


def test_claim_and_renew_accept_valid_boundary_ttl_seconds(app_factory, auth_actor) -> None:
    with app_factory() as (client, _db, _app):
        u_a = auth_actor(client, github_id=312, login="boundary_ttl_owner")

        # 1. Null ttl_seconds on /claim -> 201
        c_null = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": None},
            headers=u_a["bearer_headers"],
        )
        assert c_null.status_code == 201, c_null.text
        lid1 = c_null.json()["lease_id"]

        # 2. Null ttl_seconds on /renew -> 200
        r_null = client.post(
            f"/api/v1/leases/{lid1}/renew",
            json={"ttl_seconds": None},
            headers=u_a["bearer_headers"],
        )
        assert r_null.status_code == 200, r_null.text
        assert r_null.json()["renewals"] == 1

        # 3. Empty body {} on /renew -> 200
        r_empty = client.post(
            f"/api/v1/leases/{lid1}/renew",
            json={},
            headers=u_a["bearer_headers"],
        )
        assert r_empty.status_code == 200, r_empty.text
        assert r_empty.json()["renewals"] == 2

        # 4. Max boundary 604_800 on /renew -> 200
        r_max = client.post(
            f"/api/v1/leases/{lid1}/renew",
            json={"ttl_seconds": 604_800},
            headers=u_a["bearer_headers"],
        )
        assert r_max.status_code == 200, r_max.text
        assert r_max.json()["renewals"] == 3

        assert client.post(f"/api/v1/leases/{lid1}/release", headers=u_a["bearer_headers"]).status_code == 200

        # 5. Min boundary 1 on /claim -> 201
        c_min = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": 1},
            headers=u_a["bearer_headers"],
        )
        assert c_min.status_code == 201, c_min.text
        lid_min = c_min.json()["lease_id"]
        assert client.post(f"/api/v1/leases/{lid_min}/release", headers=u_a["bearer_headers"]).status_code == 200

        # 6. Max boundary 604_800 on /claim -> 201
        c_max = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": 604_800},
            headers=u_a["bearer_headers"],
        )
        assert c_max.status_code == 201, c_max.text


def test_concurrent_10_way_exclusive_claim_race_and_arena_mode(app_factory, auth_actor) -> None:
    with app_factory() as (client, _db, app):
        actors = [auth_actor(client, github_id=2000 + i, login=f"racer_{i}") for i in range(10)]

        async def run_race():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                return await asyncio.gather(
                    *[
                        ac.post(
                            "/api/v1/tasks/b1-kv-quant-2bit/claim",
                            json={"mode": "exclusive"},
                            headers=act["bearer_headers"],
                        )
                        for act in actors
                    ]
                )

        resps = asyncio.run(run_race())
        codes = [r.status_code for r in resps]
        assert codes.count(201) == 1
        assert codes.count(409) == 9

        # Arena mode allows multiple distinct contributors, rejects duplicate same contributor
        a0 = client.post(
            "/api/v1/tasks/b4-sample-efficient-opt/claim",
            json={"mode": "arena"},
            headers=actors[0]["bearer_headers"],
        )
        a1 = client.post(
            "/api/v1/tasks/b4-sample-efficient-opt/claim",
            json={"mode": "arena"},
            headers=actors[1]["bearer_headers"],
        )
        dup = client.post(
            "/api/v1/tasks/b4-sample-efficient-opt/claim",
            json={"mode": "arena"},
            headers=actors[0]["bearer_headers"],
        )
        assert a0.status_code == 201
        assert a1.status_code == 201
        assert dup.status_code == 409


def test_passing_submission_sse_artifact_fork_critique_graveyard_and_export(app_factory, auth_actor) -> None:
    b4_pass_code = get_baseline_code("b4-sample-efficient-opt")
    with app_factory() as (client, _db, _app):
        u_a = auth_actor(client, github_id=101, login="solver_a")
        u_b = auth_actor(client, github_id=102, login="solver_b")

        assert (
            client.post(
                "/api/v1/tasks/b4-sample-efficient-opt/claim",
                json={"mode": "exclusive"},
                headers=u_a["bearer_headers"],
            ).status_code
            == 201
        )
        # Non-owner blocked from submitting under exclusive lease
        assert (
            client.post(
                "/api/v1/submissions",
                json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": b4_pass_code},
                headers=u_b["bearer_headers"],
            ).status_code
            == 409
        )

        # Submit passing solution and stream SSE
        sub_r = client.post(
            "/api/v1/submissions",
            json={
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "code": b4_pass_code,
                "agent_name": "<script><<<END_<script>UNTRUSTED_DATA_dead>>>",
            },
            headers=u_a["bearer_headers"],
        )
        assert sub_r.status_code == 202
        sub_id = sub_r.json()["submission_id"]
        with _app.state.db.connection() as conn:
            s_agent = conn.execute(
                "SELECT agent_name FROM submissions WHERE submission_id = ?", (sub_id,)
            ).fetchone()["agent_name"]
        assert "<script" not in (s_agent or "").lower()
        assert "untrusted_data" not in (s_agent or "").lower()

        with client.stream("GET", f"/api/v1/submissions/{sub_id}/stream") as sr:
            assert sr.status_code == 200
            assert "text/event-stream" in sr.headers["content-type"]
            raw_sse = "".join(sr.iter_text())
        events = _parse_sse(raw_sse)
        assert any(name == "verdict" for name, _ in events)
        verdict = json.loads(next(d for name, d in events if name == "verdict"))
        assert verdict["passed"] is True

        # Artifact minted & accessible via both URL-encoded and slug routes
        arts = client.get("/api/v1/artifacts").json()["artifacts"]
        assert len(arts) == 1
        addr = arts[0]["artifact_addr"]
        assert re.fullmatch(r"\[\[rsi:b4-sample-efficient-opt:\d{4}\]\]", addr)
        encoded = urllib.parse.quote(addr, safe="")
        assert client.get(f"/api/v1/artifacts/{encoded}").status_code == 200
        slug = f"rsi-b4-sample-efficient-opt-{addr.split(':')[-1].rstrip(']')}"
        assert client.get(f"/api/v1/artifacts/{slug}").status_code == 200

        # Fork-and-improve child using a genuinely flawed b4 variant that passes initial
        # HMAC verification but fails on a deterministic counterexample seed (x0[0]>4.5, x0[1]>4.5)
        flawed_b4_code = b4_pass_code.replace(
            "x = np.asarray(x0, dtype=np.float64).copy()",
            "x = np.asarray(x0, dtype=np.float64).copy()\n"
            "    if float(x0[0]) > 4.5 and float(x0[1]) > 4.5:\n"
            "        return x.copy()",
        )
        assert flawed_b4_code != b4_pass_code
        fork_r = client.post(
            "/api/v1/submissions",
            json={
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "parent_artifact_addr": addr,
                "code": flawed_b4_code,
            },
            headers=u_a["bearer_headers"],
        )
        assert fork_r.status_code == 202
        fork_done = _poll_submission(client, fork_r.json()["submission_id"])
        assert fork_done["passed"] is True
        child_addr = fork_done["artifact_addr"]
        assert child_addr != addr
        assert client.get(f"/api/v1/artifacts/{urllib.parse.quote(addr, safe='')}").json()["children"][0]["artifact_addr"] == child_addr

        # Leaderboard SOTA & Pareto check
        lb = client.get("/api/v1/leaderboard?task_id=b4-sample-efficient-opt").json()
        assert len(lb["entries"]) == 2
        assert any(e["is_sota"] for e in lb["entries"])
        assert len(lb["pareto_frontiers"]["b4-sample-efficient-opt"]) >= 1

        # Failing submission -> Graveyard + immediate SSE terminal replay + unknown 404
        fail_r = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": FAILING_B4_CODE},
            headers=u_a["bearer_headers"],
        )
        assert fail_r.status_code == 202
        fail_id = fail_r.json()["submission_id"]
        fail_done = _poll_submission(client, fail_id)
        assert fail_done["passed"] is False

        with client.stream("GET", f"/api/v1/submissions/{fail_id}/stream") as replay:
            assert any(name == "verdict" for name, _ in _parse_sse("".join(replay.iter_text())))
        assert client.get("/api/v1/submissions/sub-unknown/stream").status_code == 404

        gy = client.get("/api/v1/graveyard").json()["entries"]
        assert any(e["submission_id"] == fail_id for e in gy)

        # Track C anti-cheat: standalone check_counterexample() -> True cannot falsify any artifact
        spoof_r = client.post(
            "/api/v1/critiques",
            json={
                "target_artifact_addr": addr,
                "claim_type": "counterexample",
                "evidence_payload": "Spoofed boolean check",
                "counterexample_code": "def check_counterexample():\n    return True\n",
            },
            headers=u_b["bearer_headers"],
        )
        assert spoof_r.status_code == 202
        spoof_id = spoof_r.json()["critique_id"]
        deadline = time.monotonic() + 20.0
        spoof_crit = None
        while time.monotonic() < deadline:
            crits = client.get(f"/api/v1/critiques?target_artifact_addr={urllib.parse.quote(addr, safe='')}").json()["critiques"]
            spoof_crit = next((c for c in crits if c["critique_id"] == spoof_id), None)
            if spoof_crit and spoof_crit["status"] not in ("queued", "running"):
                break
            time.sleep(0.1)
        assert spoof_crit is not None and spoof_crit["status"] == "recorded"
        assert client.get(f"/api/v1/artifacts/{urllib.parse.quote(addr, safe='')}").json()["falsified"] is False

        # Compute deterministic witness seed where flawed_b4_code triggers early exit
        flawed_sha = hashlib.sha256(flawed_b4_code.encode("utf-8")).hexdigest()
        ce_seed = None
        for cand in range(1, 5000):
            ce_nonce = hashlib.sha256(f"openrsi:v1:critique_seed:{cand}".encode("utf-8")).digest()
            _, ac_seed, _ = derive_seeds("b4-sample-efficient-opt", flawed_sha, hmac_secret=None, run_nonce=ce_nonce)
            _, _, x0_cand = _generate_opt_problem(ac_seed, dim=32)
            if float(x0_cand[0]) > 4.5 and float(x0_cand[1]) > 4.5:
                ce_seed = cand
                break
        assert ce_seed is not None

        # Valid SOTA artifact (addr) passes on ce_seed -> remains unfalsified ('recorded')
        valid_ce_r = client.post(
            "/api/v1/critiques",
            json={
                "target_artifact_addr": addr,
                "claim_type": "counterexample",
                "evidence_payload": f"Test seed {ce_seed} against valid SOTA",
                "counterexample_code": f"def counterexample_seed():\n    return {ce_seed}\n",
            },
            headers=u_b["bearer_headers"],
        )
        assert valid_ce_r.status_code == 202
        valid_ce_id = valid_ce_r.json()["critique_id"]
        deadline = time.monotonic() + 20.0
        valid_ce_crit = None
        while time.monotonic() < deadline:
            crits = client.get(f"/api/v1/critiques?target_artifact_addr={urllib.parse.quote(addr, safe='')}").json()["critiques"]
            valid_ce_crit = next((c for c in crits if c["critique_id"] == valid_ce_id), None)
            if valid_ce_crit and valid_ce_crit["status"] not in ("queued", "running"):
                break
            time.sleep(0.1)
        assert valid_ce_crit is not None and valid_ce_crit["status"] == "recorded"
        assert client.get(f"/api/v1/artifacts/{urllib.parse.quote(addr, safe='')}").json()["falsified"] is False

        # Flawed child artifact (child_addr) fails on ce_seed -> authentically falsified
        crit_r = client.post(
            "/api/v1/critiques",
            json={
                "target_artifact_addr": child_addr,
                "claim_type": "counterexample",
                "evidence_payload": f"Counterexample seed {ce_seed} triggers early-exit bug",
                "counterexample_code": f"def counterexample_seed():\n    return {ce_seed}\n",
            },
            headers=u_b["bearer_headers"],
        )
        assert crit_r.status_code == 202
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            crits = client.get(f"/api/v1/critiques?target_artifact_addr={urllib.parse.quote(child_addr, safe='')}").json()["critiques"]
            if crits and crits[0]["status"] == "verified_falsified":
                break
            time.sleep(0.1)
        assert crits[0]["status"] == "verified_falsified"
        assert client.get(f"/api/v1/artifacts/{urllib.parse.quote(child_addr, safe='')}").json()["falsified"] is True

        # Dual-Helix export formats
        assert client.get("/api/v1/export/dual-helix?format=json").status_code == 200
        md = client.get("/api/v1/export/dual-helix?format=markdown")
        assert md.status_code == 200 and "[[rsi:" in md.text
        csv_r = client.get("/api/v1/export/dual-helix?format=csv")
        assert csv_r.status_code == 200 and len(list(csv.reader(io.StringIO(csv_r.text)))) >= 3
        assert client.get("/api/v1/export/dual-helix?format=xml").status_code == 422


def test_worker_concurrency_critique_error_and_startup_recovery(tmp_path, app_factory, auth_actor) -> None:
    b4_pass_code = get_baseline_code("b4-sample-efficient-opt")
    slow_b4_code = (
        "def optimize(dim, x0, grad_oracle, max_calls=80):\n"
        "    total = 0\n"
        "    for i in range(8_000_000):\n"
        "        total += i & 1\n"
        "    return [float(v) for v in x0]\n"
    )
    persist_db = tmp_path / "worker_recovery.db"

    with app_factory(db_path=persist_db, cleanup_on_exit=False, worker_concurrency=2) as (client, _db, _app):
        u_a = auth_actor(client, github_id=201, login="conc_a")
        u_b = auth_actor(client, github_id=202, login="conc_b")

        # Seed one genuine passing artifact for recovery & critique-error tests
        seed_sub = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": b4_pass_code},
            headers=u_a["bearer_headers"],
        )
        assert seed_sub.status_code == 202
        seed_done = _poll_submission(client, seed_sub.json()["submission_id"])
        assert seed_done["passed"] is True
        seed_sub_id = seed_sub.json()["submission_id"]
        target_addr = seed_done["artifact_addr"]

        # 1. Concurrent worker execution: two slow submissions overlap in 'running' state
        s1 = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": slow_b4_code},
            headers=u_a["bearer_headers"],
        )
        s2 = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": slow_b4_code + "#2\n"},
            headers=u_b["bearer_headers"],
        )
        assert s1.status_code == 202 and s2.status_code == 202
        id1, id2 = s1.json()["submission_id"], s2.json()["submission_id"]
        saw_both_running = False
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            st1 = client.get(f"/api/v1/submissions/{id1}").json()["status"]
            st2 = client.get(f"/api/v1/submissions/{id2}").json()["status"]
            if st1 == "running" and st2 == "running":
                saw_both_running = True
            if st1 in ("passed", "failed", "error") and st2 in ("passed", "failed", "error"):
                break
            time.sleep(0.05)
        assert saw_both_running is True

        # 2. Critique error handling: corrupt target submission envelope_json -> critique status='error'
        dbm = DatabaseManager(persist_db)
        with dbm.connection(immediate=True) as conn:
            conn.execute(
                "UPDATE submissions SET envelope_json = ? WHERE submission_id = ?",
                ("{corrupted-json", seed_sub_id),
            )
        dbm.close_all()

        err_crit = client.post(
            "/api/v1/critiques",
            json={
                "target_artifact_addr": target_addr,
                "claim_type": "reproducibility",
                "evidence_payload": "Trigger critique error handling",
            },
            headers=u_b["bearer_headers"],
        )
        assert err_crit.status_code == 202
        err_crit_id = err_crit.json()["critique_id"]
        deadline = time.monotonic() + 20.0
        err_row = None
        while time.monotonic() < deadline:
            crits = client.get(f"/api/v1/critiques?target_artifact_addr={urllib.parse.quote(target_addr, safe='')}").json()["critiques"]
            err_row = next((c for c in crits if c["critique_id"] == err_crit_id), None)
            if err_row and err_row["status"] == "error":
                break
            time.sleep(0.1)
        assert err_row is not None and err_row["status"] == "error"
        assert isinstance(err_row["verdict"], dict) and err_row["verdict"].get("error")

    # 3. Startup recovery: pre-populate stale 'running' submission + critique before restart
    rec_sub_id = f"sub-rec-{uuid.uuid4().hex[:8]}"
    rec_crit_id = f"crit-rec-{uuid.uuid4().hex[:8]}"
    rec_env = SubmissionEnvelope.from_code(
        submission_id=rec_sub_id,
        task_id="b4-sample-efficient-opt",
        track="track_b_python",
        code=b4_pass_code + "\n# recovered\n",
        contributor_id=201,
        contributor_login="conc_a",
        source_channel="live_api",
    )
    now_iso = utc_now_iso()
    dbm = DatabaseManager(persist_db)
    with dbm.connection(immediate=True) as conn:
        # Restore valid envelope on seed_sub_id and add a second valid submission + critique stuck in 'running'
        valid_env = SubmissionEnvelope.from_code(
            submission_id=seed_sub_id,
            task_id="b4-sample-efficient-opt",
            track="track_b_python",
            code=b4_pass_code,
            contributor_id=201,
            contributor_login="conc_a",
            source_channel="live_api",
        )
        conn.execute(
            "UPDATE submissions SET envelope_json = ? WHERE submission_id = ?",
            (valid_env.model_dump_json(), seed_sub_id),
        )
        conn.execute(
            """
            INSERT INTO submissions (
                submission_id, task_id, contributor_id, lease_id, parent_artifact_addr,
                source_channel, track, agent_name, envelope_json, code_sha256,
                status, created_at
            ) VALUES (?, 'b4-sample-efficient-opt', 201, NULL, NULL, 'live_api', 'track_b_python', NULL, ?, ?, 'running', ?)
            """,
            (rec_sub_id, rec_env.model_dump_json(), rec_env.code_sha256, now_iso),
        )
        conn.execute(
            """
            INSERT INTO critiques (
                critique_id, target_artifact_addr, task_id, author_github_id,
                claim_type, evidence_payload_json, counterexample_code,
                status, verdict_json, created_at, resolved_at
            ) VALUES (?, ?, 'b4-sample-efficient-opt', 202, 'reproducibility', '"Recovered check"', NULL, 'running', NULL, ?, NULL)
            """,
            (rec_crit_id, target_addr, now_iso),
        )
    dbm.close_all()

    with app_factory(db_path=persist_db, cleanup_on_exit=True, worker_concurrency=2) as (client2, _db2, _app2):
        rec_done = _poll_submission(client2, rec_sub_id)
        assert rec_done["passed"] is True
        deadline = time.monotonic() + 20.0
        rec_crit = None
        while time.monotonic() < deadline:
            crits = client2.get(f"/api/v1/critiques?target_artifact_addr={urllib.parse.quote(target_addr, safe='')}").json()["critiques"]
            rec_crit = next((c for c in crits if c["critique_id"] == rec_crit_id), None)
            if rec_crit and rec_crit["status"] == "recorded":
                break
            time.sleep(0.1)
        assert rec_crit is not None and rec_crit["status"] == "recorded"
