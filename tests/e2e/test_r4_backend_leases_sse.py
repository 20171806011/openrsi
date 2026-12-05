"""R4 E2E tests for Feature #21: Atomic Leases, Arena Mode, SSE Verification Stream, Registry & Export."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import time
from typing import Any

import httpx
import pytest

from conftest import run_async

pytestmark = [pytest.mark.r4]


def _parse_sse_events(raw_text: str) -> list[tuple[str, str]]:
    events: list[tuple[str, str]] = []
    cur_event = "message"
    cur_data: list[str] = []
    for line in raw_text.splitlines():
        if line == "":
            if cur_data:
                events.append((cur_event, "\n".join(cur_data)))
                cur_event = "message"
                cur_data = []
        elif line.startswith("event:"):
            cur_event = line[6:].strip()
        elif line.startswith("data:"):
            cur_data.append(line[5:].strip())
    if cur_data:
        events.append((cur_event, "\n".join(cur_data)))
    return events


def _wait_for_submission(client, sub_id: str, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/v1/submissions/{sub_id}")
        assert r.status_code == 200
        d = r.json()
        if d.get("status") in {"passed", "failed", "completed", "error"} or d.get("verdict"):
            return d
        time.sleep(0.15)
    raise AssertionError(f"Submission {sub_id} did not finish within {timeout}s")


@pytest.mark.tier1
def test_T1_F21_01_exclusive_lease_lifecycle(backend_env_factory, auth_actor_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        u_b = auth_actor_factory(client, github_id=102, login="user_b")

        c1 = client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"])
        assert c1.status_code in (200, 201)
        lease = c1.json()
        lease_id = lease["lease_id"]
        assert lease["status"] == "active"

        r1 = client.post(f"/api/v1/leases/{lease_id}/renew", headers=u_a["bearer_headers"])
        assert r1.status_code == 200
        assert r1.json().get("renewals", r1.json().get("renew_count")) == 1

        rel = client.post(f"/api/v1/leases/{lease_id}/release", headers=u_a["bearer_headers"])
        assert rel.status_code == 200
        assert rel.json()["status"] == "released"

        c2 = client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_b["bearer_headers"])
        assert c2.status_code in (200, 201)


@pytest.mark.tier1
def test_T1_F21_02_arena_mode_concurrent_claims(backend_env_factory, auth_actor_factory, payloads) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        u_b = auth_actor_factory(client, github_id=102, login="user_b")

        arena_task = {**payloads.VALID_DECOMPOSE_PAYLOAD, "proposed_task_id": "b1-arena-test", "claim_mode": "arena", "arena_mode": True}
        assert client.post("/api/v1/tasks", json=arena_task, headers=u_a["bearer_headers"]).status_code in (200, 201)

        ca = client.post("/api/v1/tasks/b1-arena-test/claim", json={"mode": "arena"}, headers=u_a["bearer_headers"])
        cb = client.post("/api/v1/tasks/b1-arena-test/claim", json={"mode": "arena"}, headers=u_b["bearer_headers"])
        assert ca.status_code in (200, 201)
        assert cb.status_code in (200, 201)
        assert ca.json()["lease_id"] != cb.json()["lease_id"]

        leases_r = client.get("/api/v1/leases")
        assert leases_r.status_code == 200, leases_r.text
        leases = leases_r.json()["leases"]
        active_arena = [l for l in leases if l["task_id"] == "b1-arena-test" and l["status"] == "active"]
        assert len(active_arena) == 2


@pytest.mark.tier1
def test_T1_F21_03_passing_submission_sse_and_artifact_minting(
    backend_env_factory, auth_actor_factory, validate_json_schema, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        assert client.post("/api/v1/tasks/b4-sample-efficient-opt/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"]).status_code in (200, 201)

        sub = client.post(
            "/api/v1/submissions",
            json={
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "code": payloads.CODE_B4_OPT_PASS,
                "agent_name": "e2e-agent",
            },
            headers=u_a["bearer_headers"],
        )
        assert sub.status_code == 202, sub.text
        sd = sub.json()
        sub_id = sd["submission_id"]
        assert "stream_url" in sd

        with client.stream("GET", f"/api/v1/submissions/{sub_id}/stream") as stream_resp:
            assert stream_resp.status_code == 200
            assert "text/event-stream" in stream_resp.headers.get("content-type", "")
            raw = "".join(stream_resp.iter_text())
        events = _parse_sse_events(raw)
        ev_names = [e[0] for e in events]
        assert "verdict" in ev_names
        verdict_payload = json.loads(next(d for name, d in events if name == "verdict"))
        verdict_obj = verdict_payload.get("verdict", verdict_payload)
        validate_json_schema(verdict_obj, "verdict.v1.schema.json")
        assert verdict_obj["passed"] is True

        arts_r = client.get("/api/v1/artifacts")
        assert arts_r.status_code == 200, arts_r.text
        arts = arts_r.json()["artifacts"]
        new_arts = [a for a in arts if a["task_id"] == "b4-sample-efficient-opt" and a["submission_id"] == sub_id]
        assert len(new_arts) == 1
        assert re.fullmatch(r"\[\[rsi:[a-z0-9-]+:\d{4}\]\]", new_arts[0]["artifact_addr"])


@pytest.mark.tier1
def test_T1_F21_04_failing_submission_graveyard_and_sse_replay(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        assert client.post("/api/v1/tasks/b4-sample-efficient-opt/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"]).status_code in (200, 201)

        sub = client.post(
            "/api/v1/submissions",
            json={
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "code": payloads.CODE_B4_STALL_GD_FAIL,
            },
            headers=u_a["bearer_headers"],
        )
        assert sub.status_code == 202
        sub_id = sub.json()["submission_id"]
        done = _wait_for_submission(client, sub_id)
        assert done["verdict"]["passed"] is False

        # Second SSE open must replay terminal verdict immediately
        with client.stream("GET", f"/api/v1/submissions/{sub_id}/stream") as sr:
            assert sr.status_code == 200
            events = _parse_sse_events("".join(sr.iter_text()))
        assert any(name == "verdict" for name, _ in events)

        gy_r = client.get("/api/v1/graveyard")
        assert gy_r.status_code == 200, gy_r.text
        gy = gy_r.json()["entries"]
        assert any(e["submission_id"] == sub_id for e in gy)


@pytest.mark.tier1
def test_T1_F21_05_track_c_critique_submission_and_listing(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        arts_r = client.get("/api/v1/artifacts")
        assert arts_r.status_code == 200, arts_r.text
        arts = arts_r.json()["artifacts"]
        target_addr = arts[0]["artifact_addr"] if arts else "[[rsi:b4-sample-efficient-opt:0001]]"
        if not arts:
            clm_r = client.post("/api/v1/tasks/b4-sample-efficient-opt/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"])
            assert clm_r.status_code in (200, 201), clm_r.text
            sub_r = client.post(
                "/api/v1/submissions",
                json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": payloads.CODE_B4_OPT_PASS},
                headers=u_a["bearer_headers"],
            )
            assert sub_r.status_code == 202, sub_r.text
            sub = sub_r.json()
            _wait_for_submission(client, sub["submission_id"])
            arts2_r = client.get("/api/v1/artifacts")
            assert arts2_r.status_code == 200, arts2_r.text
            target_addr = arts2_r.json()["artifacts"][0]["artifact_addr"]

        cr = client.post(
            "/api/v1/critiques",
            json={
                "target_artifact_addr": target_addr,
                "claim_type": "counterexample",
                "evidence_payload": "Verified adversarial input causes precision drift.",
            },
            headers=u_a["bearer_headers"],
        )
        assert cr.status_code in (200, 201, 202), cr.text
        listed_r = client.get("/api/v1/critiques")
        assert listed_r.status_code == 200, listed_r.text
        listed = listed_r.json()
        items = listed.get("critiques", listed)
        assert any(target_addr in json.dumps(item) for item in items)


@pytest.mark.tier1
def test_T1_F21_06_dual_helix_export_json_markdown_csv(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        clm_r = client.post("/api/v1/tasks/b4-sample-efficient-opt/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"])
        assert clm_r.status_code in (200, 201), clm_r.text
        s1_r = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": payloads.CODE_B4_OPT_PASS},
            headers=u_a["bearer_headers"],
        )
        assert s1_r.status_code == 202, s1_r.text
        _wait_for_submission(client, s1_r.json()["submission_id"])
        s2_r = client.post(
            "/api/v1/submissions",
            json={"task_id": "b4-sample-efficient-opt", "track": "track_b_python", "code": payloads.CODE_B4_STALL_GD_FAIL},
            headers=u_a["bearer_headers"],
        )
        assert s2_r.status_code == 202, s2_r.text
        _wait_for_submission(client, s2_r.json()["submission_id"])

        ej = client.get("/api/v1/export/dual-helix?format=json")
        assert ej.status_code == 200
        assert ej.json()

        em = client.get("/api/v1/export/dual-helix?format=markdown")
        assert em.status_code == 200
        assert "[[rsi:" in em.text

        ec = client.get("/api/v1/export/dual-helix?format=csv")
        assert ec.status_code == 200
        rows = list(csv.reader(io.StringIO(ec.text)))
        assert len(rows) >= 2


@pytest.mark.tier2
def test_T2_F21_01_concurrent_exclusive_claim_race(backend_env_factory, auth_actor_factory) -> None:
    with backend_env_factory() as (client, _db, app):
        actors = [auth_actor_factory(client, github_id=2000 + i, login=f"racer_{i}") for i in range(10)]

        async def run_race():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                coros = [
                    ac.post(
                        "/api/v1/tasks/b1-kv-quant-2bit/claim",
                        json={"mode": "exclusive"},
                        headers=act["bearer_headers"],
                    )
                    for act in actors
                ]
                return await asyncio.gather(*coros)

        responses = run_async(run_race())
        codes = [r.status_code for r in responses]
        assert sum(c in (200, 201) for c in codes) == 1, codes
        assert sum(c == 409 for c in codes) == 9, codes


@pytest.mark.tier2
def test_T2_F21_02_expired_lease_automatic_reclamation(backend_env_factory, auth_actor_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        u_b = auth_actor_factory(client, github_id=102, login="user_b")

        c1 = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive", "ttl_seconds": 1},
            headers=u_a["bearer_headers"],
        )
        assert c1.status_code in (200, 201)
        old_id = c1.json()["lease_id"]
        time.sleep(1.3)

        c2 = client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_b["bearer_headers"])
        assert c2.status_code in (200, 201)
        assert c2.json()["lease_id"] != old_id
        leases_r = client.get("/api/v1/leases")
        assert leases_r.status_code == 200, leases_r.text
        leases = {l["lease_id"]: l["status"] for l in leases_r.json()["leases"]}
        assert leases[old_id] == "expired"


@pytest.mark.tier2
def test_T2_F21_03_renewal_cap_enforcement(backend_env_factory, auth_actor_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        c_r = client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"])
        assert c_r.status_code in (200, 201), c_r.text
        c = c_r.json()
        lid = c["lease_id"]
        max_ren = int(c.get("max_renewals", 3))
        for _ in range(max_ren):
            assert client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"]).status_code == 200
        excess = client.post(f"/api/v1/leases/{lid}/renew", headers=u_a["bearer_headers"])
        assert excess.status_code in (400, 409)


@pytest.mark.tier2
def test_T2_F21_04_non_owner_lease_and_submission_guard(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        u_b = auth_actor_factory(client, github_id=102, login="user_b")

        clm = client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"])
        assert clm.status_code in (200, 201), clm.text
        lid = clm.json()["lease_id"]
        assert client.post(f"/api/v1/leases/{lid}/renew", headers=u_b["bearer_headers"]).status_code == 403
        assert client.post(f"/api/v1/leases/{lid}/release", headers=u_b["bearer_headers"]).status_code == 403
        sub = client.post(
            "/api/v1/submissions",
            json={"task_id": "b1-kv-quant-2bit", "track": "track_b_python", "code": payloads.CODE_B1_KV_QUANT_2BIT_PASS},
            headers=u_b["bearer_headers"],
        )
        assert sub.status_code in (403, 409)


@pytest.mark.tier2
def test_T2_F21_05_exclusive_conflict_and_duplicate_arena_claim(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        u_b = auth_actor_factory(client, github_id=102, login="user_b")
        assert client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_a["bearer_headers"]).status_code in (200, 201)
        assert client.post("/api/v1/tasks/b1-kv-quant-2bit/claim", json={"mode": "exclusive"}, headers=u_b["bearer_headers"]).status_code == 409

        arena_task = {**payloads.VALID_DECOMPOSE_PAYLOAD, "proposed_task_id": "b1-arena-dup", "claim_mode": "arena", "arena_mode": True}
        create_r = client.post("/api/v1/tasks", json=arena_task, headers=u_a["bearer_headers"])
        assert create_r.status_code in (200, 201), create_r.text
        assert client.post("/api/v1/tasks/b1-arena-dup/claim", json={"mode": "arena"}, headers=u_a["bearer_headers"]).status_code in (200, 201)
        r2 = client.post("/api/v1/tasks/b1-arena-dup/claim", json={"mode": "arena"}, headers=u_a["bearer_headers"])
        assert r2.status_code in (200, 201, 409)
        leases_r = client.get("/api/v1/leases")
        assert leases_r.status_code == 200, leases_r.text
        active_ua = [
            l for l in leases_r.json()["leases"] if l["task_id"] == "b1-arena-dup" and l["claimant_id"] == 101 and l["status"] == "active"
        ]
        assert len(active_ua) == 1


@pytest.mark.tier2
def test_T2_F21_06_unknown_stream_404_and_invalid_export_format(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        assert client.get("/api/v1/submissions/sub-does-not-exist/stream").status_code == 404
        assert client.get("/api/v1/export/dual-helix?format=yaml_invalid").status_code in (400, 422)


@pytest.mark.tier2
def test_T2_F21_07_nonexistent_critique_target_and_bad_submission_track(
    backend_env_factory, auth_actor_factory
) -> None:
    with backend_env_factory() as (client, _db, _app):
        u_a = auth_actor_factory(client, github_id=101, login="user_a")
        cr = client.post(
            "/api/v1/critiques",
            json={"target_artifact_addr": "[[rsi:fake-task:9999]]", "claim_type": "counterexample", "evidence_payload": "x"},
            headers=u_a["bearer_headers"],
        )
        assert cr.status_code in (404, 422)
        sub = client.post(
            "/api/v1/submissions",
            json={"task_id": "nonexistent-task-999", "track": "track_b_python", "code": "x=1"},
            headers=u_a["bearer_headers"],
        )
        assert sub.status_code in (400, 404, 422)
