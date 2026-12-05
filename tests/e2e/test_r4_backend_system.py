"""R4 E2E tests for Feature #19: FastAPI System, Snapshot, Docs, Decomposition Gate & SQLite WAL."""

from __future__ import annotations

import concurrent.futures
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import BACKEND_DIR

pytestmark = [pytest.mark.r4]


@pytest.mark.tier1
def test_T1_F19_01_health_docs_and_join_txt(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        hd = h.json()
        assert hd["status"] == "ok"
        assert hd["mode"] == "live"
        assert hd["version"]
        assert hd["sandbox_tier"] in {"docker", "linux_unshare_seccomp", "subprocess_watchdog"}
        assert set(["A1", "A2", "A3", "A4"]).issubset(set(hd["auth_tiers"]))
        assert hd["ledger_hash"] and hd["timestamp"]

        docs = client.get("/docs")
        assert docs.status_code == 200
        assert "text/html" in docs.headers.get("content-type", "")

        oa = client.get("/openapi.json")
        assert oa.status_code == 200
        oa_doc = oa.json()
        assert str(oa_doc.get("openapi", "")).startswith("3.")
        for p in ("/api/v1/health", "/api/v1/snapshot", "/api/v1/tasks", "/api/v1/submissions", "/mcp"):
            assert p in oa_doc.get("paths", {})

        for jpath in ("/join.txt", "/api/v1/join.txt"):
            jr = client.get(jpath)
            assert jr.status_code == 200
            assert "text/plain" in jr.headers.get("content-type", "")
            assert "b1-kv-quant-2bit" in jr.text
            assert "/mcp" in jr.text
            assert "UNTRUSTED_DATA" in jr.text


@pytest.mark.tier1
def test_T1_F19_02_snapshot_schema_and_ledger_parity(backend_env_factory, validate_json_schema) -> None:
    with backend_env_factory() as (client, _db, _app):
        resp = client.get("/api/v1/snapshot")
        assert resp.status_code == 200
        snap = resp.json()
        expected_keys = {
            "status",
            "bottlenecks",
            "dag",
            "tasks",
            "leases",
            "leaderboard",
            "artifacts",
            "graveyard",
            "submissions_recent",
        }
        assert set(snap.keys()) == expected_keys
        for sec in snap.values():
            assert "schema_version" in sec and "updated_at" in sec
        validate_json_schema(snap, "ledger.schema.json")


@pytest.mark.tier1
def test_T1_F19_03_bottlenecks_dag_and_10_day1_tasks(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        bn_r = client.get("/api/v1/bottlenecks")
        assert bn_r.status_code == 200, bn_r.text
        bn = bn_r.json()
        b_list = bn.get("bottlenecks", bn)
        assert {b["id"] for b in b_list} == {"B1", "B2", "B3", "B4", "B5", "B6"}
        assert next(b for b in b_list if b["id"] == "B1")["spearhead"] is True

        dag_r = client.get("/api/v1/dag")
        assert dag_r.status_code == 200, dag_r.text
        dag = dag_r.json()
        assert "nodes" in dag and "edges" in dag
        assert any(
            {e["source"], e["target"]} == {"b1-theory-error-bound", "b1-theory-error-bound-lean"}
            for e in dag["edges"]
        )

        tasks_r = client.get("/api/v1/tasks")
        assert tasks_r.status_code == 200, tasks_r.text
        tasks_doc = tasks_r.json()
        tasks = tasks_doc.get("tasks", tasks_doc)
        assert len(tasks) >= 10
        for tid in ("b1-kv-quant-2bit", "b1-theory-error-bound-lean"):
            detail = client.get(f"/api/v1/tasks/{tid}")
            assert detail.status_code == 200
            td = detail.json()
            assert "track" in td
            assert "budget" in td or "budgets" in td
            assert "api_signature" in td or "interface_signature" in td
            assert td.get("crowding_score", 0) >= 0


@pytest.mark.tier1
def test_T1_F19_04_anti_slop_validate_and_create_task(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        actor = auth_actor_factory(client, github_id=10001, login="alice_e2e")
        val = client.post(
            "/api/v1/tasks/decompose/validate",
            json=payloads.VALID_DECOMPOSE_PAYLOAD,
            headers=actor["bearer_headers"],
        )
        assert val.status_code == 200
        vd = val.json()
        assert vd.get("passed") is True or vd.get("ready") is True

        # Validate must NOT persist the task
        before_r = client.get("/api/v1/tasks")
        assert before_r.status_code == 200, before_r.text
        before_ids = {t["task_id"] for t in before_r.json()["tasks"]}
        assert payloads.VALID_DECOMPOSE_PAYLOAD["proposed_task_id"] not in before_ids

        # Create task via POST /api/v1/tasks
        created = client.post(
            "/api/v1/tasks",
            json=payloads.VALID_DECOMPOSE_PAYLOAD,
            headers=actor["bearer_headers"],
        )
        assert created.status_code in (200, 201), created.text
        new_id = payloads.VALID_DECOMPOSE_PAYLOAD["proposed_task_id"]
        assert client.get(f"/api/v1/tasks/{new_id}").status_code == 200
        snap_r = client.get("/api/v1/snapshot")
        assert snap_r.status_code == 200, snap_r.text
        snap_ids = {t["task_id"] for t in snap_r.json()["tasks"]["tasks"]}
        assert new_id in snap_ids


@pytest.mark.tier1
def test_T1_F19_05_sqlite_wal_persistence_and_clean_teardown(
    tmp_path: Path, backend_env_factory, auth_actor_factory, payloads
) -> None:
    new_id = payloads.VALID_DECOMPOSE_PAYLOAD["proposed_task_id"]
    persist_dir = tmp_path / "manual_wal"
    persist_dir.mkdir()
    persist_db = persist_dir / "persist.db"

    with backend_env_factory(
        overrides={"OPENRSI_DB_PATH": str(persist_db)},
        cleanup_on_exit=False,
    ) as (c1, actual_db1, _app1):
        assert actual_db1 == persist_db
        actor = auth_actor_factory(c1, github_id=10001, login="alice_e2e")
        r = c1.post("/api/v1/tasks", json=payloads.VALID_DECOMPOSE_PAYLOAD, headers=actor["bearer_headers"])
        assert r.status_code in (200, 201), r.text

        conn = sqlite3.connect(f"file:{actual_db1}?mode=ro", uri=True)
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            assert str(mode).lower() == "wal"
        finally:
            conn.close()

    assert persist_db.exists()

    # Reopen a fresh second backend instance on the same persist_db
    with backend_env_factory(
        overrides={"OPENRSI_DB_PATH": str(persist_db)},
        cleanup_on_exit=True,
    ) as (c2, actual_db2, _app2):
        assert actual_db2 == persist_db
        persisted = c2.get(f"/api/v1/tasks/{new_id}")
        assert persisted.status_code == 200, f"Task {new_id} lost across restart: {persisted.text}"
        assert persisted.json()["task_id"] == new_id

    assert not persist_db.exists()
    shutil.rmtree(persist_dir, ignore_errors=False)


@pytest.mark.tier1
def test_T1_F19_06_docker_compose_and_dockerfile_structural(require_backend) -> None:
    compose_p = BACKEND_DIR / "docker-compose.yml"
    df_p = BACKEND_DIR / "Dockerfile"
    env_p = BACKEND_DIR / ".env.example"
    assert compose_p.is_file() and df_p.is_file() and env_p.is_file()

    compose = yaml.safe_load(compose_p.read_text(encoding="utf-8"))
    services = compose.get("services", {})
    assert len(services) >= 1
    svc = next(iter(services.values()))
    assert any("8000" in str(p) for p in svc.get("ports", []))
    assert "healthcheck" in svc
    assert svc.get("volumes")

    df_txt = df_p.read_text(encoding="utf-8")
    assert "python:3.12" in df_txt
    assert "uvicorn" in df_txt
    assert "OPENBLAS_NUM_THREADS" in df_txt

    env_txt = env_p.read_text(encoding="utf-8")
    assert "OPENRSI_" in env_txt


@pytest.mark.tier2
def test_T2_F19_01_nonexistent_task_404(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        r = client.get("/api/v1/tasks/nonexistent-task-999")
        assert r.status_code == 404
        assert r.json()


@pytest.mark.tier2
def test_T2_F19_02_anti_slop_gate_individual_rejections(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        actor = auth_actor_factory(client, github_id=10001, login="alice_e2e")
        for idx, (_case_name, bad_payload) in enumerate(payloads.INVALID_DECOMPOSE_CASES[:4]):
            bad_copy = {**bad_payload, "proposed_task_id": f"bad-task-{idx}"}
            val = client.post("/api/v1/tasks/decompose/validate", json=bad_copy, headers=actor["bearer_headers"])
            assert val.status_code in (200, 422)
            if val.status_code == 200:
                vd = val.json()
                assert vd.get("passed") is False or vd.get("ready") is False

            create = client.post("/api/v1/tasks", json=bad_copy, headers=actor["bearer_headers"])
            assert create.status_code in (400, 422)

        tasks_after_r = client.get("/api/v1/tasks")
        assert tasks_after_r.status_code == 200, tasks_after_r.text
        ids = {t["task_id"] for t in tasks_after_r.json()["tasks"]}
        for idx in range(4):
            assert f"bad-task-{idx}" not in ids


@pytest.mark.tier2
def test_T2_F19_03_duplicate_task_id_conflict(backend_env_factory, auth_actor_factory, payloads) -> None:
    with backend_env_factory() as (client, _db, _app):
        actor = auth_actor_factory(client, github_id=10001, login="alice_e2e")
        dup = {**payloads.VALID_DECOMPOSE_PAYLOAD, "proposed_task_id": "b1-kv-quant-2bit"}
        r = client.post("/api/v1/tasks", json=dup, headers=actor["bearer_headers"])
        assert r.status_code in (400, 409)


@pytest.mark.tier2
def test_T2_F19_04_unauthenticated_and_missing_csrf_create_task(
    backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory() as (client, _db, _app):
        anon = client.post("/api/v1/tasks", json=payloads.VALID_DECOMPOSE_PAYLOAD)
        assert anon.status_code == 401

        auth_actor_factory(client, github_id=10001, login="alice_e2e")
        # Cookie is set on client, omit X-OpenRSI-CSRF
        no_csrf = client.post("/api/v1/tasks", json=payloads.VALID_DECOMPOSE_PAYLOAD)
        assert no_csrf.status_code == 403


@pytest.mark.tier2
def test_T2_F19_05_non_ascii_utf8_db_path_and_concurrent_reads(
    tmp_path: Path, backend_env_factory, auth_actor_factory, payloads
) -> None:
    with backend_env_factory(db_subdir="测试路径_openrsi") as (client, _db, _app):
        actor = auth_actor_factory(client, github_id=10001, login="alice_e2e")

        def hit_snapshot(_i: int) -> int:
            return client.get("/api/v1/snapshot").status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(hit_snapshot, range(20)))
        assert all(c == 200 for c in codes)
        assert (
            client.post(
                "/api/v1/tasks/decompose/validate",
                json=payloads.VALID_DECOMPOSE_PAYLOAD,
                headers=actor["bearer_headers"],
            ).status_code
            == 200
        )


@pytest.mark.tier2
def test_T2_F19_06_malformed_json_decompose_validate(backend_env_factory, auth_actor_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        actor = auth_actor_factory(client, github_id=10001, login="alice_e2e")
        r = client.post(
            "/api/v1/tasks/decompose/validate",
            content="{not valid json",
            headers={**actor["bearer_headers"], "Content-Type": "text/plain"},
        )
        assert r.status_code in (400, 422)
