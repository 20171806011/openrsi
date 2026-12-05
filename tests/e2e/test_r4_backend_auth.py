"""R4 E2E tests for Feature #20: 4-Tier Progressive GitHub Identity Auth (A1-A4)."""

from __future__ import annotations

import sqlite3
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest

pytestmark = [pytest.mark.r4]


def _dump_sqlite_text(db_path: Path) -> str:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tables = [
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        ]
        chunks = []
        for tbl in tables:
            for r in conn.execute(f'SELECT * FROM "{tbl}"').fetchall():
                chunks.append(repr(r))
        return "\n".join(chunks)
    finally:
        conn.close()


@pytest.mark.tier1
def test_T1_F20_01_auth_providers_and_anonymous_me(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        prov = client.get("/api/v1/auth/providers")
        assert prov.status_code == 200
        pdata = prov.json()
        tiers = {p["tier"]: p for p in pdata.get("providers", [])} if "providers" in pdata else pdata
        for t in ("A1", "A2", "A3", "A4"):
            assert t in tiers
        assert tiers["A3"]["configured"] is True
        assert tiers["A4"]["configured"] is True

        me = client.get("/api/v1/auth/me")
        assert me.status_code == 401


@pytest.mark.tier1
def test_T1_F20_02_a1_oauth_pkce_s256_flow(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory() as (client, _db, _app):
        login_resp = client.get("/api/v1/auth/github/login", follow_redirects=False)
        assert login_resp.status_code in (302, 307, 200)
        loc = login_resp.headers.get("location") or login_resp.json().get("authorize_url", "")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        assert qs.get("code_challenge_method") == ["S256"]
        state = qs["state"][0]
        challenge = qs["code_challenge"][0]

        tok = "ghp_a1_pkce_secret_token"
        mock_github_server["state"].register_token(tok, 666001, "pkce_user")
        mock_github_server["state"].register_oauth_code("code_pkce_1", tok, code_challenge=challenge)

        cb = client.get(f"/api/v1/auth/github/callback?code=code_pkce_1&state={state}", follow_redirects=False)
        assert cb.status_code in (200, 302)
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["github_id"] == 666001


@pytest.mark.tier1
def test_T1_F20_03_a2_device_flow_relay(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory() as (client, _db, _app):
        start = client.post("/api/v1/auth/github/device/start")
        assert start.status_code == 200
        sd = start.json()
        dc = sd["device_code"]
        assert sd["user_code"] and sd["verification_uri"]

        pend = client.post("/api/v1/auth/github/device/poll", json={"device_code": dc})
        assert pend.status_code in (200, 202)
        assert "pending" in pend.text.lower()

        tok = "ghp_a2_device_secret"
        mock_github_server["state"].register_token(tok, 666002, "device_user")
        mock_github_server["state"].authorize_device_code(dc, tok)

        done = client.post("/api/v1/auth/github/device/poll", json={"device_code": dc})
        assert done.status_code == 200
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["github_id"] == 666002


@pytest.mark.tier1
def test_T1_F20_04_a3_token_exchange_and_gh_token_non_persistence(
    backend_env_factory, mock_github_server
) -> None:
    sentinel = "ghp_SENTINEL_SECRET_DO_NOT_STORE_888"
    mock_github_server["state"].register_token(sentinel, 777001, "a3_user")
    with backend_env_factory() as (client, db_path, _app):
        resp = client.post("/api/v1/auth/github/token-exchange", json={"github_token": sentinel})
        assert resp.status_code == 200
        body = resp.json()
        token = body.get("access_token") or body.get("jwt") or body.get("token")
        claims = jwt.decode(token, options={"verify_signature": False})
        assert claims["sub"] == "777001"
        assert sentinel not in resp.text
        db_dump = _dump_sqlite_text(db_path)
        assert "777001" in db_dump
        assert sentinel not in db_dump


@pytest.mark.tier1
def test_T1_F20_05_a4_issue_and_gist_ownership_challenge(
    backend_env_factory, mock_github_server
) -> None:
    with backend_env_factory() as (client, _db, _app):
        # Issue channel
        s1 = client.post("/api/v1/auth/github/challenge/start", json={"github_login": "a4_issue_user", "channel": "issue"})
        assert s1.status_code == 200
        d1 = s1.json()
        nonce1 = d1.get("nonce_token") or d1.get("token") or d1.get("instructions", "")
        mock_github_server["state"].add_issue_comment(
            github_id=888001,
            login="a4_issue_user",
            body=f"Verifying OpenRSI ownership: {nonce1}",
        )
        v1 = client.post(
            "/api/v1/auth/github/challenge/verify",
            json={"challenge_id": d1["challenge_id"], "issue_number": 1},
        )
        assert v1.status_code == 200
        me1 = client.get("/api/v1/auth/me")
        assert me1.status_code == 200, me1.text
        assert me1.json()["github_id"] == 888001

        # Gist channel
        s2 = client.post("/api/v1/auth/github/challenge/start", json={"github_login": "a4_gist_user", "channel": "gist"})
        assert s2.status_code == 200
        d2 = s2.json()
        nonce2 = d2.get("nonce_token") or d2.get("token")
        mock_github_server["state"].add_gist(
            "gist_888002",
            github_id=888002,
            login="a4_gist_user",
            content=f"{nonce2}",
        )
        v2 = client.post(
            "/api/v1/auth/github/challenge/verify",
            json={"challenge_id": d2["challenge_id"], "gist_id": "gist_888002"},
        )
        assert v2.status_code == 200
        me2 = client.get("/api/v1/auth/me")
        assert me2.status_code == 200, me2.text
        assert me2.json()["github_id"] == 888002


@pytest.mark.tier1
def test_T1_F20_06_immutable_github_id_across_login_rename_and_logout(
    backend_env_factory, auth_actor_factory
) -> None:
    with backend_env_factory() as (client, _db, _app):
        a1 = auth_actor_factory(client, github_id=555001, login="alice_v1")
        claim = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive"},
            headers=a1["bearer_headers"],
        )
        assert claim.status_code in (200, 201)
        lease_id = claim.json()["lease_id"]

        # Re-authenticate same github_id with renamed login
        a2 = auth_actor_factory(client, github_id=555001, login="alice_renamed_v2")
        me_r = client.get("/api/v1/auth/me", headers=a2["bearer_headers"])
        assert me_r.status_code == 200, me_r.text
        assert me_r.json()["github_login"] == "alice_renamed_v2"
        prof = client.get("/api/v1/contributors/555001")
        assert prof.status_code == 200
        assert prof.json()["github_login"] == "alice_renamed_v2"

        renew = client.post(f"/api/v1/leases/{lease_id}/renew", headers=a2["bearer_headers"])
        assert renew.status_code == 200

        # Cookie logout
        logout = client.post("/api/v1/auth/logout", headers=a2["csrf_headers"])
        assert logout.status_code == 200
        assert client.get("/api/v1/auth/me").status_code == 401


@pytest.mark.tier2
def test_T2_F20_01_a1_state_tampering_and_replay(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory() as (client, _db, _app):
        bad = client.get("/api/v1/auth/github/callback?code=c1&state=forged_state")
        assert bad.status_code in (400, 401)

        login_resp = client.get("/api/v1/auth/github/login", follow_redirects=False)
        assert login_resp.status_code in (200, 302, 307), login_resp.text
        loc = login_resp.headers.get("location") or login_resp.json().get("authorize_url", "")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        state = qs["state"][0]
        tok = "ghp_a1_replay"
        mock_github_server["state"].register_token(tok, 666009, "replay_u")
        mock_github_server["state"].register_oauth_code("code_rep", tok, code_challenge=qs["code_challenge"][0])

        ok = client.get(f"/api/v1/auth/github/callback?code=code_rep&state={state}")
        assert ok.status_code in (200, 302)
        replay = client.get(f"/api/v1/auth/github/callback?code=code_rep&state={state}")
        assert replay.status_code in (400, 401)


@pytest.mark.tier2
def test_T2_F20_02_unconfigured_oauth_graceful_fallback(backend_env_factory) -> None:
    with backend_env_factory(overrides={"OPENRSI_GITHUB_CLIENT_ID": "", "OPENRSI_GITHUB_CLIENT_SECRET": ""}) as (
        client,
        _db,
        _app,
    ):
        prov_r = client.get("/api/v1/auth/providers")
        assert prov_r.status_code == 200, prov_r.text
        prov = prov_r.json()
        tiers = {p["tier"]: p for p in prov.get("providers", [])} if "providers" in prov else prov
        assert tiers["A1"]["configured"] is False
        assert tiers["A2"]["configured"] is False
        assert tiers["A3"]["configured"] is True
        assert client.get("/api/v1/auth/github/login", follow_redirects=False).status_code in (400, 501, 503)
        assert client.post("/api/v1/auth/github/device/start").status_code in (400, 501, 503)


@pytest.mark.tier2
def test_T2_F20_03_a3_upstream_401_rejected(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        assert client.post("/api/v1/auth/github/token-exchange", json={"github_token": "ghp_invalid_token"}).status_code in (401, 422)
        assert client.post("/api/v1/auth/github/token-exchange", json={"github_token": ""}).status_code in (401, 422)


@pytest.mark.tier2
def test_T2_F20_04_a4_author_spoofing_rejected(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory() as (client, _db, _app):
        s_r = client.post("/api/v1/auth/github/challenge/start", json={"github_login": "victim_login", "channel": "issue"})
        assert s_r.status_code == 200, s_r.text
        s = s_r.json()
        nonce = s.get("nonce_token") or s.get("token")
        assert nonce
        mock_github_server["state"].add_issue_comment(github_id=999999, login="attacker_login", body=nonce)
        v = client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1})
        assert v.status_code in (401, 403)
        assert client.get("/api/v1/auth/me").status_code == 401


@pytest.mark.tier2
def test_T2_F20_05_a4_stale_comment_and_replay_rejected(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory() as (client, _db, _app):
        s_r = client.post("/api/v1/auth/github/challenge/start", json={"github_login": "stale_user", "channel": "issue"})
        assert s_r.status_code == 200, s_r.text
        s = s_r.json()
        nonce = s.get("nonce_token") or s.get("token")
        assert nonce
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat().replace("+00:00", "Z")
        mock_github_server["state"].add_issue_comment(github_id=888010, login="stale_user", body=nonce, created_at=old_ts)
        stale_v = client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1})
        assert stale_v.status_code in (400, 401, 403)

        # Fresh valid comment succeeds once, second replay fails
        mock_github_server["state"].add_issue_comment(github_id=888010, login="stale_user", body=nonce)
        ok_v = client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1})
        assert ok_v.status_code == 200
        rep_v = client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1})
        assert rep_v.status_code in (400, 409, 410)


@pytest.mark.tier2
def test_T2_F20_06_a4_expired_challenge_and_nonce_mismatch(backend_env_factory, mock_github_server) -> None:
    with backend_env_factory(overrides={"OPENRSI_CHALLENGE_TTL_SECONDS": "1"}) as (client, _db, _app):
        start_r = client.post("/api/v1/auth/github/challenge/start", json={"github_login": "exp_user", "channel": "issue"})
        assert start_r.status_code == 200, start_r.text
        s = start_r.json()
        nonce = s.get("nonce_token") or s.get("token")
        assert nonce
        mock_github_server["state"].add_issue_comment(github_id=888011, login="exp_user", body="wrong_nonce")
        assert client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1}).status_code in (400, 401, 410)

        time.sleep(1.2)
        mock_github_server["state"].add_issue_comment(github_id=888011, login="exp_user", body=nonce)
        assert client.post("/api/v1/auth/github/challenge/verify", json={"challenge_id": s["challenge_id"], "issue_number": 1}).status_code in (400, 401, 410)


@pytest.mark.tier2
def test_T2_F20_07_tampered_and_expired_jwt_rejected(backend_env_factory) -> None:
    with backend_env_factory() as (client, _db, _app):
        wrong_sig = jwt.encode({"sub": "10001", "exp": int(time.time()) + 300}, "wrong-secret-key", algorithm="HS256")
        expired = jwt.encode(
            {"sub": "10001", "exp": int(time.time()) - 60},
            "e2e-test-jwt-secret-key-32bytes!",
            algorithm="HS256",
        )
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {wrong_sig}"}).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
