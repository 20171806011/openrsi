"""Tests for 4-tier progressive GitHub auth (A1-A4), GH token non-persistence, and handle-rename safety."""

from __future__ import annotations

import sqlite3
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt


def _dump_sqlite(db_path: Path) -> str:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tables = [
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        ]
        chunks = []
        for tbl in tables:
            for row in conn.execute(f'SELECT * FROM "{tbl}"').fetchall():
                chunks.append(repr(tuple(row)))
        return "\n".join(chunks)
    finally:
        conn.close()


def test_providers_and_unauthenticated_me(app_factory) -> None:
    with app_factory() as (client, _db, _app):
        pr = client.get("/api/v1/auth/providers")
        assert pr.status_code == 200
        tiers = {p["tier"]: p for p in pr.json()["providers"]}
        assert set(tiers.keys()) == {"A1", "A2", "A3", "A4"}
        assert tiers["A1"]["configured"] is True
        assert tiers["A3"]["configured"] is True
        assert tiers["A4"]["configured"] is True
        assert client.get("/api/v1/auth/me").status_code == 401

    with app_factory(github_client_id="", github_client_secret="") as (client2, _db2, _app2):
        tiers2 = {p["tier"]: p for p in client2.get("/api/v1/auth/providers").json()["providers"]}
        assert tiers2["A1"]["configured"] is False
        assert tiers2["A2"]["configured"] is False
        assert client2.get("/api/v1/auth/github/login", follow_redirects=False).status_code == 503
        assert client2.post("/api/v1/auth/github/device/start").status_code == 503


def test_a1_oauth_pkce_flow_and_replay_protection(app_factory, mock_github_server) -> None:
    with app_factory() as (client, _db, _app):
        # Redirect target open-redirect / backslash / control-char guards
        assert client.get("/api/v1/auth/github/login?redirect_to=/%5Cevil.com", follow_redirects=False).status_code == 400
        assert client.get("/api/v1/auth/github/login?redirect_to=/foo%5Cbar?x=1", follow_redirects=False).status_code == 400
        assert client.get("/api/v1/auth/github/login?redirect_to=/%09/evil.com", follow_redirects=False).status_code == 400
        assert client.get("/api/v1/auth/github/login?redirect_to=/%23/tasks", follow_redirects=False).status_code == 302

        assert client.get("/api/v1/auth/github/callback?code=x&state=forged").status_code == 400

        login_r = client.get("/api/v1/auth/github/login", follow_redirects=False)
        assert login_r.status_code == 302
        loc = login_r.headers["location"]
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        assert qs["code_challenge_method"] == ["S256"]
        state = qs["state"][0]
        challenge = qs["code_challenge"][0]

        tok = "ghp_a1_secret_token"
        mock_github_server["state"].register_token(tok, 666001, "pkce_alice")
        mock_github_server["state"].register_oauth_code("code_1", tok, code_challenge=challenge)

        cb = client.get(f"/api/v1/auth/github/callback?code=code_1&state={state}")
        assert cb.status_code == 200
        assert cb.json()["github_id"] == 666001
        assert client.get("/api/v1/auth/me").json()["github_id"] == 666001

        # Replay of same state fails
        replay = client.get(f"/api/v1/auth/github/callback?code=code_1&state={state}")
        assert replay.status_code == 400


def test_a2_device_flow_relay(app_factory, mock_github_server) -> None:
    with app_factory() as (client, _db, _app):
        start = client.post("/api/v1/auth/github/device/start")
        assert start.status_code == 200
        dc = start.json()["device_code"]

        pend = client.post("/api/v1/auth/github/device/poll", json={"device_code": dc})
        assert pend.status_code == 202
        assert pend.json()["status"] == "pending"

        tok = "ghp_a2_secret"
        mock_github_server["state"].register_token(tok, 666002, "device_bob")
        mock_github_server["state"].authorize_device_code(dc, tok)

        done = client.post("/api/v1/auth/github/device/poll", json={"device_code": dc})
        assert done.status_code == 200
        assert client.get("/api/v1/auth/me").json()["github_id"] == 666002


def test_a3_token_exchange_and_non_persistence(app_factory, mock_github_server) -> None:
    sentinel = "ghp_SENTINEL_NEVER_STORE_999"
    mock_github_server["state"].register_token(sentinel, 777001, "a3_carol")
    with app_factory() as (client, db_path, _app):
        resp = client.post("/api/v1/auth/github/token-exchange", json={"github_token": sentinel})
        assert resp.status_code == 200
        body = resp.json()
        assert sentinel not in resp.text
        claims = jwt.decode(body["access_token"], options={"verify_signature": False})
        assert claims["sub"] == "777001"
        dump = _dump_sqlite(db_path)
        assert "777001" in dump
        assert sentinel not in dump

        assert client.post("/api/v1/auth/github/token-exchange", json={"github_token": "bad_tok"}).status_code == 401
        assert client.post("/api/v1/auth/github/token-exchange", json={"github_token": "   "}).status_code == 422


def test_a4_issue_and_gist_challenges_and_guards(app_factory, mock_github_server) -> None:
    with app_factory(challenge_ttl_seconds=2) as (client, _db, _app):
        # Issue comment channel
        s1 = client.post(
            "/api/v1/auth/github/challenge/start",
            json={"github_login": "issue_user", "channel": "issue"},
        )
        assert s1.status_code == 200
        d1 = s1.json()
        nonce1 = d1["nonce_token"]

        # Stale comment rejected
        stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat().replace("+00:00", "Z")
        mock_github_server["state"].add_issue_comment(
            github_id=888001, login="issue_user", body=nonce1, created_at=stale_ts
        )
        assert (
            client.post(
                "/api/v1/auth/github/challenge/verify",
                json={"challenge_id": d1["challenge_id"], "issue_number": 1},
            ).status_code
            == 401
        )

        # Author spoofing rejected
        mock_github_server["state"].add_issue_comment(
            github_id=999999, login="attacker", body=nonce1
        )
        assert (
            client.post(
                "/api/v1/auth/github/challenge/verify",
                json={"challenge_id": d1["challenge_id"], "issue_number": 1},
            ).status_code
            == 403
        )

        # Fresh genuine comment passes once, replay fails
        mock_github_server["state"].add_issue_comment(
            github_id=888001, login="issue_user", body=f"proof: {nonce1}"
        )
        ok1 = client.post(
            "/api/v1/auth/github/challenge/verify",
            json={"challenge_id": d1["challenge_id"], "issue_number": 1},
        )
        assert ok1.status_code == 200
        assert client.get("/api/v1/auth/me").json()["github_id"] == 888001
        assert (
            client.post(
                "/api/v1/auth/github/challenge/verify",
                json={"challenge_id": d1["challenge_id"], "issue_number": 1},
            ).status_code
            == 409
        )

        # Gist channel
        s2 = client.post(
            "/api/v1/auth/github/challenge/start",
            json={"github_login": "gist_user", "channel": "gist"},
        ).json()
        mock_github_server["state"].add_gist(
            "g_888002", github_id=888002, login="gist_user", content=s2["nonce_token"]
        )
        ok2 = client.post(
            "/api/v1/auth/github/challenge/verify",
            json={"challenge_id": s2["challenge_id"], "gist_id": "g_888002"},
        )
        assert ok2.status_code == 200
        assert client.get("/api/v1/auth/me").json()["github_id"] == 888002

        # A4 path-segment traversal / injection rejected with 422
        for bad_seg in (
            {"challenge_id": s2["challenge_id"], "gist_id": "../users/x"},
            {"challenge_id": d1["challenge_id"], "owner": ".."},
            {"challenge_id": d1["challenge_id"], "repo": "."},
            {"challenge_id": d1["challenge_id"], "repo": "foo/bar"},
        ):
            assert client.post("/api/v1/auth/github/challenge/verify", json=bad_seg).status_code == 422

        # Boolean issue_number / comment_id rejected with 422 (StrictInt)
        for bad_bool_id in (
            {"challenge_id": d1["challenge_id"], "issue_number": True},
            {"challenge_id": d1["challenge_id"], "issue_number": False},
            {"challenge_id": d1["challenge_id"], "comment_id": True},
            {"challenge_id": d1["challenge_id"], "comment_id": False},
        ):
            assert client.post("/api/v1/auth/github/challenge/verify", json=bad_bool_id).status_code == 422

        # Expired challenge rejected
        s3 = client.post(
            "/api/v1/auth/github/challenge/start",
            json={"github_login": "exp_user", "channel": "issue"},
        ).json()
        time.sleep(2.2)
        mock_github_server["state"].add_issue_comment(
            github_id=888003, login="exp_user", body=s3["nonce_token"]
        )
        assert (
            client.post(
                "/api/v1/auth/github/challenge/verify",
                json={"challenge_id": s3["challenge_id"], "issue_number": 1},
            ).status_code
            == 410
        )


def test_immutable_github_id_handle_rename_jwt_and_logout(app_factory, auth_actor) -> None:
    with app_factory() as (client, _db, _app):
        a1 = auth_actor(client, github_id=555001, login="handle_v1")
        clm = client.post(
            "/api/v1/tasks/b1-kv-quant-2bit/claim",
            json={"mode": "exclusive"},
            headers=a1["bearer_headers"],
        )
        assert clm.status_code == 201
        lease_id = clm.json()["lease_id"]

        # Re-auth same numeric github_id with renamed login
        a2 = auth_actor(client, github_id=555001, login="handle_v2")
        assert client.get("/api/v1/auth/me", headers=a2["bearer_headers"]).json()["github_login"] == "handle_v2"
        prof = client.get("/api/v1/contributors/555001").json()
        assert prof["github_login"] == "handle_v2"
        assert prof["active_leases"][0]["claimant_login"] == "handle_v2"

        # Same github_id can still renew lease
        assert client.post(f"/api/v1/leases/{lease_id}/renew", headers=a2["bearer_headers"]).status_code == 200

        # Tampered/expired JWT rejected
        bad_jwt = jwt.encode(
            {"sub": "555001", "exp": int(time.time()) + 60},
            "wrong-secret-key-32-bytes-long!!",
            algorithm="HS256",
        )
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_jwt}"}).status_code == 401
        exp_jwt = jwt.encode(
            {"sub": "555001", "exp": int(time.time()) - 60},
            "unit-test-jwt-secret-key-32bytes!",
            algorithm="HS256",
        )
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {exp_jwt}"}).status_code == 401

        # Cookie logout revokes session
        assert client.post("/api/v1/auth/logout", headers=a2["csrf_headers"]).status_code == 200
        assert client.get("/api/v1/auth/me").status_code == 401
