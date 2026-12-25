"""Kiểm thử lõi Máy chủ (Ngày 1 + Ngày 2) khớp 100% docs/api_contract.md."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Generator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import (
    AuditLog,
    Child,
    Device,
    EnrollCode,
    Policy,
    User,
    UserSession,
    build_default_policy_content,
    utcnow,
)
from server.rate_limit import login_ip_limiter
from server.security import create_device_access_token, decrypt_aes_gcm, hash_password


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    login_ip_limiter.reset()
    db_file = tmp_path / "server_test.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=eng)
    TestingSessionLocal = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    db = TestingSessionLocal()
    try:
        now = utcnow()
        db.add_all(
            [
                User(id="usr_admin", username="admin", password_hash=hash_password("Admin@12345"), role="admin"),
                User(id="usr_parent1", username="parent1", password_hash=hash_password("Parent1@123"), role="parent"),
                User(id="usr_parent2", username="parent2", password_hash=hash_password("Parent2@123"), role="parent"),
                User(id="usr_child1", username="child1", password_hash=hash_password("Child1@123"), role="child-view"),
                User(id="usr_child2", username="child2", password_hash=hash_password("Child2@123"), role="child-view"),
            ]
        )
        db.flush()
        db.add_all(
            [
                Child(id="ch_01", parent_id="usr_parent1", child_user_id="usr_child1", name="Bé An", age_group="6-11"),
                Child(id="ch_02", parent_id="usr_parent2", child_user_id="usr_child2", name="Bé Bình", age_group="12-15"),
            ]
        )
        db.flush()
        db.add_all(
            [
                Policy(
                    policy_id="pol_01",
                    child_id="ch_01",
                    policy_version=1,
                    updated_by="parent1",
                    updated_at=now,
                    content_json=json.dumps(build_default_policy_content("6-11"), ensure_ascii=False),
                ),
                Policy(
                    policy_id="pol_02",
                    child_id="ch_02",
                    policy_version=1,
                    updated_by="parent2",
                    updated_at=now,
                    content_json=json.dumps(build_default_policy_content("12-15"), ensure_ascii=False),
                ),
            ]
        )
        db.commit()
        yield db
    finally:
        db.close()
        eng.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _enroll_helper(client: TestClient, csrf_token: str, child_id: str = "ch_01") -> dict:
    code_resp = client.post(
        f"/api/v1/children/{child_id}/enroll-codes",
        json={"consent_accepted": True, "consent_note": "Phụ huynh đồng ý theo NĐ 13/2023"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert code_resp.status_code == 201, code_resp.text
    code = code_resp.json()["enroll_code"]
    assert len(code) == 8

    pair = client.post(
        "/api/v1/enroll",
        json={
            "enroll_code": code,
            "device_fingerprint": "fp-sha256-sample",
            "device_name": "DESKTOP-KID01",
            "os_version": "Windows 11 23H2",
        },
    )
    assert pair.status_code == 200, pair.text
    return pair.json()


def test_auth_roles_bruteforce_logout_session_and_csrf(client: TestClient, db_session: Session):
    # Login parent1 and verify secure cookie flags
    resp = client.post("/api/v1/auth/login", json={"username": "parent1", "password": "Parent1@123"})
    assert resp.status_code == 200
    p1 = resp.json()
    cookie_hdr = resp.headers.get("set-cookie", "").lower()
    assert "httponly" in cookie_hdr
    assert "samesite=lax" in cookie_hdr

    # Missing/wrong CSRF rejected with 403 csrf_invalid
    assert client.post("/api/v1/children/ch_01/enroll-codes").status_code == 403
    bad_csrf = client.post("/api/v1/children/ch_01/enroll-codes", headers={"X-CSRF-Token": "wrong"})
    assert bad_csrf.status_code == 403
    assert bad_csrf.json()["code"] == "csrf_invalid"

    # Logout invalidates cookie immediately
    old_sid = client.cookies.get("session_id")
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": p1["csrf_token"]}).status_code == 200
    client.cookies.set("session_id", old_sid)
    assert client.get("/api/v1/auth/me").status_code == 401

    # Expired 12h session rejected
    client.cookies.clear()
    _login(client, "child1", "Child1@123")
    sid = client.cookies.get("session_id")
    sess = db_session.get(UserSession, sid)
    assert sess is not None
    sess.expires_at = utcnow() - timedelta(seconds=1)
    db_session.commit()
    exp_resp = client.get("/api/v1/auth/me")
    assert exp_resp.status_code == 401
    assert exp_resp.json()["code"] == "token_expired"

    # Brute-force lockout: 5 failures -> 6th attempt even with right password locked 15m
    client.cookies.clear()
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"username": "parent2", "password": "wrong"})
        assert r.status_code == 401
    locked = client.post("/api/v1/auth/login", json={"username": "parent2", "password": "Parent2@123"})
    assert locked.status_code == 429
    assert locked.json()["code"] == "rate_limited"
    assert int(locked.headers["Retry-After"]) > 800


def test_cross_parent_and_child_view_isolation(client: TestClient):
    p1 = _login(client, "parent1", "Parent1@123")
    enrolled = _enroll_helper(client, p1["csrf_token"], "ch_01")
    dev_id = enrolled["device_id"]

    # parent2 cannot read or mutate ch_01 or dev_id
    client.cookies.clear()
    p2 = _login(client, "parent2", "Parent2@123")
    p2_csrf = {"X-CSRF-Token": p2["csrf_token"]}
    assert [c["id"] for c in client.get("/api/v1/children").json()["items"]] == ["ch_02"]
    assert client.get("/api/v1/children/ch_01/devices").status_code == 404
    assert client.get("/api/v1/children/ch_01/policy").status_code == 404
    assert client.post("/api/v1/children/ch_01/enroll-codes", headers=p2_csrf).status_code == 404
    assert client.post(f"/api/v1/devices/{dev_id}/revoke", headers=p2_csrf).status_code == 404

    # child1 can read own profile & own policy, cannot read ch_02 or perform parent actions
    client.cookies.clear()
    c1 = _login(client, "child1", "Child1@123")
    c1_csrf = {"X-CSRF-Token": c1["csrf_token"]}
    assert c1["user"]["child_id"] == "ch_01"
    assert client.get("/api/v1/children/ch_01/policy").status_code == 200
    assert client.get("/api/v1/children/ch_02/policy").status_code == 404
    assert client.post("/api/v1/children/ch_01/enroll-codes", headers=c1_csrf).status_code == 403
    assert client.post(f"/api/v1/devices/{dev_id}/revoke", headers=c1_csrf).status_code == 403


def test_enroll_token_refresh_expired_and_revoke_match_agent_contract(client: TestClient, db_session: Session):
    p1 = _login(client, "parent1", "Parent1@123")
    csrf = {"X-CSRF-Token": p1["csrf_token"]}

    # Missing consent_accepted (or default omitted) must be rejected under Decree 13/2023
    no_consent = client.post("/api/v1/children/ch_01/enroll-codes", headers=csrf)
    assert no_consent.status_code == 400
    assert no_consent.json()["code"] == "invalid_payload"

    code_resp = client.post(
        "/api/v1/children/ch_01/enroll-codes",
        json={"consent_accepted": True},
        headers=csrf,
    )
    assert code_resp.status_code == 201
    code = code_resp.json()["enroll_code"]

    # Enroll succeeds with exact docs/api_contract.md keys
    enrolled = client.post(
        "/api/v1/enroll",
        json={
            "enroll_code": code,
            "device_fingerprint": "fp-1",
            "device_name": "KID-PC",
            "os_version": "Windows 11",
        },
    )
    assert enrolled.status_code == 200
    edata = enrolled.json()
    assert set(edata.keys()) == {
        "device_id",
        "child_id",
        "child_name",
        "access_token",
        "refresh_token",
        "hmac_secret",
        "server_time",
    }
    assert len(edata["hmac_secret"]) == 64  # 32-byte hex

    # Secret stored encrypted with AES-GCM in DB
    dev = db_session.get(Device, edata["device_id"])
    assert dev is not None
    assert dev.hmac_secret_enc != edata["hmac_secret"]
    assert decrypt_aes_gcm(dev.hmac_secret_enc) == edata["hmac_secret"]

    # Reusing same code returns 409 enroll_code_used
    reuse = client.post(
        "/api/v1/enroll",
        json={"enroll_code": code, "device_fingerprint": "fp-2", "device_name": "PC2", "os_version": "Win11"},
    )
    assert reuse.status_code == 409
    assert reuse.json()["code"] == "enroll_code_used"

    # Expired code returns 400 enroll_code_expired
    code2 = client.post(
        "/api/v1/children/ch_01/enroll-codes",
        json={"consent_accepted": True},
        headers=csrf,
    ).json()["enroll_code"]
    row = db_session.get(EnrollCode, code2)
    assert row is not None
    row.expires_at = utcnow() - timedelta(minutes=1)
    db_session.commit()
    exp = client.post(
        "/api/v1/enroll",
        json={"enroll_code": code2, "device_fingerprint": "fp-3", "device_name": "PC3", "os_version": "Win11"},
    )
    assert exp.status_code == 400
    assert exp.json()["code"] == "enroll_code_expired"

    # Expired JWT access_token returns exact 401 {"code": "token_expired"} for Agent auto-refresh
    expired_jwt = create_device_access_token(edata["device_id"], "ch_01", ttl_seconds=-10)
    r_exp = client.get("/api/v1/policy", headers={"Authorization": f"Bearer {expired_jwt}"})
    assert r_exp.status_code == 401
    assert r_exp.json()["code"] == "token_expired"

    # Refresh token rotates cleanly via POST /api/v1/auth/refresh
    ref = client.post(
        "/api/v1/auth/refresh",
        json={"device_id": edata["device_id"], "refresh_token": edata["refresh_token"]},
    )
    assert ref.status_code == 200
    rdata = ref.json()
    assert set(rdata.keys()) == {"access_token", "refresh_token"}
    assert rdata["refresh_token"] != edata["refresh_token"]

    # Revoke device -> 401 {"code": "device_revoked"} on both /policy and /auth/refresh
    assert client.post(f"/api/v1/devices/{edata['device_id']}/revoke", headers=csrf).status_code == 200

    r_rev = client.get("/api/v1/policy", headers={"Authorization": f"Bearer {rdata['access_token']}"})
    assert r_rev.status_code == 401
    assert r_rev.json()["code"] == "device_revoked"

    r_ref_rev = client.post(
        "/api/v1/auth/refresh",
        json={"device_id": edata["device_id"], "refresh_token": rdata["refresh_token"]},
    )
    assert r_ref_rev.status_code == 401
    assert r_ref_rev.json()["code"] == "device_revoked"


def test_policy_hmac_heartbeat_commands_and_websocket(client: TestClient, db_session: Session):
    p1 = _login(client, "parent1", "Parent1@123")
    csrf = {"X-CSRF-Token": p1["csrf_token"]}
    enrolled = _enroll_helper(client, p1["csrf_token"], "ch_01")
    dev_id = enrolled["device_id"]
    bearer = {"Authorization": f"Bearer {enrolled['access_token']}"}
    hmac_secret = enrolled["hmac_secret"]

    # Fetch policy and verify canonical HMAC-SHA256 matches agent/service/api_client.py formula
    pol_resp = client.get("/api/v1/policy", headers=bearer)
    assert pol_resp.status_code == 200
    pol_body = pol_resp.json()
    policy_obj = pol_body["policy"]
    assert policy_obj["policy_version"] == 1
    assert len(policy_obj["schedule_7x48"]) == 7
    assert all(len(day) == 48 for day in policy_obj["schedule_7x48"])

    canonical = json.dumps(policy_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected_sig = hmac.new(hmac_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    assert pol_body["hmac_sha256"] == expected_sig

    # Connect live WebSocket and verify real-time push for policy update AND remote command
    with client.websocket_connect("/api/v1/ws/agent", headers=bearer) as ws:
        # Update policy -> version increments to 2 + audit log + WS push
        new_policy = {
            "offline_max_days": 7,
            "quota": {
                "weekday_minutes": 60,
                "weekend_minutes": 120,
                "idle_timeout_sec": 300,
                "warn_minutes": [10, 5, 1],
                "grace_period_sec": 60,
            },
            "schedule_7x48": ["1" * 48] * 7,
            "apps": {
                "mode": "blocklist",
                "rules": [{"name": "game.exe", "sha256": "", "action": "block", "reason": "Giờ học"}],
            },
            "dns": {
                "safe_search": True,
                "always_allow_domains": ["111.gov.vn", "moet.gov.vn", "edu.vn"],
                "allowed_domains": [],
                "blocked_domains": ["example-social.test"],
                "blocked_categories": ["social", "adult_sim"],
                "doh_blocklist": ["dns.google", "cloudflare-dns.com"],
            },
        }
        upd = client.put("/api/v1/children/ch_01/policy", json=new_policy, headers=csrf)
        assert upd.status_code == 200, upd.text
        assert upd.json()["policy"]["policy_version"] == 2
        assert upd.json()["ws_notified_devices"] == 1

        ws_policy_msg = ws.receive_json()
        assert ws_policy_msg == {"event": "policy_updated", "policy_version": 2}

        # Issue add_time +15m command -> pushed instantly via WS
        cmd_resp = client.post(
            f"/api/v1/devices/{dev_id}/commands",
            json={"type": "add_time", "payload": {"minutes": 15}},
            headers=csrf,
        )
        assert cmd_resp.status_code == 201, cmd_resp.text
        cmd_id = cmd_resp.json()["command_id"]
        assert cmd_resp.json()["delivered_via_ws"] is True

        ws_cmd_msg = ws.receive_json()
        assert ws_cmd_msg["event"] == "command"
        assert ws_cmd_msg["command_id"] == cmd_id
        assert ws_cmd_msg["type"] == "add_time"
        assert ws_cmd_msg["payload"] == {"minutes": 15}
        assert ws_cmd_msg["issued_by"] == "parent1"

    # Heartbeat reports latest_policy_version=2 and pending command until ACKed
    hb1 = client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev_id,
            "policy_version": 1,
            "quota_used_sec": 600,
            "agent_state": "active",
            "client_time": "2026-12-15T09:10:00Z",
            "clock_tamper_detected": False,
        },
        headers=bearer,
    )
    assert hb1.status_code == 200
    hb1_data = hb1.json()
    assert hb1_data["latest_policy_version"] == 2
    assert len(hb1_data["pending_commands"]) == 1
    assert hb1_data["pending_commands"][0]["command_id"] == cmd_id

    # ACK command (and verify idempotent second ACK)
    ack1 = client.post(
        f"/api/v1/commands/{cmd_id}/ack",
        json={"status": "applied", "applied_at": "2026-12-15T09:10:05Z", "detail": "Added 15 minutes"},
        headers=bearer,
    )
    assert ack1.status_code == 200
    assert ack1.json()["status"] == "applied"

    ack2 = client.post(
        f"/api/v1/commands/{cmd_id}/ack",
        json={"status": "duplicate_ignored", "applied_at": "2026-12-15T09:10:06Z", "detail": "Duplicate"},
        headers=bearer,
    )
    assert ack2.status_code == 200
    assert ack2.json()["status"] == "applied"  # original applied status preserved

    # Subsequent heartbeat has no pending commands
    hb2 = client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev_id,
            "policy_version": 2,
            "quota_used_sec": 660,
            "agent_state": "active",
            "client_time": "2026-12-15T09:11:00Z",
            "clock_tamper_detected": False,
        },
        headers=bearer,
    )
    assert hb2.status_code == 200
    assert hb2.json()["pending_commands"] == []

    # Verify audit log captured policy_updated with old and new values
    audit_row = db_session.scalar(
        select(AuditLog).where(AuditLog.child_id == "ch_01", AuditLog.action == "policy_updated")
    )
    assert audit_row is not None
    assert json.loads(audit_row.old_value_json)["quota"]["weekday_minutes"] == 90
    assert json.loads(audit_row.new_value_json)["quota"]["weekday_minutes"] == 60
