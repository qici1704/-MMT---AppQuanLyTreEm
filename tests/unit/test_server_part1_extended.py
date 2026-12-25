"""Kiểm thử Ngày 3–4: Events 7 trường F3, Requests + WS, Báo cáo chung, Audit log, Xóa dữ liệu 90 ngày/offline & TLS."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import (
    Child,
    EventRecord,
    Policy,
    User,
    build_default_policy_content,
    format_utc,
    utcnow,
)
from server.rate_limit import login_ip_limiter
from server.routers.data_retention import purge_expired_data
from server.security import compute_policy_hmac, hash_password
from server.tls_gen import generate_self_signed_cert


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    login_ip_limiter.reset()
    db_file = tmp_path / "server_part1_ext.db"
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
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _enroll_device(client: TestClient, csrf_token: str, child_id: str = "ch_01") -> dict:
    code = client.post(
        f"/api/v1/children/{child_id}/enroll-codes",
        json={"consent_accepted": True},
        headers={"X-CSRF-Token": csrf_token},
    ).json()["enroll_code"]
    r = client.post(
        "/api/v1/enroll",
        json={
            "enroll_code": code,
            "device_fingerprint": "fp-123",
            "device_name": "KID-PC-01",
            "os_version": "Windows 11",
        },
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_events_7_field_nt2_validation_and_idempotency(client: TestClient, db_session: Session):
    p1 = _login(client, "parent1", "Parent1@123")
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}
    now_iso = format_utc(utcnow())

    # 1. Extra forbidden field (e.g. window_title) rejected under NT2
    bad_extra = client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "batch-bad-1",
            "events": [
                {
                    "ts": now_iso,
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "app_start",
                    "subject": "chrome.exe",
                    "duration_sec": 60,
                    "policy_id": "pol_01",
                    "window_title": "Secret tab title",
                }
            ],
        },
        headers=bearer,
    )
    assert bad_extra.status_code == 400
    assert bad_extra.json()["code"] == "invalid_payload"

    # 2. Full URL in blocked_domain rejected under NT2
    bad_url = client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "batch-bad-2",
            "events": [
                {
                    "ts": now_iso,
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "blocked_domain",
                    "subject": "https://example.com/secret?token=123",
                    "duration_sec": 0,
                    "policy_id": "pol_01",
                }
            ],
        },
        headers=bearer,
    )
    assert bad_url.status_code == 400
    assert bad_url.json()["code"] == "invalid_payload"

    # 3. Spoofing another child_id rejected with 403
    spoof = client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "batch-bad-3",
            "events": [
                {
                    "ts": now_iso,
                    "device_id": dev["device_id"],
                    "child_id": "ch_02",
                    "type": "app_start",
                    "subject": "notepad.exe",
                    "duration_sec": 10,
                    "policy_id": "pol_02",
                }
            ],
        },
        headers=bearer,
    )
    assert spoof.status_code == 403

    # 4. Valid 7-field batch ingested once; resending same idempotency_key deduplicated
    valid_payload = {
        "idempotency_key": "batch-ok-1",
        "events": [
            {
                "ts": now_iso,
                "device_id": dev["device_id"],
                "child_id": "ch_01",
                "type": "app_stop",
                "subject": "winword.exe",
                "duration_sec": 1200,
                "policy_id": "pol_01",
            },
            {
                "ts": now_iso,
                "device_id": dev["device_id"],
                "child_id": "ch_01",
                "type": "blocked_domain",
                "subject": "example-social.test",
                "duration_sec": 0,
                "policy_id": "pol_01",
            },
        ],
    }
    r1 = client.post("/api/v1/events", json=valid_payload, headers=bearer)
    assert r1.status_code == 200
    assert r1.json() == {"accepted": 2, "deduplicated": False}

    r2 = client.post("/api/v1/events", json=valid_payload, headers=bearer)
    assert r2.status_code == 200
    assert r2.json() == {"accepted": 0, "deduplicated": True}

    total_rows = db_session.scalar(select(func.count()).select_from(EventRecord))
    assert total_rows == 2


def test_child_requests_parent_approval_and_ws_push(client: TestClient):
    p1 = _login(client, "parent1", "Parent1@123")
    csrf = {"X-CSRF-Token": p1["csrf_token"]}
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}

    # Agent submits extra_time and unblock_domain requests
    req_time = client.post(
        "/api/v1/requests",
        json={"type": "extra_time", "subject": "15", "message": "Em cần thêm 15 phút làm bài Toán"},
        headers=bearer,
    )
    assert req_time.status_code == 201
    req_time_id = req_time.json()["request_id"]

    req_dom = client.post(
        "/api/v1/requests",
        json={"type": "unblock_domain", "subject": "hocmai.vn", "message": "Trang học tập bị chặn nhầm"},
        headers=bearer,
    )
    assert req_dom.status_code == 201
    req_dom_id = req_dom.json()["request_id"]

    # Agent can list requests via GET /api/v1/requests
    agent_list = client.get("/api/v1/requests?limit=10", headers=bearer)
    assert agent_list.status_code == 200
    assert len(agent_list.json()["items"]) == 2

    # Connect live WS and approve both requests
    with client.websocket_connect("/api/v1/ws/agent", headers=bearer) as ws:
        dec1 = client.post(
            f"/api/v1/requests/{req_time_id}/decision",
            json={"decision": "approved", "parent_reply": "Mẹ đồng ý thêm 15 phút", "grant_minutes": 15},
            headers=csrf,
        )
        assert dec1.status_code == 200, dec1.text
        assert len(dec1.json()["issued_command_ids"]) == 1

        ws_m1 = ws.receive_json()
        ws_m2 = ws.receive_json()
        assert ws_m1 == {
            "event": "request_resolved",
            "request_id": req_time_id,
            "status": "approved",
            "parent_reply": "Mẹ đồng ý thêm 15 phút",
        }
        assert ws_m2["event"] == "command"
        assert ws_m2["type"] == "add_time"
        assert ws_m2["payload"] == {"minutes": 15}

        # Approve unblock_domain -> pushes request_resolved + policy_updated and adds domain to allowed_domains
        dec2 = client.post(
            f"/api/v1/requests/{req_dom_id}/decision",
            json={"decision": "approved", "parent_reply": "Đã mở trang hocmai.vn"},
            headers=csrf,
        )
        assert dec2.status_code == 200, dec2.text
        assert dec2.json()["new_policy_version"] == 2

        ws_m3 = ws.receive_json()
        ws_m4 = ws.receive_json()
        assert ws_m3["event"] == "request_resolved"
        assert ws_m3["request_id"] == req_dom_id
        assert ws_m4 == {"event": "policy_updated", "policy_version": 2}

    # Fetch updated policy -> verify hocmai.vn is in allowed_domains and HMAC is valid
    pol = client.get("/api/v1/policy", headers=bearer).json()
    assert "hocmai.vn" in pol["policy"]["dns"]["allowed_domains"]
    assert pol["hmac_sha256"] == compute_policy_hmac(pol["policy"], dev["hmac_secret"])

    # parent2 cannot decide parent1's request
    client.cookies.clear()
    p2 = _login(client, "parent2", "Parent2@123")
    cross = client.post(
        f"/api/v1/requests/{req_time_id}/decision",
        json={"decision": "rejected", "parent_reply": "No"},
        headers={"X-CSRF-Token": p2["csrf_token"]},
    )
    assert cross.status_code == 404


def test_shared_report_and_audit_logs_identical_for_parent_and_child(client: TestClient):
    p1 = _login(client, "parent1", "Parent1@123")
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}
    today_dt = utcnow()
    today_iso = format_utc(today_dt)
    today_str = today_dt.date().isoformat()

    events = [
        {
            "ts": today_iso,
            "device_id": dev["device_id"],
            "child_id": "ch_01",
            "type": "app_stop",
            "subject": "chrome.exe",
            "duration_sec": 1800,
            "policy_id": "pol_01",
        },
        {
            "ts": today_iso,
            "device_id": dev["device_id"],
            "child_id": "ch_01",
            "type": "app_stop",
            "subject": "winword.exe",
            "duration_sec": 900,
            "policy_id": "pol_01",
        },
        {
            "ts": today_iso,
            "device_id": dev["device_id"],
            "child_id": "ch_01",
            "type": "blocked_app",
            "subject": "game.exe",
            "duration_sec": 0,
            "policy_id": "pol_01",
        },
        {
            "ts": today_iso,
            "device_id": dev["device_id"],
            "child_id": "ch_01",
            "type": "domain_query",
            "subject": "wikipedia.org",
            "duration_sec": 0,
            "policy_id": "pol_01",
        },
        {
            "ts": today_iso,
            "device_id": dev["device_id"],
            "child_id": "ch_01",
            "type": "blocked_domain",
            "subject": "example-social.test",
            "duration_sec": 0,
            "policy_id": "pol_01",
        },
    ]
    assert client.post(
        "/api/v1/events",
        json={"idempotency_key": "batch-rep-1", "events": events},
        headers=bearer,
    ).status_code == 200

    # Parent report
    rep_parent = client.get(f"/api/v1/reports/children/ch_01?range=day&date={today_str}")
    assert rep_parent.status_code == 200
    rp = rep_parent.json()
    assert rp["total_active_sec"] == 2700
    assert rp["total_active_minutes"] == 45.0
    assert rp["blocked_counts"] == {"app": 1, "domain": 1, "total": 2}
    assert rp["top_apps"][0]["app_name"] == "chrome.exe"
    assert rp["data_collection_notice"]

    audit_parent = client.get("/api/v1/children/ch_01/audit-logs")
    assert audit_parent.status_code == 200
    assert audit_parent.json()["total"] >= 2

    # Switch to child1 -> report & audit logs must match parent1 100%, and ch_02 must be 404
    client.cookies.clear()
    _login(client, "child1", "Child1@123")
    rep_child = client.get(f"/api/v1/reports/children/ch_01?range=day&date={today_str}")
    assert rep_child.status_code == 200
    assert rep_child.json() == rp

    audit_child = client.get("/api/v1/children/ch_01/audit-logs")
    assert audit_child.status_code == 200
    assert audit_child.json() == audit_parent.json()

    assert client.get(f"/api/v1/reports/children/ch_02?range=day&date={today_str}").status_code == 404
    assert client.get("/api/v1/children/ch_02/audit-logs").status_code == 404


def test_retention_90_days_and_offline_data_wipe_no_resurrection(client: TestClient, db_session: Session):
    p1 = _login(client, "parent1", "Parent1@123")
    csrf = {"X-CSRF-Token": p1["csrf_token"]}
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}

    now = utcnow()
    old_ts = now - timedelta(days=95)
    recent_ts = now - timedelta(minutes=10)

    # Seed an old 95-day event and a recent event
    db_session.add_all(
        [
            EventRecord(
                ts=old_ts,
                device_id=dev["device_id"],
                child_id="ch_01",
                event_type="domain_query",
                subject="old-site.test",
                duration_sec=0,
                policy_id="pol_01",
                received_at=old_ts,
            ),
            EventRecord(
                ts=recent_ts,
                device_id=dev["device_id"],
                child_id="ch_01",
                event_type="app_stop",
                subject="notepad.exe",
                duration_sec=300,
                policy_id="pol_01",
                received_at=recent_ts,
            ),
        ]
    )
    db_session.commit()

    # 1. 90-day retention purge removes only the 95-day-old event
    purged = purge_expired_data(db_session, retention_days=90)
    assert purged["deleted_events"] == 1
    assert db_session.scalar(select(func.count()).select_from(EventRecord)) == 1

    # 2. Parent wipes ALL data while Agent is offline
    wipe_resp = client.delete("/api/v1/children/ch_01/data", headers=csrf)
    assert wipe_resp.status_code == 200, wipe_resp.text
    wdata = wipe_resp.json()
    assert wdata["deleted_events"] == 1
    assert len(wdata["wipe_commands"]) == 1
    wipe_cmd_id = wdata["wipe_commands"][0]["command_id"]
    assert wdata["wipe_commands"][0]["delivered_via_ws"] is False

    # Status shows pending until offline device reconnects and ACKs
    st_before = client.get("/api/v1/children/ch_01/data-deletion-status").json()
    assert st_before["devices"][0]["status"] == "pending"

    # 3. Offline agent reconnects and uploads STALE batch dated before wipe -> MUST NOT resurrect!
    stale_upload = client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "stale-offline-batch-1",
            "events": [
                {
                    "ts": format_utc(now - timedelta(minutes=5)),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "blocked_domain",
                    "subject": "ghost-data.test",
                    "duration_sec": 0,
                    "policy_id": "pol_01",
                }
            ],
        },
        headers=bearer,
    )
    assert stale_upload.status_code == 200
    assert stale_upload.json() == {"accepted": 0, "deduplicated": False}
    assert db_session.scalar(select(func.count()).select_from(EventRecord)) == 0

    # 4. Offline agent sends heartbeat -> receives wipe_cache command -> sends ACK -> status becomes confirmed
    hb = client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": dev["device_id"],
            "policy_version": 1,
            "quota_used_sec": 0,
            "agent_state": "active",
            "client_time": format_utc(utcnow()),
            "clock_tamper_detected": False,
        },
        headers=bearer,
    ).json()
    assert any(c["command_id"] == wipe_cmd_id and c["type"] == "wipe_cache" for c in hb["pending_commands"])

    ack = client.post(
        f"/api/v1/commands/{wipe_cmd_id}/ack",
        json={"status": "applied", "applied_at": format_utc(utcnow()), "detail": "Wiped local event cache"},
        headers=bearer,
    )
    assert ack.status_code == 200

    st_after = client.get("/api/v1/children/ch_01/data-deletion-status").json()
    assert st_after["devices"][0]["status"] == "confirmed"


def test_tls_self_signed_cert_generator(tmp_path: Path):
    cert_path, key_path, sha256_hex = generate_self_signed_cert(
        tmp_path, extra_ips=["192.168.1.100"], extra_dns=["ogk-lab.local"]
    )
    assert cert_path.is_file()
    assert key_path.is_file()
    assert len(sha256_hex) == 64
    assert all(c in "0123456789abcdef" for c in sha256_hex)


def test_password_min_length_and_ip_rate_limit(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
):
    from server.config import settings

    # 1. Password shorter than 10 chars rejected when creating child account (F5)
    p1 = _login(client, "parent1", "Parent1@123")
    csrf = {"X-CSRF-Token": p1["csrf_token"]}
    weak = client.post(
        "/api/v1/children",
        json={"name": "Bé Tí", "age_group": "6-11", "child_username": "beti_view", "child_password": "Short@123"},
        headers=csrf,
    )
    assert weak.status_code == 400
    assert weak.json()["code"] == "invalid_payload"

    strong = client.post(
        "/api/v1/children",
        json={"name": "Bé Tí", "age_group": "6-11", "child_username": "beti_view", "child_password": "StrongPass@10"},
        headers=csrf,
    )
    assert strong.status_code == 201

    # 2. By default (trust_proxy_headers=False), forged X-Forwarded-For CANNOT bypass IP rate limit
    client.cookies.clear()
    for i in range(10):
        r = client.post(
            "/api/v1/auth/login",
            json={"username": f"nonexistent_{i}", "password": "WrongPassword123"},
            headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
        )
        assert r.status_code == 401

    spoofed = client.post(
        "/api/v1/auth/login",
        json={"username": "parent1", "password": "Parent1@123"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert spoofed.status_code == 429
    assert spoofed.json()["code"] == "rate_limited"
    assert int(spoofed.headers["Retry-After"]) > 0

    # 3. When trust_proxy_headers=True (behind reverse proxy), distinct X-Forwarded-For IPs are tracked separately
    login_ip_limiter.reset()
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    attacker_hdr = {"X-Forwarded-For": "203.0.113.55"}
    for i in range(10):
        r = client.post(
            "/api/v1/auth/login",
            json={"username": f"spray_{i}", "password": "WrongPassword123"},
            headers=attacker_hdr,
        )
        assert r.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={"username": "parent1", "password": "Parent1@123"},
        headers=attacker_hdr,
    )
    assert blocked.status_code == 429

    other_ip = client.post(
        "/api/v1/auth/login",
        json={"username": "parent1", "password": "Parent1@123"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert other_ip.status_code == 200

    # 4. After 15-minute lockout expires, failed_attempts resets to 0 (single wrong password does not re-lock immediately)
    login_ip_limiter.reset()
    monkeypatch.setattr(settings, "trust_proxy_headers", False)
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json={"username": "parent2", "password": "WrongPassword123"}).status_code == 401
    p2_user = db_session.get(User, "usr_parent2")
    assert p2_user is not None and p2_user.locked_until is not None
    # Simulate 15-minute lockout expiry
    p2_user.locked_until = utcnow() - timedelta(seconds=1)
    db_session.commit()

    # 1 wrong password after expiry should yield 401 and set failed_attempts=1 (not re-locked!)
    r_after = client.post("/api/v1/auth/login", json={"username": "parent2", "password": "WrongPassword123"})
    assert r_after.status_code == 401
    db_session.refresh(p2_user)
    assert p2_user.failed_attempts == 1
    assert p2_user.locked_until is None
    # Correct password now succeeds
    assert client.post("/api/v1/auth/login", json={"username": "parent2", "password": "Parent2@123"}).status_code == 200


def test_csv_formula_injection_sanitized(client: TestClient, db_session: Session):
    p1 = _login(client, "parent1", "Parent1@123")
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}

    # Inject dangerous Excel formula prefixes into child name and app subject
    child = db_session.get(Child, "ch_01")
    assert child is not None
    child.name = "=CMD|' /C calc'!A0"
    db_session.commit()

    now_dt = utcnow()
    today_str = now_dt.date().isoformat()
    assert client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "batch-csv-inj-1",
            "events": [
                {
                    "ts": format_utc(now_dt),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "app_stop",
                    "subject": "+evil.exe",
                    "duration_sec": 60,
                    "policy_id": "pol_01",
                },
                {
                    "ts": format_utc(now_dt),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "blocked_app",
                    "subject": "@SUM(1,2).exe",
                    "duration_sec": 0,
                    "policy_id": "pol_01",
                },
                {
                    "ts": format_utc(now_dt),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "app_start",
                    "subject": "-calc.exe",
                    "duration_sec": 30,
                    "policy_id": "pol_01",
                },
            ],
        },
        headers=bearer,
    ).status_code == 200

    csv_resp = client.get(f"/api/v1/reports/children/ch_01/export?format=csv&range=day&date={today_str}")
    assert csv_resp.status_code == 200
    csv_text = csv_resp.content.decode("utf-8-sig")
    assert "'=CMD|' /C calc'!A0" in csv_text
    assert "'+evil.exe" in csv_text
    assert "'@SUM(1,2).exe" in csv_text
    assert "'-calc.exe" in csv_text


def test_report_timeline_and_csv_pdf_export(client: TestClient):
    p1 = _login(client, "parent1", "Parent1@123")
    dev = _enroll_device(client, p1["csrf_token"])
    bearer = {"Authorization": f"Bearer {dev['access_token']}"}
    now_dt = utcnow()
    today_str = now_dt.date().isoformat()

    assert client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "batch-timeline-1",
            "events": [
                {
                    "ts": format_utc(now_dt),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "app_stop",
                    "subject": "chrome.exe",
                    "duration_sec": 1200,
                    "policy_id": "pol_01",
                },
                {
                    "ts": format_utc(now_dt),
                    "device_id": dev["device_id"],
                    "child_id": "ch_01",
                    "type": "blocked_domain",
                    "subject": "example-social.test",
                    "duration_sec": 0,
                    "policy_id": "pol_01",
                },
            ],
        },
        headers=bearer,
    ).status_code == 200

    # Day timeline: 24 hourly slots
    day_rep = client.get(f"/api/v1/reports/children/ch_01?range=day&date={today_str}").json()
    assert day_rep["timeline_unit"] == "hour"
    assert len(day_rep["timeline"]) == 24
    hour_slot = day_rep["timeline"][now_dt.hour]
    assert hour_slot["duration_sec"] == 1200
    assert hour_slot["minutes"] == 20.0
    assert hour_slot["blocked_count"] == 1

    # Week timeline: 7 daily slots
    week_rep = client.get(f"/api/v1/reports/children/ch_01?range=week&date={today_str}").json()
    assert week_rep["timeline_unit"] == "day"
    assert len(week_rep["timeline"]) == 7
    assert week_rep["timeline"][-1]["key"] == today_str
    assert week_rep["timeline"][-1]["minutes"] == 20.0

    # Export CSV (UTF-8 BOM) & PDF (valid %PDF-1.4)
    csv_resp = client.get(f"/api/v1/reports/children/ch_01/export?format=csv&range=week&date={today_str}")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert csv_resp.content.startswith(b"\xef\xbb\xbf")
    csv_text = csv_resp.content.decode("utf-8-sig")
    assert "chrome.exe" in csv_text
    assert "example-social.test" in csv_text

    pdf_resp = client.get(f"/api/v1/reports/children/ch_01/export?format=pdf&range=week&date={today_str}")
    assert pdf_resp.status_code == 200
    assert "application/pdf" in pdf_resp.headers["content-type"]
    assert pdf_resp.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_resp.content

    # child1 can also export own report; parent2 gets 404
    client.cookies.clear()
    _login(client, "child1", "Child1@123")
    assert client.get(f"/api/v1/reports/children/ch_01/export?format=csv&range=week&date={today_str}").status_code == 200

    client.cookies.clear()
    _login(client, "parent2", "Parent2@123")
    assert client.get(f"/api/v1/reports/children/ch_01/export?format=csv&range=week&date={today_str}").status_code == 404
