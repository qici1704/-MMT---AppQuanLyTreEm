"""Kiểm thử Dashboard phụ huynh (Jinja2 + HTMX, bảo mật CSRF & IDOR, luồng đầy đủ)."""

from __future__ import annotations

import json
import re
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import Child, Policy, User, build_default_policy_content, format_utc, utcnow
from server.rate_limit import login_ip_limiter
from server.security import hash_password


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    login_ip_limiter.reset()
    db_file = tmp_path / "dashboard_test.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=eng)
    TestingSessionLocal = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    db = TestingSessionLocal()
    try:
        now = utcnow()
        db.add_all(
            [
                User(id="usr_parent1", username="parent1", password_hash=hash_password("Parent1@123"), role="parent"),
                User(id="usr_parent2", username="parent2", password_hash=hash_password("Parent2@123"), role="parent"),
                User(id="usr_child1", username="child1", password_hash=hash_password("Child1@123"), role="child-view"),
            ]
        )
        db.flush()
        db.add_all(
            [
                Child(id="ch_01", parent_id="usr_parent1", child_user_id="usr_child1", name="Bé An", age_group="6-11"),
                Child(id="ch_02", parent_id="usr_parent2", name="Bé Bình", age_group="12-15"),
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


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m is not None, "CSRF meta tag missing"
    return m.group(1)


def test_dashboard_auth_static_csrf_and_idor(client: TestClient):
    # Static assets served cleanly offline
    assert client.get("/dashboard/static/styles.css").status_code == 200
    assert client.get("/dashboard/static/htmx-client.js").status_code == 200

    # Unauthenticated redirects to login
    r_unauth = client.get("/dashboard/overview", follow_redirects=False)
    assert r_unauth.status_code == 303
    assert r_unauth.headers["location"] == "/dashboard/login"

    # child-view blocked from parent dashboard
    r_child_login = client.post(
        "/dashboard/login",
        data={"username": "child1", "password": "Child1@123"},
        follow_redirects=False,
    )
    assert r_child_login.status_code == 403

    # parent2 login -> cannot view parent1's child ch_01
    r_p2 = client.post(
        "/dashboard/login",
        data={"username": "parent2", "password": "Parent2@123"},
        follow_redirects=True,
    )
    assert r_p2.status_code == 200
    assert "Bé Bình" in r_p2.text
    assert "Bé An" not in r_p2.text
    assert client.get("/dashboard/policy?child_id=ch_01").status_code == 404

    # Missing CSRF on HTMX action rejected with 403
    r_no_csrf = client.post(
        "/dashboard/children/ch_02/enroll-codes",
        data={"consent_accepted": "true"},
    )
    assert r_no_csrf.status_code == 403


def test_dashboard_full_parent_htmx_flow(client: TestClient):
    # Login parent1
    r_home = client.post(
        "/dashboard/login",
        data={"username": "parent1", "password": "Parent1@123"},
        follow_redirects=True,
    )
    assert r_home.status_code == 200
    assert "Bé An" in r_home.text
    csrf = _extract_csrf(r_home.text)
    hx_headers = {"X-CSRF-Token": csrf, "HX-Request": "true"}

    # All 4 Stitch sidebar tabs render cleanly, and legacy /dashboard/data redirects to /dashboard/reports#privacy
    for tab in ("overview", "policy", "requests", "reports"):
        r_tab = client.get(f"/dashboard/{tab}?child_id=ch_01")
        assert r_tab.status_code == 200, f"Tab {tab} failed"
        assert "Tổng quan &amp; Máy tính" in r_tab.text
        assert "Thiết lập Luật" in r_tab.text
        assert "Duyệt Yêu cầu" in r_tab.text
        assert "Báo cáo &amp; Quyền riêng tư" in r_tab.text
        if tab == "policy":
            assert "Nội dung người lớn" not in r_tab.text
            assert "Không phù hợp lứa tuổi" in r_tab.text
            assert "Chưa phân loại" in r_tab.text

    r_legacy_data = client.get("/dashboard/data?child_id=ch_01", follow_redirects=False)
    assert r_legacy_data.status_code == 303
    assert r_legacy_data.headers["location"] == "/dashboard/reports?child_id=ch_01#privacy"

    # Consent checkbox must NOT be pre-checked (Decree 13/2023)
    assert 'name="consent_accepted" value="true" checked' not in r_home.text
    assert 'name="consent_accepted" value="true" required' in r_home.text

    # 1. Create 8-char enroll code via HTMX and enroll an Agent
    r_code = client.post(
        "/dashboard/children/ch_01/enroll-codes",
        data={"csrf_token": csrf, "consent_accepted": "true", "consent_note": "Demo mobile"},
        headers=hx_headers,
    )
    assert r_code.status_code == 200
    code_match = re.search(r'<div class="enroll-code">([A-Z0-9]{8})</div>', r_code.text)
    assert code_match is not None
    enroll_code = code_match.group(1)

    enrolled = client.post(
        "/api/v1/enroll",
        json={
            "enroll_code": enroll_code,
            "device_fingerprint": "fp-dash-1",
            "device_name": "LAPTOP-AN",
            "os_version": "Windows 11",
        },
    ).json()
    dev_id = enrolled["device_id"]
    bearer = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # 1b. Switch active device on /dashboard/overview via ?device_id=...
    r_ov_dev = client.get(f"/dashboard/overview?child_id=ch_01&device_id={dev_id}")
    assert r_ov_dev.status_code == 200
    assert "LAPTOP-AN" in r_ov_dev.text

    # 2. Issue +15m command from Dashboard
    r_cmd = client.post(
        f"/dashboard/devices/{dev_id}/command?cmd_type=add_time&minutes=15&child_id=ch_01",
        headers=hx_headers,
    )
    assert r_cmd.status_code == 200
    assert "add_time" in r_cmd.text
    assert 'id="usage-summary-box"' in r_cmd.text
    assert 'hx-swap-oob="outerHTML"' in r_cmd.text

    # 3. Save Policy from Dashboard -> updates policy_version to 2 & Agent gets updated policy
    r_pol = client.post(
        "/dashboard/children/ch_01/policy",
        data={
            "csrf_token": csrf,
            "weekday_minutes": "45",
            "weekend_minutes": "100",
            "idle_timeout_sec": "300",
            "grace_period_sec": "60",
            "offline_max_days": "7",
            "weekday_start": "16",
            "weekday_end": "40",
            "weekend_start": "14",
            "weekend_end": "42",
            "app_rules_text": "game.exe | | Chặn trong tuần học",
            "safe_search": "true",
            "blocked_categories": ["social", "gaming"],
            "blocked_domains_text": "example-social.test",
            "allowed_domains_text": "khanacademy.org",
            "always_allow_domains_text": "111.gov.vn\nedu.vn",
            "doh_blocklist_text": "dns.google",
        },
        headers=hx_headers,
    )
    assert r_pol.status_code == 200
    assert "v2" in r_pol.text

    agent_pol = client.get("/api/v1/policy", headers=bearer).json()["policy"]
    assert agent_pol["policy_version"] == 2
    assert agent_pol["quota"]["weekday_minutes"] == 45
    assert agent_pol["apps"]["rules"][0]["name"] == "game.exe"
    assert "example-social.test" in agent_pol["dns"]["blocked_domains"]

    # 3b. Save Policy using interactive 7x7 per-day masks (schedule_day_0..6)
    custom_day0 = ("0" * 16) + ("1" * 12) + ("0" * 20)
    r_pol_grid = client.post(
        "/dashboard/children/ch_01/policy",
        data={
            "csrf_token": csrf,
            "weekday_minutes": "60",
            "weekend_minutes": "120",
            "idle_timeout_sec": "300",
            "grace_period_sec": "60",
            "offline_max_days": "7",
            "schedule_day_0": custom_day0,
            "schedule_day_1": custom_day0,
            "schedule_day_2": custom_day0,
            "schedule_day_3": custom_day0,
            "schedule_day_4": custom_day0,
            "schedule_day_5": custom_day0,
            "schedule_day_6": custom_day0,
            "app_rules_text": "game.exe | | Chặn trong tuần học",
            "safe_search": "true",
            "blocked_categories": ["social", "gaming"],
            "blocked_domains_text": "example-social.test",
            "allowed_domains_text": "khanacademy.org",
            "always_allow_domains_text": "111.gov.vn\nedu.vn",
            "doh_blocklist_text": "dns.google",
        },
        headers=hx_headers,
    )
    assert r_pol_grid.status_code == 200
    assert "v3" in r_pol_grid.text
    agent_pol_v3 = client.get("/api/v1/policy", headers=bearer).json()["policy"]
    assert agent_pol_v3["schedule_7x48"][0] == custom_day0

    # 4. Child submits unblock_domain request -> Parent approves from Dashboard
    req_id = client.post(
        "/api/v1/requests",
        json={"type": "unblock_domain", "subject": "hocmai.vn", "message": "Em học bài ạ"},
        headers=bearer,
    ).json()["request_id"]

    r_dec = client.post(
        f"/dashboard/requests/{req_id}/decision?child_id=ch_01",
        data={"csrf_token": csrf, "decision": "approved", "parent_reply": "Mẹ đã mở nhé"},
        headers=hx_headers,
    )
    assert r_dec.status_code == 200
    assert "Đã đồng ý" in r_dec.text

    # 5. Ingest event -> view report partial -> wipe data from Dashboard
    client.post(
        "/api/v1/events",
        json={
            "idempotency_key": "dash-ev-1",
            "events": [
                {
                    "ts": format_utc(utcnow()),
                    "device_id": dev_id,
                    "child_id": "ch_01",
                    "type": "blocked_domain",
                    "subject": "example-social.test",
                    "duration_sec": 0,
                    "policy_id": "pol_01",
                }
            ],
        },
        headers=bearer,
    )
    r_rep = client.get("/dashboard/children/ch_01/report-partial?range=week")
    assert r_rep.status_code == 200
    assert "example-social.test" in r_rep.text
    assert "chart-bars" in r_rep.text
    assert "format=csv" in r_rep.text
    assert "format=pdf" in r_rep.text

    r_wipe = client.post(
        "/dashboard/children/ch_01/wipe-data",
        data={"csrf_token": csrf},
        headers=hx_headers,
    )
    assert r_wipe.status_code == 200
    assert "Đang chờ máy kết nối lại" in r_wipe.text
