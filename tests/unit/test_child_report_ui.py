"""Kiểm thử cổng minh bạch cho trẻ '/child/report' (NT1, NT2, NT3, NT5, F3-F5) — Người 3."""

from __future__ import annotations

import json
import re
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from server.audit import record_audit
from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import (
    Child,
    ChildRequest,
    Device,
    DeviceCommand,
    EventRecord,
    Policy,
    User,
    build_default_policy_content,
    utcnow,
)
from server.rate_limit import login_ip_limiter
from server.security import hash_password


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "child_portal_test.db"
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

        pol1_content = build_default_policy_content("6-11")
        pol2_content = build_default_policy_content("12-15")
        db.add_all(
            [
                Policy(
                    policy_id="pol_01",
                    child_id="ch_01",
                    policy_version=2,
                    updated_by="parent1",
                    updated_at=now,
                    content_json=json.dumps(pol1_content, ensure_ascii=False),
                ),
                Policy(
                    policy_id="pol_02",
                    child_id="ch_02",
                    policy_version=1,
                    updated_by="parent2",
                    updated_at=now,
                    content_json=json.dumps(pol2_content, ensure_ascii=False),
                ),
                Device(
                    id="dev_01",
                    child_id="ch_01",
                    device_fingerprint="fp_01",
                    device_name="DESKTOP-AN",
                    os_version="Windows 11",
                    refresh_token_hash="hash_01",
                    hmac_secret_enc="sec1",
                ),
                Device(
                    id="dev_02",
                    child_id="ch_02",
                    device_fingerprint="fp_02",
                    device_name="DESKTOP-BINH",
                    os_version="Windows 11",
                    refresh_token_hash="hash_02",
                    hmac_secret_enc="sec2",
                ),
            ]
        )
        db.flush()

        # Sự kiện của Bé An (ch_01) và Bé Bình (ch_02) để đối chiếu số liệu & chống IDOR
        db.add_all(
            [
                EventRecord(
                    ts=now,
                    device_id="dev_01",
                    child_id="ch_01",
                    event_type="app_stop",
                    subject="code.exe",
                    duration_sec=1800,
                    policy_id="pol_01",
                ),
                EventRecord(
                    ts=now,
                    device_id="dev_01",
                    child_id="ch_01",
                    event_type="domain_query",
                    subject="khanacademy.org",
                    duration_sec=0,
                    policy_id="pol_01",
                ),
                EventRecord(
                    ts=now,
                    device_id="dev_01",
                    child_id="ch_01",
                    event_type="blocked_domain",
                    subject="example-social.test",
                    duration_sec=0,
                    policy_id="pol_01",
                ),
                EventRecord(
                    ts=now,
                    device_id="dev_02",
                    child_id="ch_02",
                    event_type="app_stop",
                    subject="secret_binh_app.exe",
                    duration_sec=2400,
                    policy_id="pol_02",
                ),
            ]
        )

        db.add(
            ChildRequest(
                request_id="req_01",
                child_id="ch_01",
                device_id="dev_01",
                request_type="extra_time",
                subject="15",
                message="Em cần thêm 15 phút để nộp bài tập",
                status="approved",
                parent_reply="Mẹ đồng ý thêm 15 phút nhé",
                resolved_by="parent1",
                resolved_at=now,
            )
        )

        record_audit(
            db,
            action="policy_updated",
            actor_user_id="usr_parent1",
            actor_username="parent1",
            actor_role="parent",
            child_id="ch_01",
            ip_address="127.0.0.1",
            old_value={"quota": {"weekday_minutes": 60}},
            new_value={"policy_version": 2, "quota": {"weekday_minutes": 90}, "dns": {"safe_search": True}},
        )
        record_audit(
            db,
            action="command_issued",
            actor_user_id="usr_parent1",
            actor_username="parent1",
            actor_role="parent",
            child_id="ch_01",
            ip_address="127.0.0.1",
            new_value={"command_id": "cmd_01", "device_id": "dev_01", "type": "add_time", "payload": {"minutes": 15}},
        )
        record_audit(
            db,
            action="data_wiped",
            actor_user_id="usr_parent1",
            actor_username="parent1",
            actor_role="parent",
            child_id="ch_01",
            ip_address="127.0.0.1",
            new_value={"data_wiped_at": "2026-12-25T10:00:00Z"},
        )
        db.commit()
        yield db
    finally:
        db.close()
        eng.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    login_ip_limiter.reset()
    app = create_app()

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as c:
            yield c
    finally:
        login_ip_limiter.reset()


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m is not None, "CSRF meta tag missing"
    return m.group(1)


def test_child_portal_auth_role_isolation_and_anti_idor(client: TestClient):
    # Chưa đăng nhập -> redirect về /child/login
    r_unauth = client.get("/child/report", follow_redirects=False)
    assert r_unauth.status_code == 303
    assert r_unauth.headers["location"] == "/child/login"

    # HTMX chưa đăng nhập -> 401 + HX-Redirect
    r_htmx = client.get("/child/report-partial", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r_htmx.status_code == 401
    assert r_htmx.headers["HX-Redirect"] == "/child/login"

    # Tài khoản phụ huynh bị từ chối ở /child/login
    r_parent_try = client.post(
        "/child/login",
        data={"username": "parent1", "password": "Parent1@123"},
        follow_redirects=False,
    )
    assert r_parent_try.status_code == 403

    # Đăng nhập child1 thành công -> thấy đúng trang của Bé An
    r_login = client.post(
        "/child/login",
        data={"username": "child1", "password": "Child1@123"},
        follow_redirects=True,
    )
    assert r_login.status_code == 200
    html = r_login.text
    assert "Hôm nay em đã dùng gì?" in html
    assert "Bé An" in html
    # NT1 & NT2: giải thích minh bạch bằng ngôn ngữ học sinh
    assert "Ứng dụng này ghi nhận gì về em?" in html
    assert "KHÔNG" in html and "chụp ảnh màn hình" in html
    # Dữ liệu hoạt động, yêu cầu và audit log của Bé An
    assert "code.exe" in html
    assert "30.0p" in html
    assert "example-social.test" in html
    assert "khanacademy.org" in html
    assert "Mẹ đồng ý thêm 15 phút nhé" in html
    assert "60p → 90p" in html
    assert "Gửi lệnh điều khiển máy" in html
    assert "Cộng thêm 15 phút sử dụng" in html
    assert "Xóa dữ liệu hoạt động" in html
    assert "command_issued" not in html
    assert "data_wiped" not in html
    assert "Biểu đồ thời lượng em dùng theo giờ hôm nay" in html
    # Không bao giờ rò rỉ dữ liệu của Bé Bình (ch_02)
    assert "Bé Bình" not in html
    assert "secret_binh_app.exe" not in html

    # Anti-IDOR: cố truyền ?child_id=ch_02 -> 403
    assert client.get("/child/report?child_id=ch_02").status_code == 403
    assert client.get("/child/report-partial?child_id=ch_02").status_code == 403

    # Chuyển kỳ báo cáo 7 ngày qua bằng HTMX partial
    r_week = client.get("/child/report-partial?range=week")
    assert r_week.status_code == 200
    assert "7 ngày qua" in r_week.text
    assert "Biểu đồ thời lượng em dùng theo ngày trong tuần" in r_week.text
    assert "code.exe" in r_week.text

    # Trang minh bạch chi tiết (/child/privacy - Stitch Screen 7)
    r_priv = client.get("/child/privacy")
    assert r_priv.status_code == 200
    assert "Ứng dụng này ghi nhận gì về em?" in r_priv.text
    assert "Có ghi nhận" in r_priv.text
    assert "KHÔNG bao giờ ghi nhận" in r_priv.text
    assert "Quay lại trang của em" in r_priv.text

    # Gửi yêu cầu từ Modal 8a/8b qua POST /child/requests (chuẩn hóa SLD + CSRF)
    csrf = _extract_csrf(html)
    r_bad_csrf = client.post(
        "/child/requests",
        data={"csrf_token": "wrong", "req_type": "extra_time", "subject": "15", "message": "test"},
    )
    assert r_bad_csrf.status_code == 403

    r_req_time = client.post(
        "/child/requests",
        data={"csrf_token": csrf, "req_type": "extra_time", "subject": "30", "message": "Con làm nốt bài"},
        headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
    )
    assert r_req_time.status_code == 200
    assert "Đã gửi yêu cầu tới bố/mẹ thành công" in r_req_time.text
    assert "+30 phút" in r_req_time.text

    r_req_dom = client.post(
        "/child/requests",
        data={
            "csrf_token": csrf,
            "req_type": "unblock_domain",
            "subject": "https://sub.khoahoc.edu.vn/bai-tap?id=9",
            "message": "Trang học tập ạ",
        },
        headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
    )
    assert r_req_dom.status_code == 200
    assert "khoahoc.edu.vn" in r_req_dom.text
    assert "bai-tap" not in r_req_dom.text

    # Tên miền sai trả 400 + alert lỗi để modal giữ mở hiển thị phản hồi
    r_req_bad_dom = client.post(
        "/child/requests",
        data={
            "csrf_token": csrf,
            "req_type": "unblock_domain",
            "subject": "khong hop le!",
            "message": "test",
        },
        headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
    )
    assert r_req_bad_dom.status_code == 400
    assert "alert danger" in r_req_bad_dom.text


def test_child_report_matches_parent_report_numbers_exactly(db_session: Session):
    app = create_app()

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as c_parent, TestClient(app) as c_child:
        # Parent đăng nhập và gọi API báo cáo chung
        assert c_parent.post("/api/v1/auth/login", json={"username": "parent1", "password": "Parent1@123"}).status_code == 200
        parent_data = c_parent.get("/api/v1/reports/children/ch_01?range=day").json()

        # Child đăng nhập cổng trẻ và gọi cùng API báo cáo chung + xem trang HTML
        assert c_child.post("/child/login", data={"username": "child1", "password": "Child1@123"}, follow_redirects=False).status_code == 303
        child_api_data = c_child.get("/api/v1/reports/children/ch_01?range=day").json()
        child_html = c_child.get("/child/report?range=day").text

        assert child_api_data == parent_data
        assert f"{parent_data['total_active_minutes']}p" in child_html
        assert f"{parent_data['quota_minutes']} phút" in child_html


def test_child_logout_csrf_and_bruteforce_lockout(client: TestClient):
    r_login = client.post(
        "/child/login",
        data={"username": "child1", "password": "Child1@123"},
        follow_redirects=True,
    )
    assert r_login.status_code == 200
    csrf = _extract_csrf(r_login.text)

    # Logout thiếu CSRF -> 403
    assert client.post("/child/logout", data={"csrf_token": "wrong"}).status_code == 403

    # Logout đúng CSRF -> hủy phiên trong DB, truy cập lại bị đẩy về /child/login
    r_out = client.post("/child/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_out.status_code == 303
    assert r_out.headers["location"] == "/child/login"
    assert client.get("/child/report", follow_redirects=False).status_code == 303

    # Brute-force: sai mật khẩu 5 lần -> lần 6 trả 429 khóa tạm thời + Retry-After
    for _ in range(5):
        r_bad = client.post("/child/login", data={"username": "child2", "password": "WrongPassword!"})
        assert r_bad.status_code == 401
    r_locked = client.post("/child/login", data={"username": "child2", "password": "Child2@123"})
    assert r_locked.status_code == 429
    assert "Retry-After" in r_locked.headers

    # IP rate limit: thêm 5 lần sai với tài khoản khác (tổng 10 lần sai/IP) -> chặn toàn IP
    for i in range(5):
        r_other = client.post("/child/login", data={"username": f"unknown_{i}", "password": "WrongPassword!"})
        assert r_other.status_code == 401
    r_ip_blocked = client.post("/child/login", data={"username": "child1", "password": "Child1@123"})
    assert r_ip_blocked.status_code == 429
    assert "Retry-After" in r_ip_blocked.headers


def test_child_report_quota_includes_applied_add_time_commands(client: TestClient, db_session: Session):
    assert client.post("/child/login", data={"username": "child1", "password": "Child1@123"}, follow_redirects=False).status_code == 303
    base_quota = client.get("/api/v1/reports/children/ch_01?range=day").json()["quota_minutes"]

    now = utcnow()
    db_session.add_all(
        [
            DeviceCommand(
                command_id="cmd_applied_15",
                device_id="dev_01",
                child_id="ch_01",
                command_type="add_time",
                payload_json=json.dumps({"minutes": 15}),
                issued_by="parent1",
                issued_at=now,
                ack_status="applied",
                acked_at=now,
            ),
            DeviceCommand(
                command_id="cmd_pending_30",
                device_id="dev_01",
                child_id="ch_01",
                command_type="add_time",
                payload_json=json.dumps({"minutes": 30}),
                issued_by="parent1",
                issued_at=now,
            ),
        ]
    )
    db_session.commit()

    updated = client.get("/api/v1/reports/children/ch_01?range=day").json()["quota_minutes"]
    assert updated == base_quota + 15
    html = client.get("/child/report?range=day").text
    assert f"{updated}" in html
