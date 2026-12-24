"""Kiểm thử tích hợp Bước 1: Agent (kèm DnsProxy & WsClient) <-> FastAPI Server qua HTTPS/WSS thật."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import timedelta
import hashlib
import json
import socket
import ssl
import subprocess
import threading
import time
import uuid
from pathlib import Path

import httpx
import pytest
import uvicorn
from sqlalchemy.orm import sessionmaker

from agent.dns.packet import RCODE_NOERROR, RCODE_NXDOMAIN, build_dns_query, extract_response_records
from agent.dns.proxy import DnsProxy
from agent.service.api_client import ApiClient
from agent.service.config import AgentConfig, load_config
from agent.service.ipc_server import send_pipe_request
from agent.service.lock_manager import LockManager
from agent.service.service import AgentRunner, _build_dns_proxy, get_device_fingerprint, get_os_version
from agent.service.storage import AgentStorage
from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import Child, DeviceCommand, Policy, User, build_default_policy_content, format_utc, utcnow
from server.security import hash_password
from server.ws_manager import ws_manager


def _generate_self_signed_cert(tmp_path: Path) -> tuple[Path, Path, str]:
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))
    return cert_path, key_path, hashlib.sha256(der).hexdigest().lower()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate, timeout_sec: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("Quá thời gian chờ điều kiện tích hợp")


def _send_udp_dns(host: str, port: int, domain: str) -> int:
    pkt = build_dns_query(domain, tx_id=0x1234)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(pkt, (host, port))
        resp, _ = sock.recvfrom(4096)
    rcode, _records = extract_response_records(resp)
    return rcode


def test_config_and_build_dns_proxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_DNS_ENABLED", "true")
    monkeypatch.setenv("OGK_DNS_HOST", "127.0.0.1")
    monkeypatch.setenv("OGK_DNS_PORT", "5353")
    cfg = load_config(data_dir=tmp_path)
    assert cfg.dns_enabled is True
    assert cfg.dns_host == "127.0.0.1"
    assert cfg.dns_port == 5353

    proxy = _build_dns_proxy(cfg)
    assert isinstance(proxy, DnsProxy)
    assert proxy.host == "127.0.0.1"
    assert proxy.port == 5353

    monkeypatch.setenv("OGK_DNS_ENABLED", "false")
    cfg_off = load_config(data_dir=tmp_path)
    assert _build_dns_proxy(cfg_off) is None


@contextmanager
def _running_e2e_server(tmp_path: Path):
    """Khởi chạy FastAPI HTTPS/WSS server thật với SQLite cô lập cho test E2E."""
    cert_path, key_path, cert_sha256 = _generate_self_signed_cert(tmp_path)
    db_file = tmp_path / "server_e2e.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as db:
        db.add(User(id="usr_p1", username="parent1", password_hash=hash_password("Parent1@123"), role="parent"))
        db.flush()
        db.add(Child(id="ch_01", parent_id="usr_p1", name="Minh", age_group="6-11"))
        db.flush()
        db.add(
            Policy(
                policy_id="pol_01",
                child_id="ch_01",
                policy_version=1,
                updated_by="parent1",
                updated_at=utcnow(),
                content_json=json.dumps(build_default_policy_content("6-11"), ensure_ascii=False),
            )
        )
        db.commit()

    app = create_app()

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    port = _free_port()
    uv_cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        log_level="warning",
    )
    server = uvicorn.Server(uv_cfg)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    _wait_until(lambda: server.started)
    try:
        yield f"https://localhost:{port}/api/v1", cert_path, cert_sha256, SessionLocal
    finally:
        server.should_exit = True
        srv_thread.join(timeout=5.0)
        eng.dispose()


def _make_agent_config(tmp_path: Path, base_url: str, cert_sha256: str) -> AgentConfig:
    agent_dir = tmp_path / "agent_data"
    agent_dir.mkdir(exist_ok=True)
    return AgentConfig(
        data_dir=agent_dir,
        db_path=agent_dir / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
        pipe_name=rf"\\.\pipe\OGK_E2E_{uuid.uuid4().hex[:8]}",
        dns_port=0,
    )


def _parent_login_and_enroll(
    parent_http: httpx.Client,
    api_client: ApiClient,
    device_name: str = "E2E-KID-PC",
) -> tuple[dict[str, str], str]:
    r_login = parent_http.post("/auth/login", json={"username": "parent1", "password": "Parent1@123"})
    assert r_login.status_code == 200
    headers = {"X-CSRF-Token": r_login.json()["csrf_token"]}
    r_code = parent_http.post("/children/ch_01/enroll-codes", json={"consent_accepted": True}, headers=headers)
    assert r_code.status_code == 201
    enrolled = api_client.enroll(
        enroll_code=r_code.json()["enroll_code"],
        device_fingerprint=get_device_fingerprint(),
        device_name=device_name,
        os_version=get_os_version(),
    )
    return headers, enrolled["device_id"]


def test_e2e_agent_with_dns_and_real_server_https_wss(tmp_path: Path) -> None:
    with _running_e2e_server(tmp_path) as (base_url, cert_path, cert_sha256, SessionLocal):
        cfg = _make_agent_config(tmp_path, base_url, cert_sha256)
        dns_proxy = DnsProxy(host="127.0.0.1", port=0, upstream_resolver=lambda q: q)
        lock_calls: list[str] = []
        storage = AgentStorage(cfg.db_path)
        api_client = ApiClient(cfg, storage)
        lock_mgr = LockManager(storage, lambda _n: None, lock_fn=lambda: lock_calls.append("locked") or True)
        runner = AgentRunner(
            cfg,
            storage=storage,
            api_client=api_client,
            require_tray=False,
            lock_manager=lock_mgr,
            dns_proxy=dns_proxy,
            enable_ws=True,
        )

        try:
            # 1-2. Parent đăng nhập, tạo mã -> Agent ghép đôi HTTPS + cert pinning -> heartbeat -> tải policy HMAC
            ssl_ctx = ssl.create_default_context(cafile=str(cert_path))
            with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent_http:
                headers, device_id = _parent_login_and_enroll(parent_http, api_client)

                runner.start()
                runner.sync_once()
                cached = storage.get_policy()
                assert cached is not None
                assert cached["policy_version"] == 1
                assert runner.ws_client is not None
                _wait_until(lambda: runner.ws_client.connected.is_set())

                # 3. Parent cập nhật policy -> WSS đẩy policy_updated -> DnsProxy chặn domain mới
                new_policy = build_default_policy_content("6-11")
                new_policy["dns"]["blocked_domains"] = ["example-social.test"]
                r_put = parent_http.put("/children/ch_01/policy", json=new_policy, headers=headers)
                assert r_put.status_code == 200
                assert r_put.json()["ws_notified_devices"] == 1

                _wait_until(lambda: (storage.get_policy() or {}).get("policy_version") == 2)
                assert dns_proxy.bound_address is not None
                dns_host, dns_port = dns_proxy.bound_address
                assert _send_udp_dns(dns_host, dns_port, "sub.example-social.test") == RCODE_NXDOMAIN
                batch = storage.peek_event_batch(10)
                assert batch is not None
                assert any(e["type"] == "blocked_domain" and e["subject"] == "example-social.test" for e in batch[1])

                # 4. Parent gửi lệnh khẩn qua WSS: add_time, lock_now, wipe_cache -> Agent thực thi & ack
                for cmd_body in (
                    {"type": "add_time", "payload": {"minutes": 15}},
                    {"type": "lock_now", "payload": {}},
                    {"type": "wipe_cache", "payload": {}},
                ):
                    r_cmd = parent_http.post(f"/devices/{device_id}/commands", json=cmd_body, headers=headers)
                    assert r_cmd.status_code == 201
                    assert r_cmd.json()["delivered_via_ws"] is True

                def _all_acked() -> bool:
                    with SessionLocal() as db:
                        cmds = db.query(DeviceCommand).filter(DeviceCommand.device_id == device_id).all()
                        return len(cmds) == 3 and all(c.ack_status == "applied" for c in cmds)

                _wait_until(_all_acked)
                assert lock_calls == ["locked"]
                assert storage.count_events() == 0
        finally:
            runner.close()
            api_client.close()
            storage.close()


def test_e2e_offline_events_child_requests_and_offline_data_wipe(tmp_path: Path) -> None:
    """Kiểm thử 3 kịch bản E2E còn lại: gửi bù sự kiện + idempotency, duyệt yêu cầu trẻ, và xóa dữ liệu khi offline."""
    with _running_e2e_server(tmp_path) as (base_url, cert_path, cert_sha256, SessionLocal):
        cfg = _make_agent_config(tmp_path, base_url, cert_sha256)
        dns_proxy = DnsProxy(host="127.0.0.1", port=0, upstream_resolver=lambda q: q)
        storage = AgentStorage(cfg.db_path)
        api_client = ApiClient(cfg, storage)
        runner = AgentRunner(
            cfg,
            storage=storage,
            api_client=api_client,
            require_tray=False,
            lock_manager=LockManager(storage, lambda _n: None, lock_fn=lambda: True),
            dns_proxy=dns_proxy,
            enable_ws=True,
        )

        try:
            ssl_ctx = ssl.create_default_context(cafile=str(cert_path))
            with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent_http:
                headers, device_id = _parent_login_and_enroll(parent_http, api_client, device_name="E2E-KID-2")

                # Kịch bản A: Đệm sự kiện ngoại tuyến -> đồng bộ bù -> chống trùng idempotency -> hiện trên báo cáo
                now_iso = format_utc(utcnow())
                assert now_iso is not None
                storage.enqueue_event(
                    {
                        "ts": now_iso,
                        "device_id": device_id,
                        "child_id": "ch_01",
                        "type": "app_stop",
                        "subject": "scratch.exe",
                        "duration_sec": 180,
                        "policy_id": "pol_01",
                    }
                )
                storage.enqueue_event(
                    {
                        "ts": now_iso,
                        "device_id": device_id,
                        "child_id": "ch_01",
                        "type": "blocked_domain",
                        "subject": "example-social.test",
                        "duration_sec": 0,
                        "policy_id": "pol_01",
                    }
                )
                peeked = storage.peek_event_batch(10)
                assert peeked is not None
                dup_key, dup_events = peeked

                runner.sync_once()
                assert storage.count_events() == 0

                dup_resp = api_client._request(
                    "POST",
                    "/events",
                    json_body={"idempotency_key": dup_key, "events": dup_events},
                )
                assert dup_resp == {"accepted": 0, "deduplicated": True}

                r_rep = parent_http.get("/reports/children/ch_01", params={"range": "day"})
                assert r_rep.status_code == 200
                rep = r_rep.json()
                assert rep["total_active_sec"] == 180
                assert rep["blocked_counts"]["domain"] == 1
                assert rep["top_apps"][0]["app_name"] == "scratch.exe"

                # Kịch bản B: Trẻ gửi 2 yêu cầu qua Named Pipe -> Phụ huynh duyệt -> Tray nhận WS request_resolved + mở khóa domain
                runner.start()
                assert runner.ws_client is not None
                _wait_until(lambda: runner.ws_client.connected.is_set())

                blocked_policy = build_default_policy_content("6-11")
                blocked_policy["dns"]["blocked_domains"] = ["blocked-study.test"]
                assert parent_http.put("/children/ch_01/policy", json=blocked_policy, headers=headers).status_code == 200
                _wait_until(lambda: (storage.get_policy() or {}).get("policy_version") == 2)
                assert dns_proxy.bound_address is not None
                dns_host, dns_port = dns_proxy.bound_address
                assert _send_udp_dns(dns_host, dns_port, "blocked-study.test") == RCODE_NXDOMAIN

                req_time = send_pipe_request(
                    {"op": "submit_request", "type": "extra_time", "subject": "15", "message": "Em xin làm nốt bài"},
                    pipe_name=cfg.pipe_name,
                )
                assert req_time["ok"] is True
                req_time_id = req_time["request_id"]

                req_dom = send_pipe_request(
                    {"op": "submit_request", "type": "unblock_domain", "subject": "blocked-study.test", "message": "Trang học bị chặn nhầm"},
                    pipe_name=cfg.pipe_name,
                )
                assert req_dom["ok"] is True
                req_dom_id = req_dom["request_id"]

                r_dec1 = parent_http.post(
                    f"/requests/{req_time_id}/decision",
                    json={"decision": "approved", "grant_minutes": 15, "parent_reply": "Đồng ý cộng 15 phút"},
                    headers=headers,
                )
                assert r_dec1.status_code == 200

                collected_notifs: list[dict] = []

                def _has_resolved_and_add_time_acked() -> bool:
                    alive = send_pipe_request({"op": "tray_alive"}, pipe_name=cfg.pipe_name)
                    collected_notifs.extend(alive.get("notifications") or [])
                    has_notif = any(
                        n.get("op") == "request_resolved"
                        and n.get("request_id") == req_time_id
                        and n.get("status") == "approved"
                        for n in collected_notifs
                    )
                    with SessionLocal() as db:
                        cmds = db.query(DeviceCommand).filter(DeviceCommand.device_id == device_id, DeviceCommand.command_type == "add_time").all()
                        cmd_acked = len(cmds) == 1 and cmds[0].ack_status == "applied"
                    return has_notif and cmd_acked

                _wait_until(_has_resolved_and_add_time_acked)

                r_dec2 = parent_http.post(
                    f"/requests/{req_dom_id}/decision",
                    json={"decision": "approved", "unblock_domain": True, "parent_reply": "Đã mở trang học tập"},
                    headers=headers,
                )
                assert r_dec2.status_code == 200
                _wait_until(lambda: (storage.get_policy() or {}).get("policy_version") == 3)
                assert _send_udp_dns(dns_host, dns_port, "blocked-study.test") == RCODE_NOERROR

                # Kịch bản C: Xóa dữ liệu khi Agent offline -> chống hồi sinh sự kiện cũ -> xác nhận wipe_cache khi online lại
                runner.close()
                _wait_until(lambda: not ws_manager.is_connected(device_id))

                stale_ts = format_utc(utcnow() - timedelta(seconds=5))
                assert stale_ts is not None
                storage.enqueue_event(
                    {
                        "ts": stale_ts,
                        "device_id": device_id,
                        "child_id": "ch_01",
                        "type": "app_stop",
                        "subject": "old_offline.exe",
                        "duration_sec": 300,
                        "policy_id": "pol_01",
                    }
                )
                assert storage.count_events() >= 1

                r_wipe = parent_http.delete("/children/ch_01/data", headers=headers)
                assert r_wipe.status_code == 200
                wipe_body = r_wipe.json()
                assert wipe_body["deleted_events"] >= 1
                assert wipe_body["wipe_commands"][0]["delivered_via_ws"] is False

                r_status_pending = parent_http.get("/children/ch_01/data-deletion-status", headers=headers)
                assert r_status_pending.status_code == 200
                assert r_status_pending.json()["devices"][0]["status"] == "pending"

                # Kiểm tra chống hồi sinh phía server nếu lô cũ có ts <= data_wiped_at cố gửi lại
                stale_resp = api_client._request(
                    "POST",
                    "/events",
                    json_body={
                        "idempotency_key": f"stale-{uuid.uuid4().hex}",
                        "events": [
                            {
                                "ts": stale_ts,
                                "device_id": device_id,
                                "child_id": "ch_01",
                                "type": "app_stop",
                                "subject": "old_offline.exe",
                                "duration_sec": 300,
                                "policy_id": "pol_01",
                            }
                        ],
                    },
                )
                assert stale_resp == {"accepted": 0, "deduplicated": False}

                # Agent kết nối lại qua heartbeat -> nhận wipe_cache, xóa hàng đợi cục bộ trước khi gửi bù và ack
                runner_reconnect = AgentRunner(
                    cfg,
                    storage=storage,
                    api_client=api_client,
                    require_tray=False,
                    enable_ws=False,
                )
                try:
                    runner_reconnect.sync_once()
                finally:
                    runner_reconnect.close()

                assert storage.count_events() == 0
                r_status_done = parent_http.get("/children/ch_01/data-deletion-status", headers=headers)
                assert r_status_done.status_code == 200
                assert r_status_done.json()["devices"][0]["status"] == "confirmed"

                r_rep_after = parent_http.get("/reports/children/ch_01", params={"range": "day"})
                assert r_rep_after.status_code == 200
                assert r_rep_after.json()["total_active_sec"] == 0
                assert r_rep_after.json()["blocked_counts"]["domain"] == 0
        finally:
            runner.close()
            api_client.close()
            storage.close()
