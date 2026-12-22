"""Kiểm thử tích hợp Bước 1: Agent (kèm DnsProxy & WsClient) <-> FastAPI Server qua HTTPS/WSS thật."""

from __future__ import annotations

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

from agent.dns.packet import RCODE_NXDOMAIN, build_dns_query, extract_response_records
from agent.dns.proxy import DnsProxy
from agent.service.api_client import ApiClient
from agent.service.config import AgentConfig, load_config
from agent.service.lock_manager import LockManager
from agent.service.service import AgentRunner, _build_dns_proxy, get_device_fingerprint, get_os_version
from agent.service.storage import AgentStorage
from server.db import Base, create_db_engine, get_db
from server.main import create_app
from server.models import Child, DeviceCommand, Policy, User, build_default_policy_content, utcnow
from server.security import hash_password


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


def test_e2e_agent_with_dns_and_real_server_https_wss(tmp_path: Path) -> None:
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

    base_url = f"https://localhost:{port}/api/v1"
    agent_dir = tmp_path / "agent_data"
    agent_dir.mkdir()
    cfg = AgentConfig(
        data_dir=agent_dir,
        db_path=agent_dir / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
        pipe_name=rf"\\.\pipe\OGK_E2E_{uuid.uuid4().hex[:8]}",
        dns_port=0,
    )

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
        # 1. Parent đăng nhập & tạo mã ghép đôi
        ssl_ctx = ssl.create_default_context(cafile=str(cert_path))
        with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent_http:
            r_login = parent_http.post("/auth/login", json={"username": "parent1", "password": "Parent1@123"})
            assert r_login.status_code == 200
            csrf = r_login.json()["csrf_token"]
            headers = {"X-CSRF-Token": csrf}

            r_code = parent_http.post("/children/ch_01/enroll-codes", json={"consent_accepted": True}, headers=headers)
            assert r_code.status_code == 201
            enroll_code = r_code.json()["enroll_code"]

            # 2. Agent ghép đôi qua HTTPS + cert pinning -> heartbeat -> tải policy HMAC
            enrolled = api_client.enroll(
                enroll_code=enroll_code,
                device_fingerprint=get_device_fingerprint(),
                device_name="E2E-KID-PC",
                os_version=get_os_version(),
            )
            device_id = enrolled["device_id"]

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
        server.should_exit = True
        srv_thread.join(timeout=5.0)
        eng.dispose()
