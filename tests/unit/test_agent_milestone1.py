"""Kiểm thử Mốc 1: HTTPS + Cert Pinning, HMAC, Token Refresh/Revoke, IPC Named Pipe, Tray & Watchdog."""

from __future__ import annotations

import hashlib
import json
import ssl
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent.service.api_client import (
    ApiClient,
    CertificatePinningError,
    DeviceRevokedError,
    PolicyIntegrityError,
    compute_policy_hmac,
)
from agent.service.config import AgentConfig
from agent.service.ipc_server import IpcServer, send_pipe_request
from agent.service.service import AgentRunner
from agent.service.storage import AgentStorage
from agent.tray.tray_app import TrayApp, create_tray_icon_image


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
    sha256_hex = hashlib.sha256(der).hexdigest().lower()
    return cert_path, key_path, sha256_hex


class _MockServerState:
    def __init__(self) -> None:
        self.hmac_secret = "0123456789abcdef0123456789abcdef"
        self.access_token = "tok_access_1"
        self.refresh_token = "tok_refresh_1"
        self.expired_once = False
        self.revoked = False
        self.tamper_policy = False
        self.policy: dict[str, Any] = {
            "policy_id": "pol_01",
            "policy_version": 2,
            "child_id": "ch_01",
            "updated_by": "Phụ huynh A",
            "updated_at": "2026-11-24T08:00:00Z",
            "offline_max_days": 7,
            "quota": {
                "weekday_minutes": 90,
                "weekend_minutes": 120,
                "idle_timeout_sec": 300,
                "warn_minutes": [10, 5, 1],
                "grace_period_sec": 60,
            },
            "schedule_7x48": ["1" * 48] * 7,
            "apps": {"mode": "blocklist", "rules": []},
            "dns": {"safe_search": True, "always_allow_domains": ["111.gov.vn"]},
        }
        self.received_events: list[dict[str, Any]] = []
        self.received_requests: list[dict[str, Any]] = []
        self.calls: list[str] = []


@pytest.fixture()
def https_mock_server(tmp_path: Path):
    cert_path, key_path, cert_sha256 = _generate_self_signed_cert(tmp_path)
    state = _MockServerState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            if state.revoked:
                self._send_json(401, {"code": "device_revoked", "detail": "revoked"})
                return False
            auth = self.headers.get("Authorization", "")
            if state.expired_once and auth == "Bearer tok_access_1":
                self._send_json(401, {"code": "token_expired", "detail": "expired"})
                return False
            if auth != f"Bearer {state.access_token}":
                self._send_json(401, {"code": "token_invalid", "detail": "bad token"})
                return False
            return True

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            state.calls.append(f"POST {path}")
            body = self._read_json()

            if path == "/api/v1/enroll":
                if body.get("enroll_code") != "A1B2C3D4":
                    self._send_json(400, {"code": "enroll_code_expired"})
                    return
                self._send_json(
                    200,
                    {
                        "device_id": "dev_01",
                        "child_id": "ch_01",
                        "child_name": "Minh",
                        "access_token": state.access_token,
                        "refresh_token": state.refresh_token,
                        "hmac_secret": state.hmac_secret,
                        "server_time": "2026-11-24T08:00:00Z",
                    },
                )
                return

            if path == "/api/v1/auth/refresh":
                if state.revoked:
                    self._send_json(401, {"code": "device_revoked"})
                    return
                if body.get("refresh_token") != state.refresh_token:
                    self._send_json(401, {"code": "token_invalid"})
                    return
                state.access_token = "tok_access_2"
                state.refresh_token = "tok_refresh_2"
                state.expired_once = False
                self._send_json(
                    200,
                    {
                        "access_token": state.access_token,
                        "refresh_token": state.refresh_token,
                    },
                )
                return

            if not self._check_auth():
                return

            if path == "/api/v1/heartbeat":
                self._send_json(
                    200,
                    {
                        "server_time": "2026-11-24T08:01:00Z",
                        "latest_policy_version": state.policy["policy_version"],
                        "pending_commands": [],
                    },
                )
            elif path == "/api/v1/events":
                state.received_events.extend(body.get("events", []))
                self._send_json(
                    200,
                    {"accepted": len(body.get("events", [])), "deduplicated": False},
                )
            elif path == "/api/v1/requests":
                state.received_requests.append(body)
                self._send_json(201, {"request_id": "req_01", "status": "pending"})
            else:
                self._send_json(404, {"code": "not_found"})

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            state.calls.append(f"GET {path}")
            if not self._check_auth():
                return
            if path == "/api/v1/policy":
                sig = compute_policy_hmac(state.policy, state.hmac_secret)
                policy_payload = json.loads(json.dumps(state.policy))
                if state.tamper_policy:
                    # Sửa đúng 1 giá trị (giả lập chỉnh sửa trên đường truyền) để kiểm chứng HMAC.
                    policy_payload["quota"]["weekday_minutes"] = 999
                self._send_json(200, {"policy": policy_payload, "hmac_sha256": sig})
            else:
                self._send_json(404, {"code": "not_found"})

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        port = httpd.server_address[1]
        yield f"https://127.0.0.1:{port}/api/v1", cert_sha256, state
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_m1_https_enroll_policy_and_7_field_event(tmp_path: Path, https_mock_server):
    base_url, cert_sha256, state = https_mock_server
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
    )

    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        enrolled = client.enroll("A1B2C3D4", "fp-1", "KID-PC", "Windows 11")
        assert enrolled["device_id"] == "dev_01"

        policy = client.fetch_policy()
        assert policy["policy_version"] == 2
        assert store.get_policy()["policy_version"] == 2

        store.enqueue_event(
            {
                "ts": "2026-11-24T08:02:00Z",
                "device_id": "dev_01",
                "child_id": "ch_01",
                "type": "blocked_app",
                "subject": "game.exe",
                "duration_sec": 0,
                "policy_id": "pol_01",
            }
        )
        res = client.send_events()
        assert res == {"accepted": 1, "deduplicated": False}
        assert store.count_events() == 0
        assert len(state.received_events) == 1
        assert set(state.received_events[0].keys()) == {
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        }


def test_m1_rejects_wrong_cert_pin(tmp_path: Path, https_mock_server):
    base_url, _real_sha, state = https_mock_server
    wrong_sha = "0" * 64
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=base_url,
        cert_sha256=wrong_sha,
    )

    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        with pytest.raises(CertificatePinningError):
            client.enroll("A1B2C3D4", "fp-1", "KID-PC", "Windows 11")

    # Bảo đảm không gửi byte HTTP nào tới server khi sai cert.
    assert state.calls == []


def test_m1_rejects_tampered_policy_hmac(tmp_path: Path, https_mock_server):
    base_url, cert_sha256, state = https_mock_server
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
    )

    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        client.enroll("A1B2C3D4", "fp-1", "KID-PC", "Windows 11")
        valid = client.fetch_policy()
        assert valid["quota"]["weekday_minutes"] == 90

        state.policy["policy_version"] = 3
        state.tamper_policy = True
        with pytest.raises(PolicyIntegrityError):
            client.fetch_policy()

        # Vẫn giữ chính sách hợp lệ trước đó.
        assert store.get_policy()["policy_version"] == 2
        assert store.get_policy()["policy"]["quota"]["weekday_minutes"] == 90


def test_m1_token_refresh_and_device_revoked(tmp_path: Path, https_mock_server):
    base_url, cert_sha256, state = https_mock_server
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
    )

    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        client.enroll("A1B2C3D4", "fp-1", "KID-PC", "Windows 11")

        # 401 token_expired -> tự refresh 1 lần và hoàn tất heartbeat.
        state.expired_once = True
        hb = client.heartbeat(policy_version=0, quota_used_sec=10)
        assert hb["latest_policy_version"] == 2
        assert store.get_device_state()["access_token"] == "tok_access_2"

        # 401 device_revoked -> xóa token cục bộ, đánh dấu revoked.
        state.revoked = True
        with pytest.raises(DeviceRevokedError):
            client.heartbeat(policy_version=2, quota_used_sec=20)
        revoked_state = store.get_device_state()
        assert revoked_state["revoked"] is True
        assert revoked_state["access_token"] == ""
        assert revoked_state["refresh_token"] == ""


def test_m1_named_pipe_ipc_and_tray_alive(tmp_path: Path):
    pipe_name = rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}"
    alive_hits = 0

    def _on_alive() -> None:
        nonlocal alive_hits
        alive_hits += 1

    server = IpcServer(
        pipe_name=pipe_name,
        on_tray_alive=_on_alive,
        status_provider=lambda: {"enrolled": True, "agent_state": "active"},
    )
    server.start()
    try:
        server.push_notification(
            {"op": "quota_warning", "minutes_left": 5, "grace_sec": 60}
        )
        tray = TrayApp(pipe_name=pipe_name)
        resp = tray.send_alive_once()
        assert resp is not None
        assert resp["ok"] is True
        assert alive_hits == 1
        assert resp["notifications"][0]["minutes_left"] == 5

        status = tray.get_status()
        assert status is not None
        assert status["enrolled"] is True
        assert create_tray_icon_image(32).size == (32, 32)
    finally:
        server.stop()


def test_m1_service_stops_when_tray_missing(tmp_path: Path):
    pipe_name = rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}"
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="a" * 64,
        pipe_name=pipe_name,
        tray_alive_timeout_sec=1,
    )
    runner = AgentRunner(
        cfg,
        require_tray=True,
        tray_timeout_sec=0.25,
        tick_interval_sec=0.05,
    )
    reason = runner.run_forever()
    assert reason == "tray_timeout"


def test_m1_service_stays_alive_with_tray_and_syncs(tmp_path: Path, https_mock_server):
    base_url, cert_sha256, _state = https_mock_server
    pipe_name = rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}"
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=base_url,
        cert_sha256=cert_sha256,
        pipe_name=pipe_name,
        heartbeat_interval_sec=60,
        tray_alive_timeout_sec=1,
    )
    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        client.enroll("A1B2C3D4", "fp-1", "KID-PC", "Windows 11")
        store.enqueue_event(
            {
                "ts": "2026-11-24T08:03:00Z",
                "device_id": "dev_01",
                "child_id": "ch_01",
                "type": "app_start",
                "subject": "notepad.exe",
                "duration_sec": 0,
                "policy_id": "pol_01",
            }
        )
        runner = AgentRunner(
            cfg,
            storage=store,
            api_client=client,
            require_tray=True,
            tray_timeout_sec=0.5,
            tick_interval_sec=0.05,
        )
        t = threading.Thread(target=runner.run_forever, daemon=True)
        t.start()
        try:
            time.sleep(0.15)
            resp = send_pipe_request({"op": "tray_alive"}, pipe_name=pipe_name)
            assert resp["ok"] is True
            # Đợi 1 nhịp sync (tức thì lúc khởi động) hoàn tất.
            deadline = time.monotonic() + 2.0
            while store.count_events() > 0 and time.monotonic() < deadline:
                send_pipe_request({"op": "tray_alive"}, pipe_name=pipe_name)
                time.sleep(0.1)
            assert store.count_events() == 0
            assert store.get_policy()["policy_version"] == 2
        finally:
            runner.stop()
            t.join(timeout=2.0)
