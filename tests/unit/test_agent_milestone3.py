"""Kiểm thử Mốc 3 (Pha 1): WebSocket WSS + cert pinning, lệnh khẩn chống trùng, wipe_cache và DNS hook."""

from __future__ import annotations

import hashlib
import json
import ssl
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from websockets.sync.server import serve as ws_serve

from agent.service.api_client import (
    ApiClient,
    CertificatePinningError,
    compute_policy_hmac,
)
from agent.service.app_blocker import AppBlocker
from agent.service.config import EVENT_FIELDS, AgentConfig
from agent.service.lock_manager import LockManager
from agent.service.service import AgentRunner
from agent.service.storage import AgentStorage
from agent.service.time_tracker import TimeTracker
from agent.service.ws_client import WsClient, build_ws_url, open_pinned_tls_socket


def _generate_self_signed_cert(tmp_path: Path) -> tuple[Path, Path, str]:
    cert_path = tmp_path / "ws_server.crt"
    key_path = tmp_path / "ws_server.key"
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


class _FakeDnsProxy:
    def __init__(self) -> None:
        self.started = False
        self.stopped = False
        self.on_event = None
        self.updates: list[tuple[dict[str, Any], str, str]] = []

    def start(self, on_event: Any) -> None:
        self.started = True
        self.on_event = on_event

    def stop(self) -> None:
        self.stopped = True

    def update_policy(
        self, dns_policy: dict[str, Any], policy_id: str, updated_by: str
    ) -> None:
        self.updates.append((dns_policy, policy_id, updated_by))


def _make_policy(version: int = 1, *, blocked_domains: list[str] | None = None) -> dict[str, Any]:
    return {
        "policy_id": f"pol_v{version}",
        "policy_version": version,
        "child_id": "ch_01",
        "updated_by": "Phụ huynh A",
        "updated_at": "2026-12-15T08:00:00Z",
        "offline_max_days": 7,
        "quota": {
            "weekday_minutes": 10,
            "weekend_minutes": 10,
            "idle_timeout_sec": 300,
            "warn_minutes": [10, 5, 1],
            "grace_period_sec": 60,
        },
        "schedule_7x48": ["1" * 48] * 7,
        "apps": {"mode": "blocklist", "rules": []},
        "dns": {
            "safe_search": True,
            "always_allow_domains": ["111.gov.vn"],
            "allowed_domains": [],
            "blocked_domains": blocked_domains or ["example-social.test"],
            "blocked_categories": ["social"],
            "doh_blocklist": ["dns.google"],
        },
    }


def _enroll_local(store: AgentStorage, policy: dict[str, Any], synced_at: str | None = None) -> str:
    secret = "0123456789abcdef0123456789abcdef"
    ts = synced_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    store.save_enrollment(
        device_id="dev_01",
        child_id="ch_01",
        child_name="Minh",
        access_token="tok_1",
        refresh_token="ref_1",
        hmac_secret=secret,
        synced_at=ts,
    )
    store.save_policy(policy, compute_policy_hmac(policy, secret), verified_at=ts)
    return secret


def test_m3_ws_url_requires_https():
    assert build_ws_url("https://127.0.0.1:8443/api/v1") == "wss://127.0.0.1:8443/api/v1/ws/agent"
    with pytest.raises(ValueError):
        build_ws_url("http://127.0.0.1:8443/api/v1")


def test_m3_ws_rejects_wrong_cert_pin_before_handshake(tmp_path: Path):
    cert_path, key_path, _real_sha = _generate_self_signed_cert(tmp_path)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    seen_headers: list[str] = []

    def _handler(ws: Any) -> None:
        seen_headers.append(ws.request.headers.get("Authorization", ""))

    with ws_serve(_handler, "127.0.0.1", 0, ssl=ssl_ctx) as server:
        port = server.socket.getsockname()[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with pytest.raises(CertificatePinningError):
                open_pinned_tls_socket(
                    f"wss://127.0.0.1:{port}/api/v1/ws/agent",
                    "0" * 64,
                )
            assert seen_headers == []
        finally:
            server.shutdown()
            t.join(timeout=2.0)


def test_m3_ws_receives_policy_update_command_and_request_resolved(tmp_path: Path):
    cert_path, key_path, cert_sha = _generate_self_signed_cert(tmp_path)
    secret = "0123456789abcdef0123456789abcdef"
    server_state: dict[str, Any] = {
        "policy": _make_policy(2, blocked_domains=["new-game.test"]),
        "acks": [],
        "ws_auth": [],
    }

    class HttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/v1/policy":
                pol = server_state["policy"]
                body = json.dumps(
                    {"policy": pol, "hmac_sha256": compute_policy_hmac(pol, secret)}
                ).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            if self.path.startswith("/api/v1/commands/") and self.path.endswith("/ack"):
                cmd_id = self.path.split("/")[-2]
                server_state["acks"].append((cmd_id, payload))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(404)
            self.end_headers()

    http_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    http_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    http_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), HttpHandler)
    httpd.socket = http_ssl.wrap_socket(httpd.socket, server_side=True)
    http_port = httpd.server_address[1]
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    ws_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ws_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    ws_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    ws_done = threading.Event()

    def _ws_handler(ws: Any) -> None:
        server_state["ws_auth"].append(ws.request.headers.get("Authorization", ""))
        ws.send(json.dumps({"event": "policy_updated", "policy_version": 2}))
        ws.send(
            json.dumps(
                {
                    "event": "command",
                    "command_id": "cmd_ws_15",
                    "type": "add_time",
                    "payload": {"minutes": 15},
                    "issued_by": "Phụ huynh A",
                }
            )
        )
        ws.send(
            json.dumps(
                {
                    "event": "request_resolved",
                    "request_id": "req_01",
                    "status": "approved",
                    "parent_reply": "Mẹ đồng ý thêm 15 phút",
                }
            )
        )
        ws_done.wait(timeout=3.0)

    with ws_serve(_ws_handler, "127.0.0.1", 0, ssl=ws_ssl) as ws_server:
        ws_port = ws_server.socket.getsockname()[1]
        ws_thread = threading.Thread(target=ws_server.serve_forever, daemon=True)
        ws_thread.start()

        cfg = AgentConfig(
            data_dir=tmp_path,
            db_path=tmp_path / "agent.db",
            server_url=f"https://127.0.0.1:{http_port}/api/v1",
            cert_sha256=cert_sha,
            pipe_name=rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}",
        )
        dns_proxy = _FakeDnsProxy()
        with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
            _enroll_local(store, _make_policy(1))
            runner = AgentRunner(
                cfg,
                storage=store,
                api_client=client,
                require_tray=False,
                dns_proxy=dns_proxy,
                enable_ws=False,
                app_blocker=AppBlocker(store, lambda _n: None, process_iter_fn=lambda _a: []),
            )
            ws_client = WsClient(
                cfg,
                store,
                client,
                on_policy_updated=runner._on_ws_policy_updated,
                on_command=runner.handle_command,
                on_request_resolved=runner._on_ws_request_resolved,
                on_revoked=runner._on_device_revoked,
            )
            # Trỏ riêng WS sang port ws_server trong khi HTTP giữ port httpd.
            ws_client.ws_url = f"wss://127.0.0.1:{ws_port}/api/v1/ws/agent"
            runner.ws_client = ws_client
            runner._owns_ws = True

            runner.start()
            try:
                deadline = time.monotonic() + 3.0
                while len(server_state["acks"]) < 1 and time.monotonic() < deadline:
                    time.sleep(0.05)

                assert server_state["ws_auth"] == ["Bearer tok_1"]
                assert store.get_policy()["policy_version"] == 2
                assert dns_proxy.started is True
                assert dns_proxy.updates[-1][0]["blocked_domains"] == ["new-game.test"]
                assert server_state["acks"][0][0] == "cmd_ws_15"
                assert server_state["acks"][0][1]["status"] == "applied"
                assert runner.get_status()["remaining_sec"] == (10 + 15) * 60

                notifs = runner.ipc_server._drain_notifications()
                assert any(
                    n.get("op") == "request_resolved"
                    and n.get("parent_reply") == "Mẹ đồng ý thêm 15 phút"
                    for n in notifs
                )
            finally:
                ws_done.set()
                runner.close()
                ws_server.shutdown()
                ws_thread.join(timeout=2.0)
                httpd.shutdown()
                http_thread.join(timeout=2.0)

        assert dns_proxy.stopped is True


def test_m3_ws_refreshes_token_on_401_handshake(tmp_path: Path):
    cert_path, key_path, cert_sha = _generate_self_signed_cert(tmp_path)
    ws_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ws_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    seen_tokens: list[str] = []
    connected_new = threading.Event()

    def _check_auth(connection: Any, request: Any) -> Any:
        auth = request.headers.get("Authorization", "")
        seen_tokens.append(auth)
        if auth == "Bearer tok_1":
            return connection.respond(401, "token_expired\n")
        return None

    def _ws_handler(_ws: Any) -> None:
        connected_new.set()
        time.sleep(0.2)

    class _RefreshStubClient:
        def __init__(self, store: AgentStorage) -> None:
            self.store = store
            self.refreshed = 0

        def refresh_token(self) -> dict[str, Any]:
            self.refreshed += 1
            self.store.update_tokens("tok_2", "ref_2")
            return {"access_token": "tok_2", "refresh_token": "ref_2"}

    with ws_serve(_ws_handler, "127.0.0.1", 0, ssl=ws_ssl, process_request=_check_auth) as ws_server:
        port = ws_server.socket.getsockname()[1]
        t = threading.Thread(target=ws_server.serve_forever, daemon=True)
        t.start()
        cfg = AgentConfig(
            data_dir=tmp_path,
            db_path=tmp_path / "agent.db",
            server_url=f"https://127.0.0.1:{port}/api/v1",
            cert_sha256=cert_sha,
        )
        with AgentStorage(cfg.db_path) as store:
            _enroll_local(store, _make_policy(1))
            stub = _RefreshStubClient(store)
            ws_client = WsClient(cfg, store, stub, backoff_initial_sec=0.05)  # type: ignore[arg-type]
            ws_client.start()
            try:
                assert connected_new.wait(timeout=3.0)
                assert stub.refreshed == 1
                assert seen_tokens == ["Bearer tok_1", "Bearer tok_2"]
            finally:
                ws_client.stop()
                ws_server.shutdown()
                t.join(timeout=2.0)


def test_m3_commands_idempotency_lock_unlock_and_wipe_cache(tmp_path: Path):
    lock_calls = 0

    def _fake_lock() -> bool:
        nonlocal lock_calls
        lock_calls += 1
        return True

    class _StubClient:
        def __init__(self) -> None:
            self.acks: list[tuple[str, str]] = []
            self.uploaded_batches: list[list[dict[str, Any]]] = []
            self.pending: list[dict[str, Any]] = []

        def heartbeat(self, **_kwargs: Any) -> dict[str, Any]:
            cmds = list(self.pending)
            self.pending.clear()
            return {
                "server_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "latest_policy_version": 1,
                "pending_commands": cmds,
            }

        def ack_command(self, command_id: str, status: str = "applied", **_kw: Any) -> dict[str, Any]:
            self.acks.append((command_id, status))
            return {"ok": True}

        def send_events(self) -> dict[str, Any] | None:
            return None

        def close(self) -> None:
            return None

    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="a" * 64,
        pipe_name=rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}",
    )
    with AgentStorage(cfg.db_path) as store:
        _enroll_local(store, _make_policy(1))
        stub = _StubClient()
        tracker = TimeTracker(
            store,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )
        locker = LockManager(store, lambda _n: None, lock_fn=_fake_lock)
        runner = AgentRunner(
            cfg,
            storage=store,
            api_client=stub,  # type: ignore[arg-type]
            require_tray=False,
            enable_ws=False,
            time_tracker=tracker,
            lock_manager=locker,
            app_blocker=AppBlocker(store, lambda _n: None, process_iter_fn=lambda _a: []),
        )

        # 1. Lệnh add_time gửi trùng cùng command_id -> chỉ cộng 15 phút 1 lần
        cmd_add = {"command_id": "cmd_dup", "type": "add_time", "payload": {"minutes": 15}}
        assert runner.handle_command(cmd_add) is True
        assert runner.handle_command(cmd_add) is False
        assert runner.get_status()["remaining_sec"] == (10 + 15) * 60

        # 2. Lệnh lock_now khóa ngay dù vẫn còn quota; enforce_once giữ khóa tới khi nhận unlock
        assert runner.handle_command({"command_id": "cmd_lock", "type": "lock_now"}) is True
        assert lock_calls == 1
        assert runner.get_status()["locked"] is True
        runner.enforce_once(now=10.0)
        assert runner.get_status()["locked"] is True

        assert runner.handle_command({"command_id": "cmd_unlock", "type": "unlock"}) is True
        assert runner.get_status()["locked"] is False

        # 3. wipe_cache nhận khi online lại qua heartbeat -> xóa sạch event_queue trước khi gửi lên server
        store.enqueue_event(
            {
                "ts": "2026-12-15T07:00:00Z",
                "device_id": "dev_01",
                "child_id": "ch_01",
                "type": "app_start",
                "subject": "notepad.exe",
                "duration_sec": 0,
                "policy_id": "pol_v1",
            }
        )
        assert store.count_events() == 4
        stub.pending = [{"command_id": "cmd_wipe", "type": "wipe_cache"}]
        runner.sync_once()
        assert store.count_events() == 0
        assert ("cmd_wipe", "applied") in stub.acks


def test_m3_dns_on_event_enqueues_7_fields_and_relaxes_after_7_days_offline(tmp_path: Path):
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="a" * 64,
        pipe_name=rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}",
    )
    dns_proxy = _FakeDnsProxy()
    with AgentStorage(cfg.db_path) as store:
        _enroll_local(store, _make_policy(1))
        runner = AgentRunner(
            cfg,
            storage=store,
            require_tray=False,
            enable_ws=False,
            dns_proxy=dns_proxy,
            app_blocker=AppBlocker(store, lambda _n: None, process_iter_fn=lambda _a: []),
        )
        runner.on_dns_event(
            {
                "type": "blocked_domain",
                "subject": "example-social.test",
                "policy_id": "pol_v1",
                "reason": "Thuộc nhóm Mạng xã hội",
                "rule_owner": "Phụ huynh A",
                "ts": "2026-12-15T08:10:00Z",
            }
        )
        runner.on_dns_event(
            {
                "type": "domain_query",
                "subject": "111.gov.vn",
                "policy_id": "pol_v1",
                "ts": "2026-12-15T08:10:05Z",
            }
        )

        batch = store.peek_event_batch()
        assert batch is not None
        assert len(batch[1]) == 2
        assert tuple(batch[1][0].keys()) == EVENT_FIELDS
        assert batch[1][0]["type"] == "blocked_domain"
        assert batch[1][0]["subject"] == "example-social.test"

        notifs = runner.ipc_server._drain_notifications()
        assert notifs == [
            {
                "op": "notify_block",
                "kind": "domain",
                "subject": "example-social.test",
                "reason": "Thuộc nhóm Mạng xã hội",
                "rule_owner": "Phụ huynh A",
            }
        ]

        # Quá 7 ngày mất mạng -> tự nới lỏng chính sách DNS Proxy
        old_sync = (datetime.now(timezone.utc) - timedelta(days=8)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        store.update_last_sync(old_sync)
        runner.enforce_once(now=20.0)
        assert runner.agent_state == "offline_expired"
        assert dns_proxy.updates[-1][0]["blocked_domains"] == []
        assert dns_proxy.updates[-1][0]["safe_search"] is False


def test_m3_dns_resync_after_offline_recovery_and_dedupe(tmp_path):
    from agent.service.service import _build_dns_proxy
    from dashboard.router import CATEGORY_OPTIONS

    cat_map = dict(CATEGORY_OPTIONS)
    assert "adult_sim" in cat_map
    assert cat_map["uncategorized"] == "Chưa phân loại"

    cfg = AgentConfig(
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="0" * 64,
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        dns_enabled=True,
        dns_port=0,
    )
    built_proxy = _build_dns_proxy(cfg)
    assert built_proxy is not None
    assert built_proxy.event_dedupe_sec == 2.0

    policy = _make_policy(3)
    dns_proxy = _FakeDnsProxy()

    class _SameVersionApi:
        def __init__(self, store: AgentStorage) -> None:
            self.store = store
            self.fetched = 0

        def heartbeat(self, **_kw):
            self.store.update_last_sync()
            return {
                "server_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "latest_policy_version": 3,
                "pending_commands": [],
            }

        def fetch_policy(self):
            self.fetched += 1
            self.store.save_policy(policy, "sig_v3")
            return policy

        def send_events(self):
            return None

    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment("dev_1", "ch_1", "Be An", "acc", "ref", "sec")
        store.save_policy(policy, "sig_v3")
        api = _SameVersionApi(store)
        runner = AgentRunner(
            cfg,
            storage=store,
            api_client=api,  # type: ignore[arg-type]
            require_tray=False,
            enable_ws=False,
            dns_proxy=dns_proxy,
            app_blocker=AppBlocker(store, lambda _n: None, process_iter_fn=lambda _a: []),
            foreground_app_fn=lambda: "",
        )
        old_sync = (datetime.now(timezone.utc) - timedelta(days=8)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        store.update_last_sync(old_sync)
        runner.enforce_once(now=10.0)
        assert runner._dns_relaxed_for_offline is True
        assert dns_proxy.updates[-1][0]["blocked_domains"] == []

        # Có mạng lại với cùng policy_version=3 -> vẫn phải fetch & re-sync DNS
        runner.sync_once()
        assert api.fetched == 1
        assert runner._dns_relaxed_for_offline is False
        assert dns_proxy.updates[-1][0]["blocked_domains"] == ["example-social.test"]


def test_m3_tracks_foreground_app_start_and_stop(tmp_path):
    cfg = AgentConfig(
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="0" * 64,
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
    )
    policy = _make_policy(1)
    active_app = ["chrome.exe"]

    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment("dev_1", "ch_1", "Be An", "acc", "ref", "sec")
        store.save_policy(policy, "sig_v1")
        runner = AgentRunner(
            cfg,
            storage=store,
            require_tray=False,
            enable_ws=False,
            time_tracker=TimeTracker(
                store,
                idle_sec_fn=lambda: 0.0,
                session_locked_fn=lambda: False,
            ),
            app_blocker=AppBlocker(store, lambda _n: None, process_iter_fn=lambda _a: []),
            foreground_app_fn=lambda: active_app[0],
        )
        runner.enforce_once(now=100.0)
        active_app[0] = "code.exe"
        runner.enforce_once(now=125.0)
        runner._flush_active_app(now=140.0)

        batch = store.peek_event_batch()
        assert batch is not None
        events = batch[1]
        assert [(e["type"], e["subject"], e["duration_sec"]) for e in events] == [
            ("app_start", "chrome.exe", 0),
            ("app_stop", "chrome.exe", 25),
            ("app_start", "code.exe", 0),
            ("app_stop", "code.exe", 15),
        ]
