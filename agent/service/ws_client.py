"""WebSocket client (WSS) nhận lệnh khẩn, báo đổi luật và phản hồi yêu cầu theo thời gian thực."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import ssl
import threading
from typing import Any, Callable
from urllib.parse import urlparse, urlunparse

from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException
from websockets.sync.client import connect

from .api_client import (
    ApiClient,
    ApiClientError,
    CertificatePinningError,
    DeviceRevokedError,
)
from .config import AgentConfig, _normalize_fingerprint
from .storage import AgentStorage

logger = logging.getLogger(__name__)


def build_ws_url(server_url: str) -> str:
    """Chuyển Base URL HTTPS thành endpoint WSS /api/v1/ws/agent."""
    parsed = urlparse(server_url.rstrip("/"))
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("server_url bắt buộc phải dùng HTTPS để kết nối WSS (F5)")
    path = parsed.path.rstrip("/") + "/ws/agent"
    return urlunparse(("wss", parsed.netloc, path, "", "", ""))


def open_pinned_tls_socket(
    ws_url: str,
    cert_sha256: str,
    *,
    ca_file: str | None = None,
    timeout: float = 10.0,
) -> ssl.SSLSocket:
    """Mở socket TLS 1.2+ và kiểm tra SHA-256 chứng chỉ trước khi gửi HTTP Upgrade/Bearer."""
    from .api_client import build_ssl_context

    parsed = urlparse(ws_url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    ssl_ctx = build_ssl_context(cert_sha256=cert_sha256, ca_file=ca_file)
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    try:
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
    except Exception:
        raw_sock.close()
        raise

    if cert_sha256:
        der = tls_sock.getpeercert(True)
        actual = hashlib.sha256(der).hexdigest().lower() if der else ""
        if not actual or not hmac.compare_digest(actual, cert_sha256):
            tls_sock.close()
            raise CertificatePinningError(
                f"WS Cert SHA-256 không khớp: nhận {actual or 'none'}, kỳ vọng {cert_sha256}"
            )
    return tls_sock


class WsClient:
    """Client WSS tự động reconnect backoff mũ (1s -> 30s) cho /api/v1/ws/agent."""

    def __init__(
        self,
        config: AgentConfig,
        storage: AgentStorage,
        api_client: ApiClient,
        *,
        on_policy_updated: Callable[[dict[str, Any]], None] | None = None,
        on_command: Callable[[dict[str, Any]], None] | None = None,
        on_request_resolved: Callable[[dict[str, Any]], None] | None = None,
        on_revoked: Callable[[], None] | None = None,
        ca_file: str | None = None,
        backoff_initial_sec: float = 1.0,
        backoff_max_sec: float = 30.0,
        open_timeout: float = 10.0,
        ping_interval: float | None = 20.0,
        ping_timeout: float | None = 20.0,
    ) -> None:
        self.config = config
        self.storage = storage
        self.api_client = api_client
        self.ws_url = build_ws_url(config.server_url)
        self.cert_sha256 = _normalize_fingerprint(config.cert_sha256)
        self.ca_file = ca_file

        self._on_policy_updated = on_policy_updated
        self._on_command = on_command
        self._on_request_resolved = on_request_resolved
        self._on_revoked = on_revoked

        self.backoff_initial_sec = backoff_initial_sec
        self.backoff_max_sec = backoff_max_sec
        self.open_timeout = open_timeout
        self.ping_interval = ping_interval
        self.ping_timeout = ping_timeout

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.connected = threading.Event()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="OGK-WS-Client", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        self.connected.clear()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def handle_message(self, raw: str | bytes) -> None:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            msg = json.loads(text)
        except ValueError:
            logger.warning("Bỏ qua thông điệp WebSocket không phải JSON hợp lệ")
            return
        if not isinstance(msg, dict):
            return

        event = msg.get("event")
        if event == "policy_updated" and self._on_policy_updated is not None:
            self._on_policy_updated(msg)
        elif event == "command" and self._on_command is not None:
            self._on_command(msg)
        elif event == "request_resolved" and self._on_request_resolved is not None:
            self._on_request_resolved(msg)
        else:
            logger.debug("Bỏ qua sự kiện WebSocket không xử lý: %s", event)

    def _try_refresh_after_auth_error(self) -> bool:
        try:
            self.api_client.refresh_token()
            return True
        except DeviceRevokedError:
            if self._on_revoked is not None:
                self._on_revoked()
            return False
        except ApiClientError as exc:
            logger.warning("Không làm mới được token cho WebSocket: %s", exc)
            return False

    def connect_once(self) -> bool:
        """Mở 1 phiên WebSocket tới server. Trả về True nếu đã bắt tay thành công."""
        state = self.storage.get_device_state()
        if state is None or state["revoked"] or not state["access_token"]:
            return False

        tls_sock = open_pinned_tls_socket(
            self.ws_url,
            self.cert_sha256,
            ca_file=self.ca_file,
            timeout=self.open_timeout,
        )
        # Chuyển timeout về blocking và dùng URI ws:// trên socket TLS đã ghim để websockets không bọc TLS lần hai.
        tls_sock.settimeout(None)
        inner_uri = "ws://" + self.ws_url[len("wss://") :]
        try:
            ws_conn = connect(
                inner_uri,
                sock=tls_sock,
                ssl=None,
                proxy=None,
                additional_headers={"Authorization": f"Bearer {state['access_token']}"},
                open_timeout=self.open_timeout,
                ping_interval=self.ping_interval,
                ping_timeout=self.ping_timeout,
            )
        except Exception:
            tls_sock.close()
            raise
        self._last_connect_succeeded = False
        with ws_conn as ws:
            self._last_connect_succeeded = True
            self.connected.set()
            try:
                while not self._stop_event.is_set():
                    try:
                        raw = ws.recv(timeout=0.5)
                    except TimeoutError:
                        continue
                    self.handle_message(raw)
            finally:
                self.connected.clear()
        return True

    def _run_loop(self) -> None:
        backoff = self.backoff_initial_sec
        while not self._stop_event.is_set():
            state = self.storage.get_device_state()
            if state is None or state["revoked"] or not state["access_token"]:
                self._stop_event.wait(min(backoff, 2.0))
                continue

            self._last_connect_succeeded = False
            try:
                if self.connect_once():
                    backoff = self.backoff_initial_sec
                    continue
            except InvalidStatus as exc:
                status_code = getattr(getattr(exc, "response", None), "status_code", None)
                if status_code == 401 and self._try_refresh_after_auth_error():
                    backoff = self.backoff_initial_sec
                    continue
                logger.warning("WebSocket bị từ chối handshake (HTTP %s)", status_code)
            except ConnectionClosed as exc:
                if self._last_connect_succeeded:
                    backoff = self.backoff_initial_sec
                code = exc.rcvd.code if exc.rcvd else None
                if code in (4001, 4401) and self._try_refresh_after_auth_error():
                    backoff = self.backoff_initial_sec
                    continue
                logger.info("WebSocket đóng kết nối (code=%s)", code)
            except CertificatePinningError as exc:
                logger.error("Từ chối kết nối WebSocket do sai chứng chỉ: %s", exc)
            except (WebSocketException, OSError, ApiClientError) as exc:
                logger.warning("Mất kết nối WebSocket (%s), thử lại sau %.1fs", exc, backoff)
            except Exception:
                logger.exception("Lỗi không mong đợi trong vòng lặp WebSocket")

            if self._stop_event.wait(backoff):
                break
            backoff = min(self.backoff_max_sec, backoff * 2.0)
