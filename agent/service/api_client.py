"""HTTPS API client với TLS 1.2+, certificate pinning và xác thực HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import ssl
import threading
from typing import Any, Callable

import httpcore
import httpx
from httpcore._backends.base import SOCKET_OPTION, NetworkStream
from httpcore._backends.sync import SyncBackend

from .config import AgentConfig, _normalize_fingerprint
from .storage import AgentStorage, utc_now_iso

logger = logging.getLogger(__name__)


class ApiClientError(Exception):
    """Lỗi chung khi giao tiếp với server."""


class CertificatePinningError(ApiClientError):
    """Chứng chỉ TLS của server không khớp SHA-256 fingerprint đã ghim."""


class PolicyIntegrityError(ApiClientError):
    """Chính sách sai chữ ký HMAC-SHA256 hoặc bị hạ cấp phiên bản."""


class DeviceRevokedError(ApiClientError):
    """Thiết bị đã bị phụ huynh thu hồi quyền truy cập (401 device_revoked)."""


class ApiHttpError(ApiClientError):
    """Lỗi HTTP từ API server."""

    def __init__(
        self,
        status_code: int,
        code: str = "",
        detail: str = "",
        retry_after: float | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.detail = detail
        self.retry_after = retry_after
        msg = f"HTTP {status_code}"
        if code:
            msg += f" ({code})"
        if detail:
            msg += f": {detail}"
        super().__init__(msg)


def canonical_json(data: dict[str, Any]) -> bytes:
    """Chuẩn hóa JSON theo quy ước HMAC của api_contract.md."""
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def compute_policy_hmac(policy: dict[str, Any], hmac_secret: str) -> str:
    return hmac.new(
        hmac_secret.encode("utf-8"),
        canonical_json(policy),
        hashlib.sha256,
    ).hexdigest()


def verify_policy_hmac(
    policy: dict[str, Any], expected_hmac: str, hmac_secret: str
) -> bool:
    if not expected_hmac or not hmac_secret:
        return False
    actual = compute_policy_hmac(policy, hmac_secret)
    return hmac.compare_digest(actual.lower(), expected_hmac.strip().lower())


def _extract_peer_cert_sha256(stream: NetworkStream) -> str | None:
    ssl_obj = stream.get_extra_info("ssl_object")
    der: bytes | None = None
    if ssl_obj is not None and hasattr(ssl_obj, "getpeercert"):
        der = ssl_obj.getpeercert(True)
    if der is None:
        sock = stream.get_extra_info("socket")
        if sock is not None and hasattr(sock, "getpeercert"):
            der = sock.getpeercert(True)
    if not der:
        return None
    return hashlib.sha256(der).hexdigest().lower()


class _PinnedNetworkStream(NetworkStream):
    def __init__(self, inner: NetworkStream, expected_sha256: str) -> None:
        self._inner = inner
        self._expected_sha256 = expected_sha256

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, timeout=timeout)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, timeout=timeout)

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> NetworkStream:
        tls_stream = self._inner.start_tls(
            ssl_context, server_hostname=server_hostname, timeout=timeout
        )
        if self._expected_sha256:
            actual = _extract_peer_cert_sha256(tls_stream)
            if not actual or not hmac.compare_digest(actual, self._expected_sha256):
                tls_stream.close()
                raise CertificatePinningError(
                    f"Cert SHA-256 không khớp: nhận {actual or 'none'}, kỳ vọng {self._expected_sha256}"
                )
        return _PinnedNetworkStream(tls_stream, self._expected_sha256)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedSyncBackend(SyncBackend):
    def __init__(self, expected_sha256: str) -> None:
        self._expected_sha256 = expected_sha256

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> NetworkStream:
        stream = super().connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        return _PinnedNetworkStream(stream, self._expected_sha256)


class _PinnedHTTPTransport(httpx.HTTPTransport):
    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        cert_sha256: str,
        limits: httpx.Limits = httpx.Limits(),
    ) -> None:
        super().__init__(verify=ssl_context, limits=limits)
        self._pool.close()
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            network_backend=_PinnedSyncBackend(cert_sha256),
        )


def build_ssl_context(
    cert_sha256: str = "", ca_file: str | None = None
) -> ssl.SSLContext:
    """Tạo SSLContext ép TLS 1.2+; hỗ trợ self-signed cert khi đã ghim SHA-256."""
    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
    elif cert_sha256:
        # Lab dùng CA tự ký: cho phép bắt tay TLS rồi kiểm tra SHA-256 lá trước khi gửi HTTP.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _find_cause(exc: BaseException, target: type[BaseException]) -> BaseException | None:
    cur: BaseException | None = exc
    while cur is not None:
        if isinstance(cur, target):
            return cur
        cur = cur.__cause__ or cur.__context__
    return None


def _parse_error_payload(resp: httpx.Response) -> tuple[str, str]:
    try:
        data = resp.json()
        if isinstance(data, dict):
            return str(data.get("code", "")), str(data.get("detail", ""))
    except ValueError:
        pass
    return "", resp.text[:200]


def _parse_retry_after(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("Retry-After")
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


class ApiClient:
    """Client giao tiếp HTTPS với OGK-Server theo docs/api_contract.md."""

    def __init__(
        self,
        config: AgentConfig,
        storage: AgentStorage,
        timeout: float = 10.0,
        ca_file: str | None = None,
        on_revoked: Callable[[], None] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not config.server_url.lower().startswith("https://"):
            raise ValueError("server_url bắt buộc phải dùng HTTPS (F5)")

        pinned = _normalize_fingerprint(config.cert_sha256)
        if transport is None and not ca_file and not pinned:
            raise ValueError("cert_sha256 bắt buộc phải cấu hình để ghim chứng chỉ (F5)")
        if pinned and (len(pinned) != 64 or any(c not in "0123456789abcdef" for c in pinned)):
            raise ValueError("cert_sha256 phải là chuỗi 64 ký tự hex hợp lệ")

        self.config = config
        self.storage = storage
        self.cert_sha256 = pinned
        self._on_revoked = on_revoked
        self._refresh_lock = threading.Lock()

        if transport is None:
            ssl_ctx = build_ssl_context(cert_sha256=pinned, ca_file=ca_file)
            transport = _PinnedHTTPTransport(ssl_ctx, pinned)

        self._client = httpx.Client(
            base_url=config.server_url,
            transport=transport,
            timeout=timeout,
            headers={"Accept": "application/json"},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _require_state(self) -> dict[str, Any]:
        state = self.storage.get_device_state()
        if state is None:
            raise ApiClientError("Thiết bị chưa được ghép đôi")
        if state["revoked"]:
            raise DeviceRevokedError("Thiết bị đã bị thu hồi")
        if not state["access_token"]:
            raise ApiClientError("Không có access_token hợp lệ")
        return state

    def _handle_revoked(self) -> None:
        self.storage.mark_revoked()
        if self._on_revoked is not None:
            self._on_revoked()

    def _send(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        try:
            return self._client.request(
                method,
                path,
                headers=headers,
                json=json_body,
                params=params,
            )
        except CertificatePinningError:
            raise
        except httpx.HTTPError as exc:
            pin_err = _find_cause(exc, CertificatePinningError)
            if pin_err is not None:
                raise pin_err from exc
            raise ApiClientError(f"Lỗi kết nối tới server: {exc}") from exc

    def _request(
        self,
        method: str,
        path: str,
        *,
        auth: bool = True,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        _retried_refresh: bool = False,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {}
        if auth:
            state = self._require_state()
            headers["Authorization"] = f"Bearer {state['access_token']}"

        resp = self._send(method, path, headers=headers, json_body=json_body, params=params)

        if resp.status_code == 401:
            code, detail = _parse_error_payload(resp)
            if code == "device_revoked":
                self._handle_revoked()
                raise DeviceRevokedError(detail or "Thiết bị đã bị thu hồi")
            if auth and not _retried_refresh and code in ("token_expired", ""):
                self.refresh_token()
                return self._request(
                    method,
                    path,
                    auth=True,
                    json_body=json_body,
                    params=params,
                    _retried_refresh=True,
                )
            raise ApiHttpError(401, code=code, detail=detail)

        if resp.status_code == 403:
            code, detail = _parse_error_payload(resp)
            if code == "device_revoked":
                self._handle_revoked()
                raise DeviceRevokedError(detail or "Thiết bị đã bị thu hồi")
            logger.warning(
                "Server từ chối yêu cầu %s %s với HTTP 403 (code=%s): %s",
                method,
                path,
                code or "forbidden",
                detail,
            )
            raise ApiHttpError(403, code=code, detail=detail)

        if resp.status_code >= 400:
            code, detail = _parse_error_payload(resp)
            retry_after = _parse_retry_after(resp) if resp.status_code == 429 else None
            raise ApiHttpError(
                resp.status_code, code=code, detail=detail, retry_after=retry_after
            )

        if not resp.content:
            return {}
        return resp.json()

    def enroll(
        self,
        enroll_code: str,
        device_fingerprint: str,
        device_name: str,
        os_version: str,
    ) -> dict[str, Any]:
        data = self._request(
            "POST",
            "/enroll",
            auth=False,
            json_body={
                "enroll_code": enroll_code,
                "device_fingerprint": device_fingerprint,
                "device_name": device_name,
                "os_version": os_version,
            },
        )
        self.storage.save_enrollment(
            device_id=data["device_id"],
            child_id=data["child_id"],
            child_name=data["child_name"],
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
            hmac_secret=data["hmac_secret"],
            synced_at=data.get("server_time"),
        )
        return data

    def refresh_token(self) -> dict[str, Any]:
        with self._refresh_lock:
            state = self.storage.get_device_state()
            if state is None:
                raise ApiClientError("Thiết bị chưa được ghép đôi")
            if state["revoked"] or not state["refresh_token"]:
                raise DeviceRevokedError("Không thể làm mới token cho thiết bị đã thu hồi")

            data = self._request(
                "POST",
                "/auth/refresh",
                auth=False,
                json_body={
                    "device_id": state["device_id"],
                    "refresh_token": state["refresh_token"],
                },
            )
            self.storage.update_tokens(data["access_token"], data["refresh_token"])
            return data

    def heartbeat(
        self,
        policy_version: int,
        quota_used_sec: int,
        agent_state: str = "active",
        client_time: str | None = None,
        clock_tamper_detected: bool = False,
    ) -> dict[str, Any]:
        state = self._require_state()
        data = self._request(
            "POST",
            "/heartbeat",
            json_body={
                "device_id": state["device_id"],
                "policy_version": policy_version,
                "quota_used_sec": quota_used_sec,
                "agent_state": agent_state,
                "client_time": client_time or utc_now_iso(),
                "clock_tamper_detected": clock_tamper_detected,
            },
        )
        latest_ver = int(data.get("latest_policy_version", policy_version))
        if latest_ver <= policy_version:
            self.storage.update_last_sync(data.get("server_time"))
        return data

    def fetch_policy(self) -> dict[str, Any]:
        state = self._require_state()
        data = self._request("GET", "/policy")
        policy = data.get("policy")
        sig = data.get("hmac_sha256", "")
        if not isinstance(policy, dict) or not sig:
            raise PolicyIntegrityError("Phản hồi /policy thiếu policy hoặc hmac_sha256")
        if not verify_policy_hmac(policy, sig, state["hmac_secret"]):
            raise PolicyIntegrityError("Chữ ký HMAC-SHA256 của chính sách không hợp lệ")
        if not self.storage.save_policy(policy, sig):
            raise PolicyIntegrityError("Từ chối chính sách có phiên bản thấp hơn cục bộ")
        return policy

    def send_events(self, limit: int = 100) -> dict[str, Any] | None:
        state = self._require_state()
        batch = self.storage.peek_event_batch(limit=limit)
        if batch is None:
            return None
        idempotency_key, events = batch
        mismatched = any(
            ev.get("device_id") != state["device_id"]
            or ev.get("child_id") != state["child_id"]
            for ev in events
        )
        if mismatched:
            logger.warning(
                "Phát hiện %d sự kiện cũ không khớp device_id/child_id hiện tại (%s/%s) — tự động dọn bỏ batch lỗi.",
                len(events),
                state["device_id"],
                state["child_id"],
            )
            self.storage.delete_event_batch(idempotency_key)
            return {"accepted": 0, "dropped_stale": len(events)}
        try:
            data = self._request(
                "POST",
                "/events",
                json_body={
                    "idempotency_key": idempotency_key,
                    "events": events,
                },
            )
        except ApiHttpError as exc:
            if exc.status_code == 403 and exc.code == "forbidden":
                logger.warning(
                    "Server trả HTTP 403 (forbidden) cho batch sự kiện cũ (%s) — xóa batch khỏi hàng đợi để tránh kẹt đồng bộ.",
                    exc.detail,
                )
                self.storage.delete_event_batch(idempotency_key)
                return {"accepted": 0, "dropped_stale": len(events)}
            raise
        self.storage.delete_event_batch(idempotency_key)
        return data

    def ack_command(
        self,
        command_id: str,
        status: str = "applied",
        applied_at: str | None = None,
        detail: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/commands/{command_id}/ack",
            json_body={
                "status": status,
                "applied_at": applied_at or utc_now_iso(),
                "detail": detail,
            },
        )

    def submit_request(
        self, req_type: str, subject: str, message: str
    ) -> dict[str, Any]:
        if req_type not in ("extra_time", "unblock_domain"):
            raise ValueError(f"Loại yêu cầu không hợp lệ: {req_type}")
        return self._request(
            "POST",
            "/requests",
            json_body={
                "type": req_type,
                "subject": subject,
                "message": message,
            },
        )

    def get_requests(self, limit: int = 10) -> Any:
        return self._request("GET", "/requests", params={"limit": limit})
