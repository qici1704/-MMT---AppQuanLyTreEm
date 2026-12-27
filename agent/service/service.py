"""Windows Service (win32serviceutil) và chế độ console cho OpenGuard Kids Agent."""

from __future__ import annotations

import argparse
import hashlib
import logging
import platform
import signal
import socket
import sys
import threading
import time
import uuid
import winreg
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlparse, urlunparse

import servicemanager
import win32event
import win32service
import win32serviceutil
import win32ts

from .api_client import (
    ApiClient,
    ApiClientError,
    DeviceRevokedError,
    PolicyIntegrityError,
)
from .app_blocker import AppBlocker, get_foreground_app_name
from .config import AgentConfig, load_config
from .ipc_server import IpcServer
from .lock_manager import LockManager
from .storage import AgentStorage, utc_now_iso
from .time_tracker import TimeStatus, TimeTracker
from .ws_client import WsClient

logger = logging.getLogger(__name__)


class DnsProxyProtocol(Protocol):
    """Giao diện chuẩn Service <-> DNS Proxy (docs/api_contract.md mục 4)."""

    def start(self, on_event: Callable[[dict[str, Any]], None]) -> None: ...
    def stop(self) -> None: ...
    def update_policy(
        self, dns_policy: dict[str, Any], policy_id: str, updated_by: str
    ) -> None: ...


def get_device_fingerprint() -> str:
    """Tạo SHA-256 fingerprint ổn định từ MachineGuid và thông tin phần cứng."""
    machine_guid = ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            machine_guid, _ = winreg.QueryValueEx(key, "MachineGuid")
    except OSError:
        machine_guid = ""
    raw = f"{machine_guid}|{uuid.getnode()}|{platform.machine()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_os_version() -> str:
    return f"{platform.system()} {platform.release()} ({platform.version()})"


def build_child_report_url(server_url: str) -> str:
    """Suy ra đường dẫn báo cáo cho trẻ từ server_url (bỏ hậu tố /api/v1)."""
    raw = (server_url or "").strip().rstrip("/")
    if not raw:
        return ""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return ""
    path = parsed.path.rstrip("/")
    if path.endswith("/api/v1"):
        path = path[: -len("/api/v1")]
    elif path == "/api":
        path = ""
    return urlunparse((parsed.scheme, parsed.netloc, f"{path}/child/report", "", "", ""))


class AgentRunner:
    """Vòng lặp điều phối lõi cho cả Windows Service và chế độ console."""

    def __init__(
        self,
        config: AgentConfig,
        storage: AgentStorage | None = None,
        api_client: ApiClient | None = None,
        apply_acl: bool = False,
        require_tray: bool = True,
        tray_timeout_sec: float | None = None,
        tick_interval_sec: float = 1.0,
        app_scan_interval_sec: float = 2.0,
        time_tracker: TimeTracker | None = None,
        lock_manager: LockManager | None = None,
        app_blocker: AppBlocker | None = None,
        ws_client: WsClient | None = None,
        dns_proxy: DnsProxyProtocol | None = None,
        enable_ws: bool = True,
        foreground_app_fn: Callable[[], str] | None = None,
        app_usage_flush_sec: float = 60.0,
        wait_for_user_session: bool = False,
    ) -> None:
        self.config = config
        self._owns_storage = storage is None
        self.storage = storage or AgentStorage(config.db_path, apply_acl=apply_acl)
        self._owns_client = api_client is None
        self.api_client = api_client or ApiClient(
            config, self.storage, on_revoked=self._on_device_revoked
        )
        self.require_tray = require_tray
        self.tray_timeout_sec = (
            float(tray_timeout_sec)
            if tray_timeout_sec is not None
            else float(config.tray_alive_timeout_sec)
        )
        self.tick_interval_sec = tick_interval_sec
        self.app_scan_interval_sec = app_scan_interval_sec

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self._started_at: float | None = None
        self._last_tray_alive: float | None = None
        self._last_heartbeat_at: float = 0.0
        self._last_app_scan_at: float = 0.0
        self._last_time_status: TimeStatus | None = None
        self._dns_relaxed_for_offline = False
        self._dns_policy_synced = False
        self._wait_for_user_session = wait_for_user_session
        self._foreground_app_fn = foreground_app_fn or get_foreground_app_name
        self._app_usage_flush_sec = max(1.0, float(app_usage_flush_sec))
        self._tray_active_app: str | None = None
        self._tray_active_app_at: float = 0.0
        self._active_app: str = ""
        self._active_app_started_mono: float | None = None
        self._active_app_ctx: tuple[str, str, str] | None = None
        self.stop_reason: str = ""
        self.agent_state: str = "starting"

        self.time_tracker = time_tracker or TimeTracker(
            self.storage, max_tick_sec=max(10.0, tick_interval_sec * 10.0)
        )
        self.ipc_server = IpcServer(
            pipe_name=config.pipe_name,
            on_tray_alive=self.mark_tray_alive,
            on_tray_idle=self.time_tracker.update_tray_idle,
            on_active_app=self.update_tray_active_app,
            status_provider=self.get_status,
            request_handler=self._handle_tray_request,
        )
        self.lock_manager = lock_manager or LockManager(
            self.storage, self.ipc_server.push_notification
        )
        self.app_blocker = app_blocker or AppBlocker(
            self.storage, self.ipc_server.push_notification
        )
        self.dns_proxy = dns_proxy
        self._owns_ws = ws_client is None and enable_ws
        if ws_client is not None:
            self.ws_client: WsClient | None = ws_client
        elif enable_ws:
            self.ws_client = WsClient(
                config,
                self.storage,
                self.api_client,
                on_policy_updated=self._on_ws_policy_updated,
                on_command=self.handle_command,
                on_request_resolved=self._on_ws_request_resolved,
                on_revoked=self._on_device_revoked,
            )
        else:
            self.ws_client = None

    def set_session_locked(self, locked: bool) -> None:
        self.time_tracker.set_scm_session_locked(locked)

    def _on_device_revoked(self) -> None:
        self.agent_state = "revoked"
        self.lock_manager.reset()
        self._relax_dns_policy()
        self.ipc_server.push_notification(
            {
                "op": "request_resolved",
                "status": "revoked",
                "parent_reply": "Thiết bị đã bị gỡ khỏi tài khoản phụ huynh, cần ghép lại.",
            }
        )

    def _sync_dns_policy(self, policy: dict[str, Any]) -> None:
        if self.dns_proxy is None:
            return
        dns_cfg = policy.get("dns")
        if isinstance(dns_cfg, dict):
            self._dns_relaxed_for_offline = False
            self._dns_policy_synced = True
            self.dns_proxy.update_policy(
                dns_cfg,
                str(policy.get("policy_id", "")),
                str(policy.get("updated_by", "")),
            )

    def _relax_dns_policy(self) -> None:
        if self.dns_proxy is None or self._dns_relaxed_for_offline:
            return
        self._dns_relaxed_for_offline = True
        self._dns_policy_synced = False
        self.dns_proxy.update_policy(
            {
                "safe_search": False,
                "always_allow_domains": [],
                "allowed_domains": [],
                "blocked_domains": [],
                "blocked_categories": [],
                "doh_blocklist": [],
            },
            "",
            "",
        )

    def on_dns_event(self, event: dict[str, Any]) -> None:
        """Nhận callback sự kiện từ DNS Proxy, lưu đúng 7 trường và đẩy lý do chặn ra Tray."""
        state = self.storage.get_device_state()
        if state is None or state["revoked"]:
            return
        cached = self.storage.get_policy()
        fallback_pol_id = cached["policy_id"] if cached else ""
        ev_type = str(event.get("type", ""))
        subject = str(event.get("subject", ""))
        if not ev_type or not subject:
            return

        self.storage.enqueue_event(
            {
                "ts": str(event.get("ts") or utc_now_iso()),
                "device_id": state["device_id"],
                "child_id": state["child_id"],
                "type": ev_type,
                "subject": subject,
                "duration_sec": int(event.get("duration_sec", 0)),
                "policy_id": str(event.get("policy_id") or fallback_pol_id),
            }
        )
        if ev_type == "blocked_domain":
            self.ipc_server.push_notification(
                {
                    "op": "notify_block",
                    "kind": "domain",
                    "subject": subject,
                    "reason": str(
                        event.get("reason") or "Trang web nằm trong danh sách bị chặn"
                    ),
                    "rule_owner": str(event.get("rule_owner") or "Phụ huynh"),
                }
            )

    def _on_ws_policy_updated(self, msg: dict[str, Any]) -> None:
        cached = self.storage.get_policy()
        local_ver = cached["policy_version"] if cached else 0
        target_ver = int(msg.get("policy_version", 0) or 0)
        if target_ver and target_ver <= local_ver:
            return
        try:
            policy = self.api_client.fetch_policy()
            self._sync_dns_policy(policy)
        except DeviceRevokedError:
            self._on_device_revoked()
        except (PolicyIntegrityError, ApiClientError) as exc:
            logger.warning("Không tải được chính sách sau thông báo WebSocket: %s", exc)

    def _on_ws_request_resolved(self, msg: dict[str, Any]) -> None:
        self.ipc_server.push_notification(
            {
                "op": "request_resolved",
                "request_id": str(msg.get("request_id", "")),
                "status": str(msg.get("status", "")),
                "parent_reply": str(msg.get("parent_reply", "")),
            }
        )

    def handle_command(self, cmd: dict[str, Any]) -> bool:
        """Thực thi lệnh khẩn (lock_now, unlock, add_time, wipe_cache), chống trùng và gửi ack."""
        command_id = str(cmd.get("command_id", "")).strip()
        cmd_type = str(cmd.get("type", "")).strip()
        if not command_id or not cmd_type:
            return False

        with self._cmd_lock:
            if self.storage.is_command_applied(command_id):
                try:
                    self.api_client.ack_command(
                        command_id, status="applied", detail="Already applied"
                    )
                except ApiClientError:
                    pass
                return False

            state = self.storage.get_device_state()
            cached = self.storage.get_policy()
            policy_id = cached["policy_id"] if cached else ""
            payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
            issued_by = str(cmd.get("issued_by") or "Phụ huynh")
            detail = ""

            if cmd_type == "lock_now":
                today = self.time_tracker.current_logical_date()
                used = self.storage.get_quota_used(today)
                self.lock_manager.force_lock(
                    policy_id=policy_id,
                    device_id=state["device_id"] if state else "",
                    child_id=state["child_id"] if state else "",
                    quota_used_sec=used,
                )
                detail = "Locked workstation immediately"
            elif cmd_type == "unlock":
                self.lock_manager.unlock_override()
                if state and policy_id:
                    self.storage.enqueue_event(
                        {
                            "ts": utc_now_iso(),
                            "device_id": state["device_id"],
                            "child_id": state["child_id"],
                            "type": "override_granted",
                            "subject": "unlock",
                            "duration_sec": 0,
                            "policy_id": policy_id,
                        }
                    )
                self.ipc_server.push_notification(
                    {
                        "op": "request_resolved",
                        "status": "approved",
                        "parent_reply": f"{issued_by} đã mở khóa thiết bị.",
                    }
                )
                detail = "Unlocked workstation"
            elif cmd_type == "add_time":
                minutes = int(payload.get("minutes", 15))
                if minutes <= 0:
                    return False
                self.time_tracker.add_bonus_minutes(minutes)
                if self.lock_manager.lock_reason in ("quota_exceeded", "grace_period"):
                    self.lock_manager.unlock_override()
                if state and policy_id:
                    self.storage.enqueue_event(
                        {
                            "ts": utc_now_iso(),
                            "device_id": state["device_id"],
                            "child_id": state["child_id"],
                            "type": "override_granted",
                            "subject": f"+{minutes}m",
                            "duration_sec": minutes * 60,
                            "policy_id": policy_id,
                        }
                    )
                self.ipc_server.push_notification(
                    {
                        "op": "request_resolved",
                        "status": "approved",
                        "parent_reply": f"{issued_by} đã cộng thêm {minutes} phút sử dụng.",
                    }
                )
                detail = f"Added {minutes} minutes"
            elif cmd_type == "wipe_cache":
                self.storage.wipe_cache()
                detail = "Wiped local event cache"
            else:
                logger.warning("Bỏ qua lệnh không hỗ trợ: %s (%s)", cmd_type, command_id)
                return False

            self.storage.mark_command_applied(command_id, cmd_type)
            try:
                self.api_client.ack_command(command_id, status="applied", detail=detail)
            except DeviceRevokedError:
                self._on_device_revoked()
            except ApiClientError as exc:
                logger.warning("Chưa gửi được ack cho lệnh %s: %s", command_id, exc)
            return True

    def mark_tray_alive(self) -> None:
        with self._lock:
            self._last_tray_alive = time.monotonic()

    def update_tray_active_app(self, app_name: str) -> None:
        with self._lock:
            self._tray_active_app = app_name.strip()
            self._tray_active_app_at = time.monotonic()

    def _current_foreground_app(self, now: float) -> str:
        with self._lock:
            if self._tray_active_app is not None and (now - self._tray_active_app_at) <= 30.0:
                return self._tray_active_app
        try:
            return str(self._foreground_app_fn() or "").strip()
        except Exception:
            return ""

    def _flush_active_app(self, now: float) -> None:
        if not self._active_app or self._active_app_started_mono is None or self._active_app_ctx is None:
            self._active_app = ""
            self._active_app_started_mono = None
            return
        elapsed = int(round(max(0.0, now - self._active_app_started_mono)))
        device_id, child_id, policy_id = self._active_app_ctx
        if elapsed >= 1:
            self.storage.enqueue_event(
                {
                    "ts": utc_now_iso(),
                    "device_id": device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": self._active_app,
                    "duration_sec": elapsed,
                    "policy_id": policy_id,
                }
            )
        self._active_app = ""
        self._active_app_started_mono = None

    def _track_app_usage(
        self,
        now: float,
        is_active: bool,
        device_id: str,
        child_id: str,
        policy_id: str,
    ) -> None:
        if not is_active:
            self._flush_active_app(now)
            return

        current_app = self._current_foreground_app(now)
        if not current_app:
            self._flush_active_app(now)
            return

        if current_app != self._active_app:
            self._flush_active_app(now)
            self._active_app = current_app
            self._active_app_started_mono = now
            self._active_app_ctx = (device_id, child_id, policy_id)
            self.storage.enqueue_event(
                {
                    "ts": utc_now_iso(),
                    "device_id": device_id,
                    "child_id": child_id,
                    "type": "app_start",
                    "subject": current_app,
                    "duration_sec": 0,
                    "policy_id": policy_id,
                }
            )
            return

        if (
            self._active_app_started_mono is not None
            and (now - self._active_app_started_mono) >= self._app_usage_flush_sec
        ):
            elapsed = int(round(now - self._active_app_started_mono))
            self._active_app_started_mono = now
            self._active_app_ctx = (device_id, child_id, policy_id)
            if elapsed >= 1:
                self.storage.enqueue_event(
                    {
                        "ts": utc_now_iso(),
                        "device_id": device_id,
                        "child_id": child_id,
                        "type": "app_stop",
                        "subject": current_app,
                        "duration_sec": elapsed,
                        "policy_id": policy_id,
                    }
                )

    def is_tray_timed_out(self, now: float | None = None) -> bool:
        if not self.require_tray:
            return False
        current = time.monotonic() if now is None else now
        if self._wait_for_user_session:
            try:
                no_console = win32ts.WTSGetActiveConsoleSessionId() == 0xFFFFFFFF
            except Exception:
                no_console = False
            if no_console or self.time_tracker._is_locked_now():
                with self._lock:
                    self._started_at = current
                    if self._last_tray_alive is not None:
                        self._last_tray_alive = current
                return False
        with self._lock:
            ref = (
                self._last_tray_alive
                if self._last_tray_alive is not None
                else self._started_at
            )
        if ref is None:
            return False
        return (current - ref) > self.tray_timeout_sec

    def _is_offline_expired(self) -> bool:
        return self.storage.is_offline_expired(
            now=self.time_tracker.trusted_utc_now()
        )

    def get_status(self) -> dict[str, Any]:
        state = self.storage.get_device_state()
        policy_entry = self.storage.get_policy()
        remaining_sec: int | None = None
        quota_limit_sec: int | None = None
        if self._last_time_status is not None:
            remaining_sec = self._last_time_status.remaining_sec
            quota_limit_sec = self._last_time_status.quota_limit_sec
        elif state is not None and not state["revoked"] and policy_entry is not None:
            peeked = self.time_tracker.peek_status(policy_entry["policy"])
            remaining_sec = peeked.remaining_sec
            quota_limit_sec = peeked.quota_limit_sec
        override_report_url = str(getattr(self.config, "child_report_url", "") or "").strip()
        child_report_url = override_report_url or build_child_report_url(
            self.config.server_url
        )
        return {
            "enrolled": state is not None and not state["revoked"],
            "revoked": bool(state and state["revoked"]),
            "agent_state": self.agent_state,
            "policy_version": policy_entry["policy_version"] if policy_entry else 0,
            "offline_mode": self._is_offline_expired() if state else False,
            "remaining_sec": remaining_sec,
            "quota_limit_sec": quota_limit_sec,
            "locked": self.lock_manager.is_locked,
            "in_grace_period": self.lock_manager.in_grace_period,
            "clock_tamper_detected": self.time_tracker.clock_tamper_detected,
            "child_report_url": child_report_url,
        }

    def _handle_tray_request(self, msg: dict[str, Any]) -> dict[str, Any]:
        try:
            res = self.api_client.submit_request(
                req_type=str(msg.get("type", "")),
                subject=str(msg.get("subject", "")),
                message=str(msg.get("message", "")),
            )
            return {"ok": True, **res}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def sync_once(self) -> None:
        state = self.storage.get_device_state()
        if state is None:
            self.agent_state = "unpaired"
            return
        if state["revoked"]:
            self.agent_state = "revoked"
            return

        self.agent_state = "active"
        cached = self.storage.get_policy()
        local_version = cached["policy_version"] if cached else 0
        today = self.time_tracker.current_logical_date()
        quota_used = self.storage.get_quota_used(today)

        try:
            hb = self.api_client.heartbeat(
                policy_version=local_version,
                quota_used_sec=quota_used,
                agent_state=self.agent_state,
                clock_tamper_detected=self.time_tracker.clock_tamper_detected,
            )
            self.time_tracker.mark_tamper_reported()
            if hb.get("server_time"):
                self.time_tracker.sync_server_time(str(hb["server_time"]))

            latest_version = int(hb.get("latest_policy_version", local_version))
            if (
                latest_version > local_version
                or self._dns_relaxed_for_offline
                or (self.dns_proxy is not None and not self._dns_policy_synced)
            ):
                policy = self.api_client.fetch_policy()
                self._sync_dns_policy(policy)

            for cmd in hb.get("pending_commands") or []:
                if isinstance(cmd, dict):
                    self.handle_command(cmd)

            while self.api_client.send_events() is not None:
                pass
        except DeviceRevokedError:
            self.agent_state = "revoked"
            self.lock_manager.reset()
            logger.warning(
                "Thiết bị đã bị thu hồi trên Dashboard; ngừng đồng bộ và áp luật. "
                "Chạy scripts\\reset_agent.bat hoặc `python -m agent.service.service --reset` rồi ghép đôi lại bằng mã mới."
            )
        except PolicyIntegrityError as exc:
            logger.error("Từ chối chính sách không toàn vẹn: %s", exc)
        except ApiClientError as exc:
            logger.warning("Không đồng bộ được với server (tiếp tục offline): %s", exc)

    def enforce_once(self, now: float | None = None) -> None:
        """Áp dụng quota, lịch 7x48, cảnh báo/khóa và chặn ứng dụng cho chu kỳ hiện tại."""
        current = time.monotonic() if now is None else now
        state = self.storage.get_device_state()
        if state is None:
            self._flush_active_app(current)
            self.agent_state = "unpaired"
            self.lock_manager.reset()
            self._last_time_status = None
            return
        if state["revoked"]:
            self._flush_active_app(current)
            self.agent_state = "revoked"
            self.lock_manager.reset()
            self._last_time_status = None
            return
        if self._is_offline_expired():
            self._flush_active_app(current)
            self.agent_state = "offline_expired"
            self.lock_manager.reset()
            self._relax_dns_policy()
            return

        policy_entry = self.storage.get_policy()
        if policy_entry is None:
            return

        self.agent_state = "active"
        policy = policy_entry["policy"]
        status = self.time_tracker.tick(policy)
        self._last_time_status = status
        self._track_app_usage(
            current,
            is_active=not status.is_idle
            and not status.is_session_locked
            and not self.lock_manager.is_locked,
            device_id=state["device_id"],
            child_id=state["child_id"],
            policy_id=str(policy_entry["policy_id"]),
        )
        self.lock_manager.evaluate(
            status, policy, state["device_id"], state["child_id"]
        )
        if (current - self._last_app_scan_at) >= self.app_scan_interval_sec:
            self._last_app_scan_at = current
            self.app_blocker.scan_and_enforce(
                policy, state["device_id"], state["child_id"]
            )

    def start(self) -> None:
        self._stop_event.clear()
        self._started_at = time.monotonic()
        self._last_heartbeat_at = 0.0
        self._last_app_scan_at = 0.0
        self.stop_reason = ""
        self.ipc_server.start()
        if self.dns_proxy is not None:
            self.dns_proxy.start(self.on_dns_event)
            state = self.storage.get_device_state()
            cached = self.storage.get_policy()
            if (
                state is not None
                and not state["revoked"]
                and cached is not None
                and not self._is_offline_expired()
            ):
                self._sync_dns_policy(cached["policy"])
        if self.ws_client is not None:
            self.ws_client.start()
        logger.info("OpenGuard Kids Agent đã khởi động (pipe=%s)", self.config.pipe_name)

    def step(self) -> bool:
        """Thực hiện 1 chu kỳ kiểm tra. Trả về False nếu agent phải dừng."""
        if self._stop_event.is_set():
            return False

        now = time.monotonic()
        if self.is_tray_timed_out(now):
            self.stop_reason = "tray_timeout"
            logger.error(
                "Không nhận được tín hiệu tray_alive trong %.1fs — tự dừng service (NT1/F5).",
                self.tray_timeout_sec,
            )
            self.stop()
            return False

        if (now - self._last_heartbeat_at) >= self.config.heartbeat_interval_sec:
            self._last_heartbeat_at = now
            self.sync_once()

        self.enforce_once(now)
        return not self._stop_event.is_set()

    def run_forever(self) -> str:
        self.start()
        try:
            while self.step():
                self._stop_event.wait(self.tick_interval_sec)
        finally:
            self.close()
        return self.stop_reason or "stopped"

    def stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        self._flush_active_app(time.monotonic())
        if self.ws_client is not None and self._owns_ws:
            self.ws_client.stop()
        if self.dns_proxy is not None:
            try:
                self.dns_proxy.stop()
            except Exception:
                logger.exception("Lỗi khi dừng DNS Proxy")
        self.ipc_server.stop()
        if self._owns_client:
            self.api_client.close()
        if self._owns_storage:
            self.storage.close()


def _build_dns_proxy(cfg: AgentConfig) -> DnsProxyProtocol | None:
    if not cfg.dns_enabled:
        return None
    from agent.dns.proxy import DnsProxy

    return DnsProxy(host=cfg.dns_host, port=cfg.dns_port, event_dedupe_sec=2.0)


class OpenGuardKidsService(win32serviceutil.ServiceFramework):
    """Windows Service chính thức chạy dưới LocalSystem."""

    _svc_name_ = "OpenGuardKidsAgent"
    _svc_display_name_ = "OpenGuard Kids Agent"
    _svc_description_ = (
        "Dịch vụ bảo vệ và quản lý thời gian sử dụng máy tính của trẻ em."
    )

    def __init__(self, args: list[str]) -> None:
        super().__init__(args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self._runner: AgentRunner | None = None

    def GetAcceptedControls(self) -> int:
        return (
            super().GetAcceptedControls() | win32service.SERVICE_ACCEPT_SESSIONCHANGE
        )

    def SvcOtherEx(self, control: int, event_type: int, _data: Any) -> None:
        if control == win32service.SERVICE_CONTROL_SESSIONCHANGE and self._runner is not None:
            # 2=CONSOLE_DISCONNECT, 4=REMOTE_DISCONNECT, 6=SESSION_LOGOFF, 7=SESSION_LOCK
            if event_type in (2, 4, 6, 7):
                self._runner.set_session_locked(True)
            # 1=CONSOLE_CONNECT, 3=REMOTE_CONNECT, 5=SESSION_LOGON, 8=SESSION_UNLOCK
            elif event_type in (1, 3, 5, 8):
                self._runner.set_session_locked(False)

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self._runner is not None:
            self._runner.stop()
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self) -> None:
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        cfg = load_config()
        self._runner = AgentRunner(
            cfg,
            apply_acl=True,
            require_tray=True,
            dns_proxy=_build_dns_proxy(cfg),
            wait_for_user_session=True,
        )
        try:
            self._runner.run_forever()
        except Exception as exc:
            servicemanager.LogErrorMsg(f"OpenGuardKidsAgent lỗi: {exc}")
        finally:
            self.ReportServiceStatus(win32service.SERVICE_STOPPED)


def _run_console(
    data_dir: Path | None,
    dns_port: int | None = None,
    no_dns: bool = False,
) -> int:
    cfg = load_config(data_dir=data_dir)
    if no_dns or dns_port is not None:
        from dataclasses import replace

        cfg = replace(
            cfg,
            dns_enabled=False if no_dns else cfg.dns_enabled,
            dns_port=dns_port if dns_port is not None else cfg.dns_port,
        )
    runner = AgentRunner(
        cfg,
        apply_acl=False,
        require_tray=True,
        dns_proxy=_build_dns_proxy(cfg),
    )

    def _sig_handler(_signum: int, _frame: Any) -> None:
        runner.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    reason = runner.run_forever()
    logger.info("Agent đã dừng (%s)", reason)
    return 1 if reason == "tray_timeout" else 0


def _run_reset(data_dir: Path | None) -> int:
    cfg = load_config(data_dir=data_dir)
    if cfg.db_path.exists():
        with AgentStorage(cfg.db_path) as store:
            store.reset_all()
        logger.info("Đã xóa sạch trạng thái cũ trong %s.", cfg.db_path)
    else:
        logger.info("Không tìm thấy %s (trạng thái đã sạch).", cfg.db_path)
    return 0


def _run_enroll(code: str, data_dir: Path | None, reset_first: bool = False) -> int:
    cfg = load_config(data_dir=data_dir)
    with AgentStorage(cfg.db_path) as store, ApiClient(cfg, store) as client:
        if reset_first:
            store.reset_all()
            logger.info("Đã reset agent.db trước khi ghép đôi mã mới.")
        res = client.enroll(
            enroll_code=code,
            device_fingerprint=get_device_fingerprint(),
            device_name=socket.gethostname(),
            os_version=get_os_version(),
        )
        logger.info(
            "Ghép đôi thành công: device_id=%s, child=%s",
            res["device_id"],
            res["child_name"],
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] in ("--console", "--enroll", "--reset"):
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )
        parser = argparse.ArgumentParser(description="OpenGuard Kids Service CLI")
        parser.add_argument("--console", action="store_true", help="Chạy ở chế độ console")
        parser.add_argument("--enroll", metavar="CODE", help="Ghép đôi bằng mã 8 ký tự")
        parser.add_argument("--reset", action="store_true", help="Xóa sạch agent.db cũ trước khi ghép đôi lại")
        parser.add_argument("--data-dir", type=Path, default=None, help="Thư mục dữ liệu")
        parser.add_argument("--dns-port", type=int, default=None, help="Cổng UDP cho DNS Proxy")
        parser.add_argument("--no-dns", action="store_true", help="Tắt DNS Proxy khi chạy console")
        parsed = parser.parse_args(args_list)
        if parsed.enroll:
            return _run_enroll(parsed.enroll, parsed.data_dir, reset_first=parsed.reset)
        if parsed.reset:
            return _run_reset(parsed.data_dir)
        return _run_console(parsed.data_dir, dns_port=parsed.dns_port, no_dns=parsed.no_dns)

    if len(args_list) == 0:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OpenGuardKidsService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0

    win32serviceutil.HandleCommandLine(OpenGuardKidsService)
    return 0


if __name__ == "__main__":
    sys.exit(main())
