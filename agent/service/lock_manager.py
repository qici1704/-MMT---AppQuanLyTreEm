"""Cảnh báo sắp hết giờ (10/5/1 phút), ân hạn 60 giây và khóa phiên Windows (F1, NT6)."""

from __future__ import annotations

import ctypes
import logging
import threading
import time
from typing import Any, Callable

import win32ts

from .storage import AgentStorage, utc_now_iso
from .time_tracker import TimeStatus

logger = logging.getLogger(__name__)


def lock_workstation_win32() -> bool:
    """Khóa màn hình Windows mà không chặn chức năng khẩn cấp của hệ điều hành (NT6)."""
    try:
        if ctypes.windll.user32.LockWorkStation():
            return True
    except Exception:
        logger.debug("LockWorkStation() không khả dụng trong phiên hiện tại", exc_info=True)

    # Khi chạy dưới Windows Service (Session 0), ngắt kết nối phiên console để đưa về màn hình khóa.
    try:
        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid != 0xFFFFFFFF:
            win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, False)
            return True
    except Exception:
        logger.exception("Không thể khóa phiên console qua WTSDisconnectSession")
    return False


class LockManager:
    """Quản lý cảnh báo quota, khoảng ân hạn lưu bài và khóa màn hình theo lịch/quota."""

    def __init__(
        self,
        storage: AgentStorage,
        notify_fn: Callable[[dict[str, Any]], None],
        *,
        lock_fn: Callable[[], bool] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        lock_retry_cooldown_sec: float = 5.0,
    ) -> None:
        self.storage = storage
        self._notify_fn = notify_fn
        self._lock_fn = lock_fn or lock_workstation_win32
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._lock_retry_cooldown_sec = lock_retry_cooldown_sec

        self._lock = threading.RLock()
        self._warned_date = ""
        self._warned_minutes: set[int] = set()
        self._grace_started_mono: float | None = None
        self._locked_by_policy = False
        self._remote_locked = False
        self._last_lock_attempt_mono: float | None = None
        self._override_until_mono: float = 0.0
        self.lock_reason = ""

    @property
    def in_grace_period(self) -> bool:
        return self._grace_started_mono is not None and not self.is_locked

    @property
    def is_locked(self) -> bool:
        return self._locked_by_policy or self._remote_locked

    def reset(self) -> None:
        """Hủy trạng thái khóa và ân hạn (ví dụ khi offline quá 7 ngày hoặc thiết bị bị thu hồi)."""
        with self._lock:
            self._grace_started_mono = None
            self._locked_by_policy = False
            self._remote_locked = False
            self._last_lock_attempt_mono = None
            self._override_until_mono = 0.0
            self.lock_reason = ""

    def force_lock(
        self,
        *,
        policy_id: str,
        device_id: str,
        child_id: str,
        quota_used_sec: int = 0,
        reason: str = "remote_lock_now",
    ) -> bool:
        """Khóa phiên Windows ngay lập tức theo lệnh khẩn từ phụ huynh (<= 5s)."""
        with self._lock:
            now_mono = self._monotonic_fn()
            self._grace_started_mono = None
            self._override_until_mono = 0.0
            self._remote_locked = True
            self._locked_by_policy = True
            self.lock_reason = reason
            self._last_lock_attempt_mono = now_mono
            locked = bool(self._lock_fn())
            if locked:
                self._enqueue_event(
                    device_id=device_id,
                    child_id=child_id,
                    policy_id=policy_id,
                    event_type="locked",
                    subject=reason,
                    duration_sec=quota_used_sec,
                )
                logger.info("Đã thực thi lệnh khóa khẩn cấp (lý do=%s)", reason)
            return locked

    def unlock_override(self, grace_sec: float = 900.0) -> None:
        """Mở trạng thái khóa từ xa và tạm miễn khóa lại trong grace_sec khi phụ huynh mở khóa."""
        with self._lock:
            self._grace_started_mono = None
            self._locked_by_policy = False
            self._remote_locked = False
            self._last_lock_attempt_mono = None
            self._override_until_mono = self._monotonic_fn() + max(0.0, float(grace_sec))
            self.lock_reason = ""

    def _enqueue_event(
        self,
        device_id: str,
        child_id: str,
        policy_id: str,
        event_type: str,
        subject: str,
        duration_sec: int,
    ) -> None:
        self.storage.enqueue_event(
            {
                "ts": utc_now_iso(),
                "device_id": device_id,
                "child_id": child_id,
                "type": event_type,
                "subject": subject,
                "duration_sec": int(duration_sec),
                "policy_id": policy_id,
            }
        )

    def _handle_warnings(
        self,
        status: TimeStatus,
        policy: dict[str, Any],
        device_id: str,
        child_id: str,
    ) -> None:
        if self._warned_date != status.logical_date:
            self._warned_date = status.logical_date
            self._warned_minutes.clear()

        # Nếu được cộng thêm giờ, mở lại các mốc cảnh báo cao hơn thời lượng còn lại mới.
        self._warned_minutes = {
            m for m in self._warned_minutes if status.remaining_sec <= m * 60
        }

        if not status.in_schedule or status.quota_exceeded or status.remaining_sec <= 0:
            return

        quota_cfg = policy.get("quota") or {}
        raw_warns = quota_cfg.get("warn_minutes", [10, 5, 1])
        grace_sec = int(quota_cfg.get("grace_period_sec", 60))
        thresholds = sorted({int(m) for m in raw_warns if int(m) > 0}, reverse=True)
        if not thresholds:
            return
        smallest = thresholds[-1]
        eligible = [
            m
            for m in thresholds
            if (m * 60 < status.quota_limit_sec)
            or (m == smallest and status.quota_limit_sec >= m * 60)
        ]

        crossed = [
            m
            for m in eligible
            if m not in self._warned_minutes and status.remaining_sec <= m * 60
        ]
        if not crossed:
            return

        self._warned_minutes.update(crossed)
        urgent = min(crossed)
        self._notify_fn(
            {
                "op": "quota_warning",
                "minutes_left": urgent,
                "grace_sec": grace_sec,
            }
        )
        self._enqueue_event(
            device_id=device_id,
            child_id=child_id,
            policy_id=str(policy.get("policy_id", "")),
            event_type="quota_warning",
            subject=f"{urgent}m",
            duration_sec=status.remaining_sec,
        )

    def _execute_lock(
        self,
        now_mono: float,
        reason: str,
        status: TimeStatus,
        policy_id: str,
        device_id: str,
        child_id: str,
    ) -> bool:
        self._locked_by_policy = True
        self.lock_reason = reason
        if status.is_session_locked:
            return False
        if (
            self._last_lock_attempt_mono is not None
            and (now_mono - self._last_lock_attempt_mono) < self._lock_retry_cooldown_sec
        ):
            return False

        self._last_lock_attempt_mono = now_mono
        locked = bool(self._lock_fn())
        if locked:
            self._enqueue_event(
                device_id=device_id,
                child_id=child_id,
                policy_id=policy_id,
                event_type="locked",
                subject=reason,
                duration_sec=status.quota_used_sec,
            )
            logger.info("Đã khóa phiên Windows (lý do=%s)", reason)
        return locked

    def evaluate(
        self,
        status: TimeStatus,
        policy: dict[str, Any],
        device_id: str,
        child_id: str,
    ) -> bool:
        """Đánh giá cảnh báo/ân hạn/khóa. Trả về True nếu vừa thực hiện khóa màn hình."""
        with self._lock:
            now_mono = self._monotonic_fn()
            policy_id = str(policy.get("policy_id", ""))
            quota_cfg = policy.get("quota") or {}
            grace_sec = max(0, int(quota_cfg.get("grace_period_sec", 60)))

            self._handle_warnings(status, policy, device_id, child_id)

            if self._remote_locked:
                return self._execute_lock(
                    now_mono,
                    self.lock_reason or "remote_lock_now",
                    status,
                    policy_id,
                    device_id,
                    child_id,
                )

            if not status.must_lock:
                self.reset()
                return False

            if now_mono < self._override_until_mono:
                return False

            # Ngoài khung giờ 7x48: khóa ngay (<= 5s theo F1), không chờ ân hạn 60s.
            if status.lock_reason == "outside_schedule":
                self._grace_started_mono = None
                return self._execute_lock(
                    now_mono, "outside_schedule", status, policy_id, device_id, child_id
                )

            # Hết quota ngày: cho ân hạn 60s để lưu bài trước khi khóa.
            if self._locked_by_policy or grace_sec == 0:
                return self._execute_lock(
                    now_mono, "quota_exceeded", status, policy_id, device_id, child_id
                )

            if self._grace_started_mono is None:
                self._grace_started_mono = now_mono
                self.lock_reason = "grace_period"
                self._notify_fn(
                    {
                        "op": "quota_warning",
                        "minutes_left": 0,
                        "grace_sec": grace_sec,
                    }
                )
                return False

            if (now_mono - self._grace_started_mono) >= grace_sec:
                return self._execute_lock(
                    now_mono, "quota_exceeded", status, policy_id, device_id, child_id
                )
            return False
