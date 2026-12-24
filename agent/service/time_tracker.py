"""Theo dõi thời gian sử dụng thực (monotonic), lịch 7x48 và phát hiện chỉnh đồng hồ (F1, M6)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, Callable

import win32ts

from .config import CLOCK_DRIFT_WARN_SEC
from .storage import AgentStorage, parse_utc_iso

logger = logging.getLogger(__name__)

_DESKTOP_SWITCHDESKTOP = 0x0100
_WTS_SESSION_INFO_EX = 25


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.UINT), ("dwTime", wt.DWORD)]


class _WTSINFOEX_LEVEL1_W(ctypes.Structure):
    _fields_ = [
        ("SessionId", wt.ULONG),
        ("SessionState", ctypes.c_int),
        ("SessionFlags", wt.LONG),
        ("WinStationName", wt.WCHAR * 33),
        ("UserName", wt.WCHAR * 21),
        ("DomainName", wt.WCHAR * 18),
        ("LogonTime", ctypes.c_int64),
        ("ConnectTime", ctypes.c_int64),
        ("DisconnectTime", ctypes.c_int64),
        ("LastInputTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("IncomingBytes", wt.DWORD),
        ("OutgoingBytes", wt.DWORD),
        ("IncomingFrames", wt.DWORD),
        ("OutgoingFrames", wt.DWORD),
        ("IncomingCompressedBytes", wt.DWORD),
        ("OutgoingCompressedBytes", wt.DWORD),
    ]


class _WTSINFOEXW(ctypes.Structure):
    _fields_ = [("Level", wt.DWORD), ("Data", _WTSINFOEX_LEVEL1_W)]


def get_idle_seconds() -> float:
    """Trả về số giây người dùng không thao tác chuột/bàn phím trong phiên hiện tại."""
    lii = _LASTINPUTINFO(cbSize=ctypes.sizeof(_LASTINPUTINFO))
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
        return 0.0
    tick = ctypes.windll.kernel32.GetTickCount()
    elapsed_ms = (tick - lii.dwTime) & 0xFFFFFFFF
    return elapsed_ms / 1000.0


def is_windows_session_locked() -> bool:
    """Kiểm tra phiên console Windows hiện tại có đang khóa hay không."""
    try:
        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:
            return True
        state = win32ts.WTSQuerySessionInformation(
            win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSConnectState
        )
        if state != win32ts.WTSActive:
            return True
    except Exception:
        return False

    wts = ctypes.windll.wtsapi32
    ptr = ctypes.c_void_p()
    size = wt.DWORD()
    if wts.WTSQuerySessionInformationW(0, sid, _WTS_SESSION_INFO_EX, ctypes.byref(ptr), ctypes.byref(size)):
        try:
            info = ctypes.cast(ptr, ctypes.POINTER(_WTSINFOEXW)).contents
            # WTS_SESSIONSTATE_LOCK == 0 trên Windows 7/10/11.
            return info.Data.SessionFlags == 0
        finally:
            wts.WTSFreeMemory(ptr)

    # Ở phiên người dùng thường, WTSSessionInfoEx có thể bị từ chối quyền; kiểm tra input desktop.
    desktop = ctypes.windll.user32.OpenInputDesktop(0, False, _DESKTOP_SWITCHDESKTOP)
    if not desktop:
        return True
    ctypes.windll.user32.CloseDesktop(desktop)
    return False


def is_slot_allowed(schedule_7x48: Any, local_dt: datetime) -> bool:
    """Kiểm tra slot 30 phút hiện tại trong ma trận lịch 7x48 ('1' = cho phép, '0' = khóa)."""
    if not isinstance(schedule_7x48, list) or not schedule_7x48:
        return True
    row_raw = schedule_7x48[local_dt.weekday() % len(schedule_7x48)]
    if not isinstance(row_raw, str) or len(row_raw) != 48:
        return True
    slot = local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)
    return row_raw[slot] == "1"


@dataclass(frozen=True)
class TimeStatus:
    """Ảnh chụp trạng thái quota, lịch 7x48 và đồng hồ tại một nhịp kiểm tra."""

    logical_date: str
    quota_limit_sec: int
    quota_used_sec: int
    remaining_sec: int
    in_schedule: bool
    quota_exceeded: bool
    must_lock: bool
    lock_reason: str
    is_idle: bool
    is_session_locked: bool
    clock_tamper_detected: bool


class TimeTracker:
    """Đếm thời gian sử dụng bằng đồng hồ đơn điệu, bỏ qua rảnh/khóa và chống lùi giờ."""

    def __init__(
        self,
        storage: AgentStorage,
        *,
        monotonic_fn: Callable[[], float] | None = None,
        wall_clock_fn: Callable[[], datetime] | None = None,
        idle_sec_fn: Callable[[], float] | None = None,
        session_locked_fn: Callable[[], bool] | None = None,
        local_tz: tzinfo | None = None,
        clock_drift_warn_sec: int = CLOCK_DRIFT_WARN_SEC,
        initial_server_time: str | None = None,
        max_tick_sec: float | None = None,
    ) -> None:
        import time

        self._lock = threading.RLock()
        self.storage = storage
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._wall_clock_fn = wall_clock_fn or (lambda: datetime.now(timezone.utc))
        self._idle_sec_fn = idle_sec_fn or get_idle_seconds
        self._session_locked_fn = session_locked_fn or is_windows_session_locked
        self._local_tz = local_tz
        self.clock_drift_warn_sec = clock_drift_warn_sec
        self._max_tick_sec = max_tick_sec

        now_mono = self._monotonic_fn()
        now_wall = self._ensure_utc(self._wall_clock_fn())
        self._last_mono = now_mono
        self._last_wall = now_wall
        self._pending_sec = 0.0

        self._tamper_active = False
        self._tamper_latched = False

        if initial_server_time:
            base_utc = parse_utc_iso(initial_server_time)
        else:
            base_utc = now_wall
            state = self.storage.get_device_state()
            if state and state.get("last_sync_at"):
                try:
                    last_sync_dt = parse_utc_iso(str(state["last_sync_at"]))
                    if now_wall < last_sync_dt - timedelta(seconds=self.clock_drift_warn_sec):
                        base_utc = last_sync_dt
                        self._record_tamper(
                            "đồng hồ hệ thống lùi trước mốc đồng bộ gần nhất",
                            still_drifted=True,
                        )
                except ValueError:
                    pass
        self._trusted_utc = base_utc
        self._trusted_mono = now_mono

        self._bonus_date = ""
        self._bonus_sec = 0
        self._scm_session_locked: bool | None = None
        self._tray_idle_sec: float | None = None
        self._tray_idle_at_mono: float | None = None

    @staticmethod
    def _ensure_utc(dt: datetime) -> datetime:
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    def _to_local(self, utc_dt: datetime) -> datetime:
        return utc_dt.astimezone(self._local_tz)

    def trusted_utc_now(self, now_mono: float | None = None) -> datetime:
        current_mono = self._monotonic_fn() if now_mono is None else now_mono
        return self._trusted_utc + timedelta(seconds=max(0.0, current_mono - self._trusted_mono))

    def current_logical_date(self, now_mono: float | None = None) -> str:
        """Trả về ngày hiện tại (YYYY-MM-DD) theo đồng hồ tin cậy để tránh lùi ngày reset quota."""
        return self._to_local(self.trusted_utc_now(now_mono)).strftime("%Y-%m-%d")

    def set_scm_session_locked(self, locked: bool) -> None:
        """Cập nhật trạng thái khóa màn hình từ sự kiện SERVICE_CONTROL_SESSIONCHANGE."""
        self._scm_session_locked = locked

    def update_tray_idle(self, idle_sec: float) -> None:
        """Nhận thời gian rảnh từ Tray (hữu ích khi Service chạy ở Session 0)."""
        self._tray_idle_sec = max(0.0, float(idle_sec))
        self._tray_idle_at_mono = self._monotonic_fn()

    def sync_server_time(self, server_time_iso: str) -> bool:
        """Đối chiếu đồng hồ hệ thống với server_time; trả về True nếu phát hiện lệch giờ."""
        now_mono = self._monotonic_fn()
        server_utc = parse_utc_iso(server_time_iso)
        wall_utc = self._ensure_utc(self._wall_clock_fn())

        self._trusted_utc = server_utc
        self._trusted_mono = now_mono
        self._last_wall = wall_utc

        drift = abs((wall_utc - server_utc).total_seconds())
        if drift > self.clock_drift_warn_sec:
            self._record_tamper(
                f"Đồng hồ hệ thống lệch {drift:.0f}s so với server_time"
            )
            return True
        self._tamper_active = False
        return False

    def add_bonus_minutes(self, minutes: int, now_mono: float | None = None) -> int:
        """Cộng thêm phút sử dụng trong ngày (từ lệnh add_time)."""
        if minutes <= 0:
            return self._bonus_sec
        logical_date = self._to_local(self.trusted_utc_now(now_mono)).strftime("%Y-%m-%d")
        if self._bonus_date != logical_date:
            self._bonus_date = logical_date
            self._bonus_sec = 0
        self._bonus_sec += minutes * 60
        return self._bonus_sec

    @property
    def clock_tamper_detected(self) -> bool:
        return self._tamper_active or self._tamper_latched

    def mark_tamper_reported(self) -> None:
        """Xóa cờ chốt sau khi đã gửi thành công trong POST /heartbeat."""
        self._tamper_latched = False

    def _record_tamper(self, reason: str, *, still_drifted: bool = True) -> None:
        if not self._tamper_active and not self._tamper_latched:
            logger.warning("Phát hiện chỉnh đồng hồ hệ thống (M6): %s", reason)
        self._tamper_active = still_drifted
        self._tamper_latched = True

    def _check_wall_clock_tamper(self, now_mono: float, dt_mono: float) -> None:
        wall_utc = self._ensure_utc(self._wall_clock_fn())
        trusted_utc = self.trusted_utc_now(now_mono)
        step_wall = (wall_utc - self._last_wall).total_seconds()
        step_drift = abs(step_wall - dt_mono)
        abs_drift = abs((wall_utc - trusted_utc).total_seconds())

        self._last_wall = wall_utc
        still_drifted = abs_drift > self.clock_drift_warn_sec
        if still_drifted or step_drift > self.clock_drift_warn_sec:
            self._record_tamper(
                f"nhảy giờ={step_wall - dt_mono:+.0f}s, lệch chuẩn={abs_drift:.0f}s",
                still_drifted=still_drifted,
            )
        else:
            self._tamper_active = False

    def _current_idle_seconds(self, now_mono: float) -> float:
        if (
            self._tray_idle_sec is not None
            and self._tray_idle_at_mono is not None
            and (now_mono - self._tray_idle_at_mono) <= 30.0
        ):
            return self._tray_idle_sec + max(0.0, now_mono - self._tray_idle_at_mono)
        return self._idle_sec_fn()

    def _is_locked_now(self) -> bool:
        if self._scm_session_locked is not None:
            return self._scm_session_locked
        return self._session_locked_fn()

    def _compute_limit_sec(self, policy: dict[str, Any], local_dt: datetime) -> int:
        quota_cfg = policy.get("quota") or {}
        is_weekend = local_dt.weekday() >= 5
        minutes = int(
            quota_cfg.get("weekend_minutes", 120)
            if is_weekend
            else quota_cfg.get("weekday_minutes", 90)
        )
        logical_date = local_dt.strftime("%Y-%m-%d")
        bonus = self._bonus_sec if self._bonus_date == logical_date else 0
        return max(0, minutes * 60 + bonus)

    def _build_status(
        self,
        policy: dict[str, Any],
        local_dt: datetime,
        used_sec: int,
        is_idle: bool,
        is_session_locked: bool,
    ) -> TimeStatus:
        logical_date = local_dt.strftime("%Y-%m-%d")
        limit_sec = self._compute_limit_sec(policy, local_dt)
        remaining_sec = max(0, limit_sec - used_sec)
        in_sched = is_slot_allowed(policy.get("schedule_7x48"), local_dt)
        quota_exceeded = remaining_sec <= 0
        must_lock = (not in_sched) or quota_exceeded
        if not in_sched:
            lock_reason = "outside_schedule"
        elif quota_exceeded:
            lock_reason = "quota_exceeded"
        else:
            lock_reason = ""
        return TimeStatus(
            logical_date=logical_date,
            quota_limit_sec=limit_sec,
            quota_used_sec=used_sec,
            remaining_sec=remaining_sec,
            in_schedule=in_sched,
            quota_exceeded=quota_exceeded,
            must_lock=must_lock,
            lock_reason=lock_reason,
            is_idle=is_idle,
            is_session_locked=is_session_locked,
            clock_tamper_detected=self.clock_tamper_detected,
        )

    def peek_status(self, policy: dict[str, Any]) -> TimeStatus:
        """Xem trạng thái quota/lịch hiện tại mà không cộng thêm giây."""
        with self._lock:
            now_mono = self._monotonic_fn()
            local_dt = self._to_local(self.trusted_utc_now(now_mono))
            logical_date = local_dt.strftime("%Y-%m-%d")
            used_sec = self.storage.get_quota_used(logical_date)
            idle_timeout = int((policy.get("quota") or {}).get("idle_timeout_sec", 300))
            is_idle = self._current_idle_seconds(now_mono) >= idle_timeout
            is_locked = self._is_locked_now()
            return self._build_status(policy, local_dt, used_sec, is_idle, is_locked)

    def tick(self, policy: dict[str, Any]) -> TimeStatus:
        """Cập nhật thời gian sử dụng thực tế trong 1 chu kỳ dựa trên monotonic clock."""
        with self._lock:
            now_mono = self._monotonic_fn()
            dt_mono = max(0.0, now_mono - self._last_mono)
            self._last_mono = now_mono

            self._check_wall_clock_tamper(now_mono, dt_mono)

            local_dt = self._to_local(self.trusted_utc_now(now_mono))
            logical_date = local_dt.strftime("%Y-%m-%d")
            if self._bonus_date and self._bonus_date != logical_date:
                self._bonus_date = logical_date
                self._bonus_sec = 0

            quota_cfg = policy.get("quota") or {}
            idle_timeout = int(quota_cfg.get("idle_timeout_sec", 300))
            idle_sec = self._current_idle_seconds(now_mono)
            is_idle = idle_sec >= idle_timeout
            is_session_locked = self._is_locked_now()

            # Bỏ qua bước nhảy monotonic bất thường (ví dụ máy vừa thức dậy từ Sleep/Hibernate).
            counted_dt = (
                0.0
                if (self._max_tick_sec is not None and dt_mono > self._max_tick_sec)
                else dt_mono
            )

            if not is_session_locked and not is_idle and counted_dt > 0:
                self._pending_sec += counted_dt
                whole_sec = int(self._pending_sec)
                if whole_sec > 0:
                    self._pending_sec -= whole_sec
                    used_sec = self.storage.add_quota_used(whole_sec, logical_date)
                else:
                    used_sec = self.storage.get_quota_used(logical_date)
            else:
                used_sec = self.storage.get_quota_used(logical_date)

            return self._build_status(policy, local_dt, used_sec, is_idle, is_session_locked)
