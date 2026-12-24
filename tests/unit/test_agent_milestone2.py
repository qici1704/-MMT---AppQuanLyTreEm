"""Kiểm thử Mốc 2: TimeTracker (quota, lịch 7x48, chống lùi giờ), LockManager và AppBlocker."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psutil
import pytest

from agent.service.api_client import ApiClient, compute_policy_hmac
from agent.service.app_blocker import AppBlocker, compute_file_sha256
from agent.service.config import AgentConfig
from agent.service.lock_manager import LockManager
from agent.service.service import AgentRunner
from agent.service.storage import AgentStorage
from agent.service.time_tracker import TimeTracker, is_slot_allowed


def _sample_policy(
    *,
    weekday_minutes: int = 3,
    weekend_minutes: int = 120,
    idle_timeout_sec: int = 300,
    warn_minutes: list[int] | None = None,
    grace_period_sec: int = 60,
    schedule_7x48: list[str] | None = None,
    apps: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "policy_id": "pol_m2",
        "policy_version": 1,
        "child_id": "ch_01",
        "updated_by": "Phụ huynh A",
        "updated_at": "2026-12-13T08:00:00Z",
        "offline_max_days": 7,
        "quota": {
            "weekday_minutes": weekday_minutes,
            "weekend_minutes": weekend_minutes,
            "idle_timeout_sec": idle_timeout_sec,
            "warn_minutes": [10, 5, 1] if warn_minutes is None else warn_minutes,
            "grace_period_sec": grace_period_sec,
        },
        "schedule_7x48": ["1" * 48] * 7 if schedule_7x48 is None else schedule_7x48,
        "apps": {"mode": "blocklist", "rules": []} if apps is None else apps,
        "dns": {"safe_search": True, "always_allow_domains": ["111.gov.vn"]},
    }


def _enroll_and_save_policy(store: AgentStorage, policy: dict[str, Any], synced_at: str) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    store.save_enrollment(
        device_id="dev_01",
        child_id="ch_01",
        child_name="Minh",
        access_token="tok_a",
        refresh_token="tok_r",
        hmac_secret=secret,
        synced_at=synced_at,
    )
    store.save_policy(policy, compute_policy_hmac(policy, secret), verified_at=synced_at)


def test_m2_quota_3_minutes_and_idle_lock_skip(tmp_path: Path):
    mono = 100.0
    # Thứ Hai 2026-12-14 09:00 UTC
    wall = datetime(2026, 12, 14, 9, 0, 0, tzinfo=timezone.utc)
    idle_sec = 0.0
    session_locked = False

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(weekday_minutes=3, weekend_minutes=10)
        _enroll_and_save_policy(store, policy, "2026-12-14T09:00:00Z")
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: idle_sec,
            session_locked_fn=lambda: session_locked,
            local_tz=timezone.utc,
        )

        # Dùng chủ động 60s -> còn 120s
        mono += 60.0
        wall += timedelta(seconds=60)
        st = tracker.tick(policy)
        assert st.quota_used_sec == 60
        assert st.remaining_sec == 120
        assert not st.quota_exceeded

        # Không thao tác > 5 phút (300s) -> không cộng thêm quota
        idle_sec = 305.0
        mono += 120.0
        wall += timedelta(seconds=120)
        st = tracker.tick(policy)
        assert st.is_idle is True
        assert st.quota_used_sec == 60

        # Khóa màn hình Windows -> cũng không cộng thêm quota
        idle_sec = 0.0
        session_locked = True
        mono += 90.0
        wall += timedelta(seconds=90)
        st = tracker.tick(policy)
        assert st.is_session_locked is True
        assert st.quota_used_sec == 60

        # Mở khóa và hoạt động thêm 120s -> đủ 180s (3 phút), hết quota
        session_locked = False
        mono += 120.0
        wall += timedelta(seconds=120)
        st = tracker.tick(policy)
        assert st.quota_used_sec == 180
        assert st.remaining_sec == 0
        assert st.quota_exceeded is True
        assert st.lock_reason == "quota_exceeded"


def test_m2_weekend_quota_and_bonus_minutes(tmp_path: Path):
    mono = 10.0
    # Chủ Nhật 2026-12-13 10:00 UTC
    wall = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(weekday_minutes=30, weekend_minutes=120)
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )
        st = tracker.peek_status(policy)
        assert st.quota_limit_sec == 120 * 60
        tracker.add_bonus_minutes(15)
        st2 = tracker.peek_status(policy)
        assert st2.quota_limit_sec == (120 + 15) * 60


def test_m2_clock_rewind_3_hours_does_not_increase_quota(tmp_path: Path):
    mono = 50.0
    wall = datetime(2026, 12, 14, 1, 0, 0, tzinfo=timezone.utc)

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(weekday_minutes=10)
        _enroll_and_save_policy(store, policy, "2026-12-14T01:00:00Z")
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )

        mono += 120.0
        wall += timedelta(seconds=120)
        st1 = tracker.tick(policy)
        assert st1.quota_used_sec == 120
        assert st1.clock_tamper_detected is False

        # Trẻ lùi đồng hồ Windows 3 giờ (về ngày hôm trước!) để hòng reset/tăng quota.
        wall -= timedelta(hours=3)
        mono += 30.0
        st2 = tracker.tick(policy)
        assert st2.logical_date == "2026-12-14"
        assert st2.quota_used_sec == 150
        assert st2.remaining_sec == 600 - 150
        assert st2.clock_tamper_detected is True

        # Dù chỉnh lại đồng hồ về đúng trước heartbeat, cờ tamper vẫn được chốt cho nhịp heartbeat.
        wall += timedelta(hours=3, seconds=30)
        mono += 5.0
        st3 = tracker.tick(policy)
        assert st3.clock_tamper_detected is True
        tracker.mark_tamper_reported()
        assert tracker.clock_tamper_detected is False

        # Kiểm tra sync_server_time phát hiện lệch > 120s so với server_time.
        assert tracker.sync_server_time("2026-12-14T04:05:00Z") is True
        assert tracker.clock_tamper_detected is True


def test_m2_schedule_7x48_locks_immediately_outside_hours(tmp_path: Path):
    # Thứ Hai slot 18 (09:00) = '1', slot 19 (09:30) = '0'
    row_mon = ("0" * 18) + "1" + ("0" * 29)
    schedule = [row_mon] + ["1" * 48] * 6
    assert is_slot_allowed(schedule, datetime(2026, 12, 14, 9, 15)) is True
    assert is_slot_allowed(schedule, datetime(2026, 12, 14, 9, 30)) is False

    mono = 10.0
    wall = datetime(2026, 12, 14, 9, 29, 58, tzinfo=timezone.utc)
    notifications: list[dict[str, Any]] = []
    lock_calls = 0

    def _fake_lock() -> bool:
        nonlocal lock_calls
        lock_calls += 1
        return True

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(weekday_minutes=90, grace_period_sec=60, schedule_7x48=schedule)
        _enroll_and_save_policy(store, policy, "2026-12-14T09:29:58Z")
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )
        locker = LockManager(
            store,
            notifications.append,
            lock_fn=_fake_lock,
            monotonic_fn=lambda: mono,
        )

        # 09:29:58 vẫn trong khung giờ
        st1 = tracker.tick(policy)
        assert locker.evaluate(st1, policy, "dev_01", "ch_01") is False
        assert lock_calls == 0

        # Sang 09:30:01 (sau 3 giây <= 5s) -> khóa ngay không chờ ân hạn 60s
        mono += 3.0
        st2 = tracker.tick(policy)
        assert st2.in_schedule is False
        assert locker.evaluate(st2, policy, "dev_01", "ch_01") is True
        assert lock_calls == 1
        assert locker.is_locked is True

        batch = store.peek_event_batch()
        assert batch is not None
        assert batch[1][-1]["type"] == "locked"
        assert batch[1][-1]["subject"] == "outside_schedule"


def test_m2_quota_warnings_10_5_1_and_60s_grace_period(tmp_path: Path):
    mono = 0.0
    wall = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)
    notifications: list[dict[str, Any]] = []
    lock_calls = 0

    def _fake_lock() -> bool:
        nonlocal lock_calls
        lock_calls += 1
        return True

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(
            weekday_minutes=12,
            warn_minutes=[10, 5, 1],
            grace_period_sec=60,
        )
        _enroll_and_save_policy(store, policy, "2026-12-14T10:00:00Z")
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )
        locker = LockManager(
            store,
            notifications.append,
            lock_fn=_fake_lock,
            monotonic_fn=lambda: mono,
        )

        # Chạy qua các mốc còn 10 phút, 5 phút, 1 phút
        for step_sec in (120.0, 300.0, 240.0):
            mono += step_sec
            st = tracker.tick(policy)
            assert locker.evaluate(st, policy, "dev_01", "ch_01") is False

        assert [n["minutes_left"] for n in notifications] == [10, 5, 1]

        # Hết 12 phút (còn 0s) -> bắt đầu ân hạn 60s, chưa khóa ngay
        mono += 60.0
        st_end = tracker.tick(policy)
        assert st_end.quota_exceeded is True
        assert locker.evaluate(st_end, policy, "dev_01", "ch_01") is False
        assert locker.in_grace_period is True
        assert lock_calls == 0
        assert notifications[-1]["minutes_left"] == 0
        assert notifications[-1]["grace_sec"] == 60

        # Sau 30s vẫn đang trong ân hạn -> chưa khóa
        mono += 30.0
        st_mid_grace = tracker.tick(policy)
        assert locker.evaluate(st_mid_grace, policy, "dev_01", "ch_01") is False
        assert lock_calls == 0

        # Đủ 60s ân hạn -> khóa phiên Windows
        mono += 30.0
        st_lock = tracker.tick(policy)
        assert locker.evaluate(st_lock, policy, "dev_01", "ch_01") is True
        assert lock_calls == 1
        assert locker.is_locked is True


class _FakeProc:
    def __init__(self, pid: int, name: str, exe: str | None) -> None:
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe}
        self.terminated = False
        self.killed = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        if timeout and not self.terminated:
            raise psutil.TimeoutExpired(timeout)
        return 0

    def kill(self) -> None:
        self.killed = True


def test_m2_app_blocker_matches_renamed_exe_by_sha256_and_explains(tmp_path: Path):
    sample_exe = tmp_path / "study_helper.exe"
    sample_exe.write_bytes(b"MZ-fake-game-binary-payload-v1")
    target_sha = compute_file_sha256(sample_exe)
    assert target_sha == hashlib.sha256(b"MZ-fake-game-binary-payload-v1").hexdigest()

    fake_game = _FakeProc(pid=4321, name="study_helper.exe", exe=str(sample_exe))
    fake_safe = _FakeProc(pid=1111, name="calc.exe", exe=None)
    fake_self = _FakeProc(pid=os.getpid(), name="python.exe", exe=str(sample_exe))
    notifications: list[dict[str, Any]] = []

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(
            apps={
                "mode": "blocklist",
                "rules": [
                    {
                        "name": "game.exe",
                        "sha256": target_sha,
                        "action": "block",
                        "reason": "Trò chơi ngoài giờ cho phép",
                    }
                ],
            }
        )
        blocker = AppBlocker(
            store,
            notifications.append,
            process_iter_fn=lambda _attrs: [fake_self, fake_safe, fake_game],
        )

        blocked = blocker.scan_and_enforce(policy, "dev_01", "ch_01")
        assert len(blocked) == 1
        assert fake_game.terminated is True
        assert fake_safe.terminated is False
        assert fake_self.terminated is False

        # Kiểm tra cache SHA-256 vẫn trả về đúng kết quả khi không đổi mtime/size
        assert blocker.get_exe_sha256(str(sample_exe)) == target_sha

        assert notifications == [
            {
                "op": "notify_block",
                "kind": "app",
                "subject": "study_helper.exe",
                "reason": "Trò chơi ngoài giờ cho phép",
                "rule_owner": "Phụ huynh A",
            }
        ]
        batch = store.peek_event_batch()
        assert batch is not None
        ev = batch[1][0]
        assert ev["type"] == "blocked_app"
        assert ev["subject"] == "study_helper.exe"
        assert ev["policy_id"] == "pol_m2"


def test_m2_runner_stops_enforcing_after_7_days_offline_and_reports_status(tmp_path: Path):
    pipe_name = rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}"
    cfg = AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url="https://127.0.0.1:8443/api/v1",
        cert_sha256="a" * 64,
        pipe_name=pipe_name,
    )
    old_sync = (datetime.now(timezone.utc) - timedelta(days=8)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    with AgentStorage(cfg.db_path) as store:
        policy = _sample_policy(weekday_minutes=5, weekend_minutes=5)
        _enroll_and_save_policy(store, policy, old_sync)

        runner = AgentRunner(
            cfg,
            storage=store,
            require_tray=False,
            app_blocker=AppBlocker(
                store, lambda _n: None, process_iter_fn=lambda _a: []
            ),
        )
        runner.enforce_once(now=10.0)
        assert runner.agent_state == "offline_expired"
        st = runner.get_status()
        assert st["offline_mode"] is True
        assert st["locked"] is False

        # Sau khi sync lại hợp lệ -> áp luật bình thường và trả remaining_sec thật.
        store.update_last_sync()
        runner.enforce_once(now=12.0)
        assert runner.agent_state == "active"
        st2 = runner.get_status()
        assert st2["offline_mode"] is False
        assert st2["remaining_sec"] is not None
        assert st2["remaining_sec"] <= 300


def test_m2_app_blocker_name_match_cooldown_and_runner_reports_tamper(tmp_path: Path):
    mono = 100.0
    wall = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    fake_proc = _FakeProc(pid=5678, name="Game.EXE", exe=None)
    notifications: list[dict[str, Any]] = []

    with AgentStorage(tmp_path / "agent.db") as store:
        policy = _sample_policy(
            apps={
                "mode": "blocklist",
                "rules": [
                    {
                        "name": "game.exe",
                        "sha256": "",
                        "action": "block",
                        "reason": "Chặn theo tên tiến trình",
                    }
                ],
            }
        )
        _enroll_and_save_policy(store, policy, "2026-12-14T12:00:00Z")

        blocker = AppBlocker(
            store,
            notifications.append,
            process_iter_fn=lambda _a: [fake_proc],
            monotonic_fn=lambda: mono,
            block_cooldown_sec=5.0,
        )
        assert len(blocker.scan_and_enforce(policy, "dev_01", "ch_01")) == 1
        # Trong cooldown 5s không bắn trùng sự kiện cho cùng PID
        mono += 1.0
        assert blocker.scan_and_enforce(policy, "dev_01", "ch_01") == []
        assert store.count_events() == 1

        sent_heartbeats: list[dict[str, Any]] = []
        server_now = datetime(2026, 12, 14, 12, 0, 11, tzinfo=timezone.utc)

        class _StubClient:
            def heartbeat(self, **kwargs: Any) -> dict[str, Any]:
                sent_heartbeats.append(kwargs)
                return {
                    "server_time": server_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "latest_policy_version": 1,
                    "pending_commands": [],
                }

            def send_events(self) -> None:
                return None

            def close(self) -> None:
                return None

        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
        )
        cfg = AgentConfig(
            data_dir=tmp_path,
            db_path=tmp_path / "agent.db",
            server_url="https://127.0.0.1:8443/api/v1",
            cert_sha256="a" * 64,
            pipe_name=rf"\\.\pipe\OpenGuardKidsTest_{uuid.uuid4().hex}",
        )
        runner = AgentRunner(
            cfg,
            storage=store,
            api_client=_StubClient(),  # type: ignore[arg-type]
            require_tray=False,
            time_tracker=tracker,
            app_blocker=blocker,
        )

        # Lùi đồng hồ 3 giờ -> enforce_once phát hiện -> sync_once báo lên heartbeat
        wall -= timedelta(hours=3)
        mono += 10.0
        runner.enforce_once(now=mono)
        assert tracker.clock_tamper_detected is True
        runner.sync_once()
        assert sent_heartbeats[-1]["clock_tamper_detected"] is True
        # Đồng hồ vẫn đang lệch 3h so với server_time -> giữ cờ cảnh báo
        assert tracker.clock_tamper_detected is True

        # Sửa lại đồng hồ khớp server_time -> heartbeat tiếp theo báo hết lệch
        wall += timedelta(hours=3)
        mono += 10.0
        server_now += timedelta(seconds=10)
        runner.enforce_once(now=mono)
        assert sent_heartbeats[-1]["clock_tamper_detected"] is True
        runner.sync_once()
        assert sent_heartbeats[-1]["clock_tamper_detected"] is True
        assert tracker.clock_tamper_detected is False


def test_m2_security_hardening_sleep_cap_reboot_floor_allowlist_and_ipc(tmp_path: Path):
    from agent.service.api_client import ApiClient
    from agent.service.ipc_server import IpcServer
    from agent.service.time_tracker import TimeStatus

    # 1. Empty cert_sha256 bị từ chối (F5)
    with AgentStorage(tmp_path / "pin.db") as store:
        cfg_empty = AgentConfig(
            data_dir=tmp_path,
            db_path=tmp_path / "pin.db",
            server_url="https://127.0.0.1:8443/api/v1",
            cert_sha256="",
        )
        with pytest.raises(ValueError):
            ApiClient(cfg_empty, store)

    # 2. IPC từ chối tray_alive từ client không tin cậy
    srv = IpcServer()
    resp = srv._handle_message('{"op": "tray_alive", "idle_sec": 99999}', trusted_tray=False)
    assert resp == {"ok": False, "error": "untrusted_client"}

    # 3. Sleep/Hibernate dt_mono jump bị bỏ qua & reboot lùi đồng hồ dưới last_sync_at bị bắt
    mono = 100.0
    wall = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)  # lùi 1 ngày so với last_sync_at
    with AgentStorage(tmp_path / "clock.db") as store:
        policy = _sample_policy(weekday_minutes=60, weekend_minutes=60)
        _enroll_and_save_policy(store, policy, "2026-12-14T12:00:00Z")
        tracker = TimeTracker(
            store,
            monotonic_fn=lambda: mono,
            wall_clock_fn=lambda: wall,
            idle_sec_fn=lambda: 0.0,
            session_locked_fn=lambda: False,
            local_tz=timezone.utc,
            max_tick_sec=10.0,
        )
        assert tracker.clock_tamper_detected is True
        assert tracker.current_logical_date() == "2026-12-14"

        # Giả lập máy ngủ 2 giờ (dt_mono = 7200s > max_tick_sec=10s) -> không cộng oan vào quota
        mono += 7200.0
        st = tracker.tick(policy)
        assert st.quota_used_sec == 0

    # 4. Allowlist: rule có cả name + sha256 bắt buộc khớp CẢ HAI; tiến trình Tray luôn được bảo vệ
    fake_game = tmp_path / "word.exe"
    fake_game.write_bytes(b"not-real-word")

    class _ProcWithCmd(_FakeProc):
        def __init__(self, pid: int, name: str, exe: str | None, cmd: list[str]) -> None:
            super().__init__(pid=pid, name=name, exe=exe)
            self._cmd = cmd

        def cmdline(self) -> list[str]:
            return self._cmd

    spoofed = _ProcWithCmd(2001, "word.exe", str(fake_game), ["word.exe"])
    tray_proc = _ProcWithCmd(2002, "pythonw.exe", None, ["pythonw.exe", "-m", "agent.tray.tray_app"])
    with AgentStorage(tmp_path / "allow.db") as store:
        policy = _sample_policy(
            apps={
                "mode": "allowlist",
                "rules": [
                    {"name": "word.exe", "sha256": "f" * 64, "action": "allow", "reason": ""},
                ],
            }
        )
        blocker = AppBlocker(
            store,
            lambda _n: None,
            process_iter_fn=lambda _a: [spoofed, tray_proc],
        )
        blocked = blocker.scan_and_enforce(policy, "dev_1", "ch_1")
        assert [b["subject"] for b in blocked] == ["word.exe"]
        assert spoofed.terminated is True
        assert tray_proc.terminated is False

    # 5. LockManager.unlock_override giữ mở khóa không bị khóa lại ngay sau 1 giây
    t_mono = 50.0
    lock_calls = 0

    def _lock() -> bool:
        nonlocal lock_calls
        lock_calls += 1
        return True

    with AgentStorage(tmp_path / "lock.db") as store:
        lm = LockManager(store, lambda _n: None, lock_fn=_lock, monotonic_fn=lambda: t_mono)
        lm.unlock_override(grace_sec=300.0)
        outside_status = TimeStatus(
            logical_date="2026-12-14",
            quota_limit_sec=3600,
            quota_used_sec=0,
            remaining_sec=3600,
            in_schedule=False,
            quota_exceeded=False,
            must_lock=True,
            lock_reason="outside_schedule",
            is_idle=False,
            is_session_locked=False,
            clock_tamper_detected=False,
        )
        t_mono = 55.0
        assert lm.evaluate(outside_status, _sample_policy(), "dev_1", "ch_1") is False
        assert lock_calls == 0
        t_mono = 400.0
        assert lm.evaluate(outside_status, _sample_policy(), "dev_1", "ch_1") is True
        assert lock_calls == 1

