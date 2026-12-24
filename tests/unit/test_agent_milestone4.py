"""Kiểm thử Mốc 4: Tray UI cho trẻ (NT1, NT3, NT4, NT5) và child_report_url."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from agent.service.config import AgentConfig
from agent.service.ipc_server import IpcServer
from agent.service.service import AgentRunner, build_child_report_url
from agent.service.storage import AgentStorage
from agent.tray.tray_app import (
    TRANSPARENCY_TEXT,
    TrayApp,
    format_remaining_time,
    format_status_summary,
    format_submit_result,
    normalize_domain_input,
)


def _make_config(tmp_path: Path, server_url: str) -> AgentConfig:
    return AgentConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url=server_url,
        cert_sha256="a" * 64,
        pipe_name=rf"\\.\pipe\OpenGuardKidsM4_{uuid.uuid4().hex}",
    )


def test_m4_child_report_url_derived_from_server_url(tmp_path: Path) -> None:
    assert (
        build_child_report_url("https://localhost:8443/api/v1")
        == "https://localhost:8443/child/report"
    )
    assert (
        build_child_report_url("https://ogk.local:9443/prefix/api/v1/")
        == "https://ogk.local:9443/prefix/child/report"
    )
    assert (
        build_child_report_url("https://ogk.local:8443")
        == "https://ogk.local:8443/child/report"
    )

    cfg = _make_config(tmp_path, "https://192.168.1.50:8443/api/v1")
    with AgentStorage(cfg.db_path) as store:
        runner = AgentRunner(cfg, storage=store, require_tray=False, enable_ws=False)
        try:
            status = runner.get_status()
            assert status["child_report_url"] == "https://192.168.1.50:8443/child/report"
            assert set(status.keys()) == {
                "enrolled",
                "revoked",
                "agent_state",
                "policy_version",
                "offline_mode",
                "remaining_sec",
                "quota_limit_sec",
                "locked",
                "in_grace_period",
                "clock_tamper_detected",
                "child_report_url",
            }
        finally:
            runner.close()


def test_m4_child_report_url_supports_config_override(tmp_path: Path) -> None:
    @dataclass(frozen=True)
    class _OverrideConfig(AgentConfig):
        child_report_url: str = "https://custom.local:8443/tre-em/bao-cao"

    cfg = _OverrideConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "agent.db",
        server_url="https://192.168.1.50:8443/api/v1",
        cert_sha256="a" * 64,
        pipe_name=rf"\\.\pipe\OpenGuardKidsM4_{uuid.uuid4().hex}",
    )
    with AgentStorage(cfg.db_path) as store:
        runner = AgentRunner(cfg, storage=store, require_tray=False, enable_ws=False)
        try:
            assert (
                runner.get_status()["child_report_url"]
                == "https://custom.local:8443/tre-em/bao-cao"
            )
        finally:
            runner.close()


def test_m4_format_remaining_time_and_offline_mode_status() -> None:
    assert format_remaining_time(4500) == "1 giờ 15 phút"
    assert format_remaining_time(2700) == "45 phút"
    assert format_remaining_time(3600) == "1 giờ"
    assert format_remaining_time(45) == "45 giây"
    assert format_remaining_time(0) == "0 phút"
    assert format_remaining_time(None) == "Chưa có dữ liệu"

    summary = format_status_summary(
        {
            "ok": True,
            "enrolled": True,
            "revoked": False,
            "agent_state": "offline_expired",
            "offline_mode": True,
            "remaining_sec": 4500,
            "locked": False,
            "in_grace_period": True,
            "clock_tamper_detected": False,
            "child_report_url": "https://localhost:8443/child/report",
        }
    )
    assert summary["connected"] is True
    assert summary["remaining_text"] == "1 giờ 15 phút"
    assert summary["offline_mode"] is True
    assert any("7 ngày" in w and "tạm ngừng" in w for w in summary["warnings"])
    assert any("ân hạn" in w.lower() for w in summary["warnings"])

    disconnected = format_status_summary(None)
    assert disconnected["connected"] is False
    assert "Không kết nối" in disconnected["pairing_text"]


def test_m4_submit_requests_schema_normalization_and_error_handling() -> None:
    assert normalize_domain_input("https://sub.khoahoc.edu.vn/bai-hoc?id=1") == "khoahoc.edu.vn"
    assert normalize_domain_input("game.example.com:8443/play") == "example.com"
    assert normalize_domain_input("not a domain!") == ""

    sent_payloads: list[dict[str, Any]] = []

    def _ok_send(payload: dict[str, Any], _pipe: str) -> dict[str, Any]:
        sent_payloads.append(payload)
        return {"ok": True, "request_id": "req_01", "status": "pending"}

    tray = TrayApp(send_fn=_ok_send)

    # 1. Xin thêm giờ
    res_time = tray.submit_extra_time_request(15, "  Em cần nộp bài Toán  ")
    assert res_time["ok"] is True
    assert sent_payloads[-1] == {
        "op": "submit_request",
        "type": "extra_time",
        "subject": "15",
        "message": "Em cần nộp bài Toán",
    }
    ok_flag, ok_msg = format_submit_result(res_time)
    assert ok_flag is True
    assert "req_01" in ok_msg

    # 2. Xin mở chặn tên miền (nhập URL dài -> chỉ gửi SLD theo NT2/NT3)
    res_dom = tray.submit_unblock_domain_request(
        "https://portal.moet.gov.vn/tai-lieu/123",
        "Trang học liệu của trường",
    )
    assert res_dom["ok"] is True
    assert sent_payloads[-1] == {
        "op": "submit_request",
        "type": "unblock_domain",
        "subject": "moet.gov.vn",
        "message": "Trang học liệu của trường",
    }

    # 3. Kiểm tra validate đầu vào sai (không gọi send_fn)
    before_count = len(sent_payloads)
    bad_mins = tray.submit_extra_time_request("abc", "xin")
    assert bad_mins["ok"] is False
    bad_dom = tray.submit_unblock_domain_request("khong_hop_le", "xin")
    assert bad_dom["ok"] is False
    assert len(sent_payloads) == before_count

    # 4. Server trả lỗi nghiệp vụ
    tray_server_err = TrayApp(
        send_fn=lambda _p, _pipe: {"ok": False, "error": "Thiết bị chưa ghép đôi"}
    )
    err_resp = tray_server_err.submit_extra_time_request(15, "Xin thêm")
    assert err_resp["ok"] is False
    ok_flag, err_msg = format_submit_result(err_resp)
    assert ok_flag is False
    assert "Thiết bị chưa ghép đôi" in err_msg

    # 5. Mất kết nối Named Pipe
    def _broken_pipe(_p: dict[str, Any], _pipe: str) -> dict[str, Any]:
        raise OSError("Broken pipe")

    tray_pipe_err = TrayApp(send_fn=_broken_pipe)
    pipe_resp = tray_pipe_err.submit_unblock_domain_request("example.com", "Học bài")
    assert pipe_resp["ok"] is False
    assert "Không kết nối được" in pipe_resp["error"]


def test_m4_notifications_trigger_toast_and_dialogs_with_reason_and_owner() -> None:
    pipe_name = rf"\\.\pipe\OpenGuardKidsM4Notif_{uuid.uuid4().hex}"
    dialogs: list[tuple[str, dict[str, Any]]] = []

    server = IpcServer(
        pipe_name=pipe_name,
        status_provider=lambda: {
            "enrolled": True,
            "agent_state": "active",
            "child_report_url": "https://localhost:8443/child/report",
        },
    )
    server.start()
    try:
        server.push_notification(
            {
                "op": "notify_block",
                "kind": "app",
                "subject": "game.exe",
                "reason": "Trò chơi ngoài giờ cho phép",
                "rule_owner": "Phụ huynh A",
            }
        )
        server.push_notification(
            {
                "op": "notify_block",
                "kind": "domain",
                "subject": "example-social.test",
                "reason": "Thuộc nhóm Mạng xã hội",
                "rule_owner": "Mẹ Lan",
            }
        )
        server.push_notification(
            {"op": "quota_warning", "minutes_left": 5, "grace_sec": 60}
        )
        server.push_notification(
            {
                "op": "request_resolved",
                "request_id": "req_01",
                "status": "approved",
                "parent_reply": "Mẹ đồng ý thêm 15 phút",
            }
        )

        tray = TrayApp(
            pipe_name=pipe_name,
            dialog_fn=lambda kind, payload: dialogs.append((kind, payload)),
        )
        fake_icon = MagicMock()
        tray._icon = fake_icon

        resp = tray.send_alive_once()
        assert resp is not None
        assert resp["ok"] is True
        assert fake_icon.notify.call_count == 4
        assert len(dialogs) == 4

        assert dialogs[0] == (
            "notify_block",
            {
                "kind": "app",
                "subject": "game.exe",
                "reason": "Trò chơi ngoài giờ cho phép",
                "rule_owner": "Phụ huynh A",
            },
        )
        assert dialogs[1] == (
            "notify_block",
            {
                "kind": "domain",
                "subject": "example-social.test",
                "reason": "Thuộc nhóm Mạng xã hội",
                "rule_owner": "Mẹ Lan",
            },
        )
        assert dialogs[2][0] == "quota_warning"
        assert dialogs[2][1]["minutes_left"] == 5
        assert dialogs[2][1]["grace_sec"] == 60
        assert dialogs[3][0] == "request_resolved"
        assert dialogs[3][1]["status"] == "approved"
        assert dialogs[3][1]["parent_reply"] == "Mẹ đồng ý thêm 15 phút"
    finally:
        server.stop()


def test_m4_open_child_report_and_transparency_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened_urls: list[str] = []
    monkeypatch.setattr(
        "agent.tray.tray_app.webbrowser.open",
        lambda url: opened_urls.append(url) or True,
    )

    tray = TrayApp(
        send_fn=lambda _p, _pipe: {
            "ok": True,
            "child_report_url": "https://10.0.0.5:8443/child/report",
        }
    )
    ok, url = tray.open_child_report()
    assert ok is True
    assert url == "https://10.0.0.5:8443/child/report"
    assert opened_urls == ["https://10.0.0.5:8443/child/report"]
    assert tray._derive_privacy_url() == "https://10.0.0.5:8443/child/privacy"

    # Khi thiếu child_report_url
    tray_no_url = TrayApp(
        send_fn=lambda _p, _pipe: {"ok": True, "child_report_url": ""}
    )
    ok_empty, msg_empty = tray_no_url.open_child_report()
    assert ok_empty is False
    assert "Chưa có đường dẫn" in msg_empty

    # Kiểm tra nội dung minh bạch NT1/NT5/NT6 cho học sinh cấp 1
    assert "CHỈ ghi nhận" in TRANSPARENCY_TEXT
    assert "KHÔNG đọc tin nhắn" in TRANSPARENCY_TEXT
    assert "KHÔNG chụp ảnh màn hình" in TRANSPARENCY_TEXT
    assert "KHÔNG ghi lại các phím em gõ" in TRANSPARENCY_TEXT
    assert "111" in TRANSPARENCY_TEXT


def test_m4_tray_run_returns_1_if_icon_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FailingIcon:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def run_detached(self, setup: Any = None) -> None:
            raise RuntimeError("No system tray available")

        def stop(self) -> None:
            pass

    class _DummyRoot:
        def withdraw(self) -> None:
            pass

        def after(self, *_args: Any) -> None:
            pass

        def mainloop(self) -> None:
            pass

        def quit(self) -> None:
            pass

        def destroy(self) -> None:
            pass

    monkeypatch.setattr("agent.tray.tray_app.pystray.Icon", _FailingIcon)
    monkeypatch.setattr("agent.tray.tray_app.tk.Tk", _DummyRoot)

    tray = TrayApp()
    assert tray.run() == 1
