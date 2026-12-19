"""Ứng dụng khay hệ thống (Tray UI) cho trẻ em — OpenGuard Kids (Mốc 4, NT1/NT3/NT4/NT5)."""

from __future__ import annotations

import argparse
import logging
import queue
import sys
import threading
import time
import tkinter as tk
import webbrowser
from typing import Any, Callable
from urllib.parse import urlparse

import pystray
from PIL import Image, ImageDraw

from agent.dns.domain_utils import extract_sld, is_valid_domain, normalize_domain
from agent.service.config import PIPE_NAME
from agent.service.ipc_server import send_pipe_request
from agent.service.time_tracker import get_idle_seconds

logger = logging.getLogger(__name__)

TRAY_ALIVE_INTERVAL_SEC = 10.0

TRANSPARENCY_TITLE = "Ứng dụng này ghi nhận gì về em?"
TRANSPARENCY_TEXT = (
    "Chào em! OpenGuard Kids là công cụ giúp ba mẹ đồng hành cùng em khi dùng máy tính.\n\n"
    "1. Ứng dụng CHỈ ghi nhận những thông tin cơ bản sau:\n"
    "   • Tên ứng dụng em mở (ví dụ: phần mềm học tập, trò chơi).\n"
    "   • Tên miền chính của trang web em truy cập (ví dụ: khoahoc.edu.vn),\n"
    "     KHÔNG lưu đường dẫn chi tiết của trang.\n"
    "   • Tổng thời gian em sử dụng máy tính trong ngày.\n\n"
    "2. Ứng dụng KHÔNG BAO GIỜ làm những việc sau:\n"
    "   • KHÔNG đọc tin nhắn, email hay bài viết riêng tư của em.\n"
    "   • KHÔNG chụp ảnh màn hình của em.\n"
    "   • KHÔNG ghi lại các phím em gõ.\n\n"
    "3. Quyền lợi và an toàn của em luôn được ưu tiên:\n"
    "   • Các trang học tập của trường và Tổng đài quốc gia bảo vệ trẻ em 111\n"
    "     (111.gov.vn) luôn được mở, không bao giờ bị chặn.\n"
    "   • Khi có ứng dụng hoặc trang web bị chặn, em luôn thấy rõ lý do và ai đặt luật.\n"
    "   • Em có thể xem báo cáo hôm nay của mình và gửi yêu cầu 'Xin thêm giờ'\n"
    "     hoặc 'Em nghĩ trang này bị chặn nhầm' để ba mẹ xem xét."
)


def create_tray_icon_image(size: int = 64) -> Image.Image:
    """Vẽ biểu tượng khiên OpenGuard Kids bằng Pillow."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(2, size // 16)
    shield = [
        (size // 2, pad),
        (size - pad, size // 4),
        (size - pad, size * 5 // 8),
        (size // 2, size - pad),
        (pad, size * 5 // 8),
        (pad, size // 4),
    ]
    draw.polygon(shield, fill=(37, 99, 235, 255), outline=(255, 255, 255, 255))
    cx, cy = size // 2, size // 2
    r = size // 6
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(255, 255, 255, 255))
    return img


def format_remaining_time(remaining_sec: int | None) -> str:
    """Định dạng thời gian còn lại thân thiện cho trẻ (vd '1 giờ 15 phút' hoặc '45 phút')."""
    if remaining_sec is None:
        return "Chưa có dữ liệu"
    if remaining_sec <= 0:
        return "0 phút"
    if remaining_sec < 60:
        return f"{remaining_sec} giây"
    total_minutes = remaining_sec // 60
    hours, minutes = divmod(total_minutes, 60)
    if hours > 0 and minutes > 0:
        return f"{hours} giờ {minutes} phút"
    if hours > 0:
        return f"{hours} giờ"
    return f"{minutes} phút"


def normalize_domain_input(raw: str) -> str:
    """Chuẩn hóa đầu vào tên miền/URL về tên miền cấp hai (SLD), không giữ URL dài (NT2)."""
    text = (raw or "").strip()
    if not text:
        return ""
    candidate = text if "://" in text else f"https://{text}"
    parsed = urlparse(candidate)
    host = parsed.hostname or ""
    if not host:
        host = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
    cleaned = normalize_domain(host)
    if not cleaned or "." not in cleaned or not is_valid_domain(cleaned):
        return ""
    sld = extract_sld(cleaned)
    if not sld or "." not in sld or not is_valid_domain(sld):
        return ""
    return sld


def format_status_summary(status: dict[str, Any] | None) -> dict[str, Any]:
    """Chuyển phản hồi get_status() thành nội dung hiển thị rõ ràng cho trẻ."""
    if not status or not status.get("ok"):
        return {
            "connected": False,
            "pairing_text": "Không kết nối được tới dịch vụ OpenGuard Kids.",
            "remaining_text": "Chưa có dữ liệu",
            "warnings": [
                "Dịch vụ nền đang tạm ngưng hoặc chưa phản hồi. Em hãy thử lại sau."
            ],
            "child_report_url": "",
            "offline_mode": False,
            "locked": False,
            "in_grace_period": False,
        }

    enrolled = bool(status.get("enrolled"))
    revoked = bool(status.get("revoked"))
    agent_state = str(status.get("agent_state") or "unknown")
    offline_mode = bool(status.get("offline_mode"))
    locked = bool(status.get("locked"))
    in_grace = bool(status.get("in_grace_period"))
    clock_tamper = bool(status.get("clock_tamper_detected"))

    if revoked:
        pairing_text = "Thiết bị đã bị gỡ khỏi tài khoản phụ huynh (cần ghép đôi lại)"
    elif not enrolled:
        pairing_text = "Chưa ghép đôi với tài khoản phụ huynh"
    elif agent_state == "active":
        pairing_text = "Đã ghép đôi — Đang hoạt động bình thường"
    elif agent_state == "offline_expired":
        pairing_text = "Đã ghép đôi — Ngoại tuyến quá hạn"
    else:
        pairing_text = f"Đã ghép đôi — Trạng thái: {agent_state}"

    warnings: list[str] = []
    if offline_mode:
        warnings.append(
            "CẢNH BÁO NGOẠI TUYẾN: Máy mất đồng bộ với máy chủ quá 7 ngày — tạm ngừng áp dụng luật hạn chế."
        )
    if in_grace:
        warnings.append(
            "ĐANG TRONG THỜI GIAN ÂN HẠN: Sắp hết giờ hôm nay, em hãy lưu bài ngay trước khi máy khóa."
        )
    if locked:
        warnings.append(
            "THIẾT BỊ ĐANG BỊ KHÓA: Đã hết thời gian sử dụng hoặc ngoài khung giờ cho phép."
        )
    if clock_tamper:
        warnings.append("Phát hiện đồng hồ hệ thống bị thay đổi bất thường.")

    return {
        "connected": True,
        "pairing_text": pairing_text,
        "remaining_text": format_remaining_time(status.get("remaining_sec")),
        "warnings": warnings,
        "child_report_url": str(status.get("child_report_url") or "").strip(),
        "offline_mode": offline_mode,
        "locked": locked,
        "in_grace_period": in_grace,
    }


def format_notification_details(
    notif: dict[str, Any],
) -> tuple[str, str, dict[str, Any]] | None:
    """Chuẩn hóa thông báo từ Service thành (tiêu đề toast, nội dung toast, payload hộp thoại)."""
    op = str(notif.get("op") or "").strip()
    if op == "notify_block":
        kind = str(notif.get("kind") or "app").strip().lower()
        subject = str(notif.get("subject") or "").strip()
        reason = str(notif.get("reason") or "Nằm trong danh sách hạn chế").strip()
        rule_owner = str(notif.get("rule_owner") or "Phụ huynh").strip()
        target_label = "Trang web" if kind == "domain" else "Ứng dụng"
        toast = (
            f"Đã chặn {target_label.lower()}: {subject}\n"
            f"Lý do: {reason}\n"
            f"Người đặt luật: {rule_owner}"
        )
        return (
            "OpenGuard Kids — Thông báo chặn",
            toast,
            {
                "kind": kind,
                "subject": subject,
                "reason": reason,
                "rule_owner": rule_owner,
            },
        )

    if op == "quota_warning":
        raw_mins = notif.get("minutes_left", "?")
        grace_sec = int(notif.get("grace_sec", 60) or 60)
        if raw_mins == 0:
            msg = (
                f"Đã hết thời gian sử dụng hôm nay! "
                f"Em có {grace_sec} giây ân hạn để lưu bài trước khi máy khóa."
            )
        else:
            msg = (
                f"Em chỉ còn {raw_mins} phút sử dụng hôm nay "
                f"(có {grace_sec} giây ân hạn để lưu bài khi hết giờ)."
            )
        return (
            "OpenGuard Kids — Sắp hết giờ",
            msg,
            {"minutes_left": raw_mins, "grace_sec": grace_sec, "message": msg},
        )

    if op == "request_resolved":
        status = str(notif.get("status") or "").strip().lower()
        parent_reply = str(notif.get("parent_reply") or "").strip()
        status_label = {
            "approved": "Đã đồng ý",
            "rejected": "Chưa đồng ý",
            "revoked": "Đã gỡ ghép đôi",
        }.get(status, status or "Đã phản hồi")
        msg = f"Trạng thái: {status_label}"
        if parent_reply:
            msg += f"\nLời nhắn từ phụ huynh: {parent_reply}"
        return (
            "OpenGuard Kids — Phản hồi từ phụ huynh",
            msg,
            {
                "request_id": str(notif.get("request_id") or ""),
                "status": status,
                "status_label": status_label,
                "parent_reply": parent_reply,
                "message": msg,
            },
        )

    return None


def format_submit_result(resp: dict[str, Any]) -> tuple[bool, str]:
    """Định dạng kết quả gửi yêu cầu thân thiện cho trẻ."""
    if resp.get("ok"):
        req_id = str(resp.get("request_id") or "").strip()
        suffix = f" (Mã: {req_id})" if req_id else ""
        return (
            True,
            f"Đã gửi yêu cầu tới phụ huynh thành công{suffix}. Khi có phản hồi, ứng dụng sẽ báo cho em nhé!",
        )
    err = str(resp.get("error") or "Không thể gửi yêu cầu lúc này.").strip()
    return False, f"Chưa gửi được yêu cầu: {err}"


class TrayApp:
    """Tray UI cho trẻ: trạng thái, giải thích chặn, gửi yêu cầu và màn hình minh bạch."""

    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        alive_interval_sec: float = TRAY_ALIVE_INTERVAL_SEC,
        send_fn: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
        *,
        open_url_fn: Callable[[str], bool] | None = None,
        dialog_fn: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.pipe_name = pipe_name
        self.alive_interval_sec = alive_interval_sec
        self._send_fn = send_fn or (
            lambda payload, pipe: send_pipe_request(payload, pipe_name=pipe)
        )
        self._open_url_fn = open_url_fn or webbrowser.open
        self._dialog_fn = dialog_fn

        self._stop_event = threading.Event()
        self._icon_ready = threading.Event()
        self._startup_failed = False
        self._run_started_mono = 0.0
        self._icon: pystray.Icon | None = None
        self._hb_thread: threading.Thread | None = None

        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._ui_active = False
        self._root: tk.Tk | None = None
        self._windows: dict[str, tk.Toplevel] = {}
        self._form_callbacks: dict[str, Callable[[bool, str], None]] = {}

    def send_alive_once(self) -> dict[str, Any] | None:
        try:
            resp = self._send_fn(
                {"op": "tray_alive", "idle_sec": get_idle_seconds()},
                self.pipe_name,
            )
        except Exception as exc:
            logger.debug("Chưa gửi được tray_alive tới service: %s", exc)
            return None

        for notif in resp.get("notifications", []):
            if isinstance(notif, dict):
                self._show_notification(notif)
        return resp

    def get_status(self) -> dict[str, Any] | None:
        try:
            return self._send_fn({"op": "get_status"}, self.pipe_name)
        except Exception as exc:
            logger.warning("Không lấy được trạng thái từ service: %s", exc)
            return None

    def submit_request(
        self, req_type: str, subject: str, message: str
    ) -> dict[str, Any]:
        """Gửi yêu cầu chuẩn schema mục 5 (`submit_request`) qua Named Pipe."""
        payload = {
            "op": "submit_request",
            "type": req_type,
            "subject": subject,
            "message": message,
        }
        try:
            resp = self._send_fn(payload, self.pipe_name)
        except Exception as exc:
            logger.warning("Lỗi gửi yêu cầu qua Named Pipe: %s", exc)
            return {
                "ok": False,
                "error": "Không kết nối được tới dịch vụ OpenGuard Kids. Em hãy thử lại sau.",
            }
        if not isinstance(resp, dict):
            return {"ok": False, "error": "Phản hồi từ dịch vụ không hợp lệ."}
        return resp

    def submit_extra_time_request(
        self, minutes: int | str, message: str
    ) -> dict[str, Any]:
        """Kiểm tra số phút và gửi yêu cầu `extra_time` tới phụ huynh (NT3)."""
        try:
            mins = int(str(minutes).strip())
        except (TypeError, ValueError):
            return {
                "ok": False,
                "error": "Số phút xin thêm phải là một số nguyên (ví dụ: 15).",
            }
        if mins <= 0 or mins > 240:
            return {
                "ok": False,
                "error": "Số phút xin thêm phải từ 1 đến 240 phút.",
            }
        return self.submit_request("extra_time", str(mins), (message or "").strip())

    def submit_unblock_domain_request(
        self, domain_or_url: str, message: str
    ) -> dict[str, Any]:
        """Chuẩn hóa về tên miền/SLD (không gửi URL dài) và gửi yêu cầu `unblock_domain` (NT3)."""
        sld = normalize_domain_input(domain_or_url)
        if not sld:
            return {
                "ok": False,
                "error": "Vui lòng nhập tên miền hợp lệ (ví dụ: khoahoc.edu.vn).",
            }
        return self.submit_request("unblock_domain", sld, (message or "").strip())

    def open_child_report(self) -> tuple[bool, str]:
        """Lấy `child_report_url` từ Service và mở trình duyệt mặc định (NT1, NT5)."""
        status = self.get_status()
        if not status or not status.get("ok"):
            return (
                False,
                "Không kết nối được tới dịch vụ OpenGuard Kids để mở báo cáo.",
            )
        url = str(status.get("child_report_url") or "").strip()
        if not url:
            return (
                False,
                "Chưa có đường dẫn báo cáo cho trẻ (chưa cấu hình máy chủ).",
            )
        try:
            self._open_url_fn(url)
            return True, url
        except Exception as exc:
            logger.warning("Không mở được trình duyệt tới %s: %s", url, exc)
            return False, f"Không mở được trình duyệt: {exc}"

    def _notify_toast(self, title: str, message: str) -> None:
        if self._icon is None:
            return
        try:
            self._icon.notify(message, title)
        except Exception:
            logger.debug("Bỏ qua lỗi hiển thị toast trên môi trường hiện tại")

    def _dispatch_dialog(self, kind: str, payload: dict[str, Any]) -> None:
        if self._dialog_fn is not None:
            self._dialog_fn(kind, payload)
            return
        if self._ui_active:
            self._ui_queue.put(("dialog", (kind, payload)))

    def _show_notification(self, notif: dict[str, Any]) -> None:
        formatted = format_notification_details(notif)
        if formatted is None:
            return
        title, toast_msg, dialog_payload = formatted
        self._notify_toast(title, toast_msg)
        self._dispatch_dialog(str(notif.get("op") or ""), dialog_payload)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            self.send_alive_once()
            self._stop_event.wait(self.alive_interval_sec)

    # --- Handlers cho menu pystray (chạy trên thread của pystray, không block) ---

    def _on_check_status(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        def _worker() -> None:
            status = self.get_status()
            self._dispatch_dialog("status", {"status": status})

        threading.Thread(target=_worker, daemon=True).start()

    def _on_open_report(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        def _worker() -> None:
            ok, detail = self.open_child_report()
            if not ok:
                self._dispatch_dialog(
                    "info",
                    {"title": "Hôm nay em đã dùng gì", "message": detail},
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_open_extra_time(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self._dispatch_dialog("extra_time", {"minutes": 15})

    def _on_open_unblock_domain(
        self, _icon: pystray.Icon, _item: pystray.MenuItem
    ) -> None:
        self._dispatch_dialog("unblock_domain", {"domain": ""})

    def _on_open_transparency(
        self, _icon: pystray.Icon, _item: pystray.MenuItem
    ) -> None:
        self._dispatch_dialog("transparency", {})

    def _on_exit(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.stop()

    def _on_setup(self, icon: pystray.Icon) -> None:
        try:
            icon.visible = True
        except Exception:
            logger.exception("Không hiển thị được biểu tượng khay hệ thống (NT1/F5)")
            self._startup_failed = True
            self.stop()
            return
        self._icon_ready.set()
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop, name="OGK-Tray-Alive", daemon=True
        )
        self._hb_thread.start()
        self._notify_toast(
            "OpenGuard Kids",
            "OpenGuard Kids đang hoạt động để hỗ trợ bạn.",
        )

    # --- Vòng lặp Tkinter an toàn đa luồng (chỉ chạy trên main thread) ---

    def _poll_ui_queue(self) -> None:
        if self._root is None:
            return
        if (
            not self._icon_ready.is_set()
            and (time.monotonic() - self._run_started_mono) > 10.0
        ):
            logger.error("Biểu tượng khay hệ thống không sẵn sàng — tự dừng (NT1/F5)")
            self._startup_failed = True
            self.stop()

        while True:
            try:
                action, data = self._ui_queue.get_nowait()
            except queue.Empty:
                break

            if action == "quit":
                self._shutdown_tk()
                return
            if action == "dialog":
                kind, payload = data
                self._open_tk_dialog(kind, payload)
            elif action == "submit_feedback":
                cb = self._form_callbacks.get(data["form_key"])
                if cb is not None:
                    cb(data["ok"], data["message"])

        if self._stop_event.is_set():
            self._shutdown_tk()
            return
        self._root.after(100, self._poll_ui_queue)

    def _shutdown_tk(self) -> None:
        self._ui_active = False
        for win in list(self._windows.values()):
            try:
                win.destroy()
            except Exception:
                pass
        self._windows.clear()
        self._form_callbacks.clear()
        if self._root is not None:
            try:
                self._root.quit()
            except Exception:
                pass

    def _acquire_window(
        self, key: str, title: str, *, topmost: bool = False
    ) -> tuple[tk.Toplevel, tk.Frame]:
        assert self._root is not None
        existing = self._windows.get(key)
        if existing is not None:
            try:
                if existing.winfo_exists():
                    existing.destroy()
            except Exception:
                pass
        win = tk.Toplevel(self._root)
        win.title(title)
        win.resizable(False, False)
        if topmost:
            win.attributes("-topmost", True)
        self._windows[key] = win

        def _on_close() -> None:
            self._windows.pop(key, None)
            self._form_callbacks.pop(key, None)
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _on_close)
        frame = tk.Frame(win, padx=18, pady=14)
        frame.pack(fill="both", expand=True)
        win.lift()
        return win, frame

    def _open_tk_dialog(self, kind: str, payload: dict[str, Any]) -> None:
        if self._root is None:
            return
        if kind == "status":
            self._show_status_window(payload.get("status"))
        elif kind == "notify_block":
            self._show_block_window(payload)
        elif kind == "quota_warning":
            self._show_quota_warning_window(payload)
        elif kind == "request_resolved":
            self._show_request_resolved_window(payload)
        elif kind == "extra_time":
            self._show_extra_time_window(int(payload.get("minutes", 15) or 15))
        elif kind == "unblock_domain":
            self._show_unblock_domain_window(str(payload.get("domain") or ""))
        elif kind == "transparency":
            self._show_transparency_window()
        elif kind == "info":
            self._show_info_window(
                str(payload.get("title") or "OpenGuard Kids"),
                str(payload.get("message") or ""),
            )

    def _show_status_window(self, status: dict[str, Any] | None) -> None:
        summary = format_status_summary(status)
        win, frame = self._acquire_window(
            "status", "OpenGuard Kids — Trạng thái & thời gian còn lại"
        )
        tk.Label(
            frame,
            text="Trạng thái & thời gian sử dụng hôm nay",
            font=("Segoe UI", 12, "bold"),
            fg="#1d4ed8",
        ).pack(anchor="w", pady=(0, 8))

        tk.Label(
            frame,
            text=f"Thời gian còn lại: {summary['remaining_text']}",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        tk.Label(
            frame,
            text=summary["pairing_text"],
            font=("Segoe UI", 10),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

        for warn in summary["warnings"]:
            tk.Label(
                frame,
                text=f"⚠ {warn}",
                font=("Segoe UI", 10, "bold"),
                fg="#b91c1c",
                bg="#fee2e2",
                padx=8,
                pady=6,
                wraplength=410,
                justify="left",
            ).pack(fill="x", pady=(0, 6))

        btn_row = tk.Frame(frame)
        btn_row.pack(fill="x", pady=(8, 0))
        tk.Button(
            btn_row,
            text="Làm mới",
            command=lambda: threading.Thread(
                target=lambda: self._dispatch_dialog(
                    "status", {"status": self.get_status()}
                ),
                daemon=True,
            ).start(),
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btn_row,
            text="Hôm nay em đã dùng gì",
            command=lambda: self._on_open_report(self._icon, None),  # type: ignore[arg-type]
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btn_row,
            text="Xin thêm giờ",
            command=lambda: self._show_extra_time_window(15),
        ).pack(side="left", padx=(0, 6))
        tk.Button(btn_row, text="Đóng", command=win.destroy).pack(side="right")

    def _show_block_window(self, payload: dict[str, Any]) -> None:
        kind = str(payload.get("kind") or "app")
        subject = str(payload.get("subject") or "")
        reason = str(payload.get("reason") or "")
        rule_owner = str(payload.get("rule_owner") or "Phụ huynh")
        key = f"block:{kind}:{subject}"
        win, frame = self._acquire_window(
            key, "OpenGuard Kids — Giải thích lý do chặn", topmost=True
        )

        heading = (
            "Trang web này đang bị chặn"
            if kind == "domain"
            else "Ứng dụng này đã bị tạm dừng"
        )
        tk.Label(
            frame, text=heading, font=("Segoe UI", 12, "bold"), fg="#b91c1c"
        ).pack(anchor="w", pady=(0, 8))
        tk.Label(
            frame,
            text=f"Đối tượng: {subject}",
            font=("Segoe UI", 10, "bold"),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 4))
        tk.Label(
            frame,
            text=f"Lý do: {reason}",
            font=("Segoe UI", 10),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 4))
        tk.Label(
            frame,
            text=f"Người đặt luật: {rule_owner}",
            font=("Segoe UI", 10),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        btn_row = tk.Frame(frame)
        btn_row.pack(fill="x")
        if kind == "domain":
            tk.Button(
                btn_row,
                text="Em nghĩ trang này bị chặn nhầm",
                command=lambda: self._show_unblock_domain_window(subject),
            ).pack(side="left", padx=(0, 8))
        tk.Button(btn_row, text="Đã hiểu", command=win.destroy).pack(side="right")

    def _show_quota_warning_window(self, payload: dict[str, Any]) -> None:
        win, frame = self._acquire_window(
            "quota_warning", "OpenGuard Kids — Thông báo thời gian", topmost=True
        )
        tk.Label(
            frame,
            text="Thông báo thời gian sử dụng",
            font=("Segoe UI", 12, "bold"),
            fg="#c2410c",
        ).pack(anchor="w", pady=(0, 8))
        tk.Label(
            frame,
            text=str(payload.get("message") or ""),
            font=("Segoe UI", 10),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        btn_row = tk.Frame(frame)
        btn_row.pack(fill="x")
        tk.Button(
            btn_row,
            text="Xin thêm giờ",
            command=lambda: self._show_extra_time_window(15),
        ).pack(side="left")
        tk.Button(btn_row, text="Đã hiểu", command=win.destroy).pack(side="right")

    def _show_request_resolved_window(self, payload: dict[str, Any]) -> None:
        win, frame = self._acquire_window(
            "request_resolved",
            "OpenGuard Kids — Phản hồi từ phụ huynh",
            topmost=True,
        )
        status = str(payload.get("status") or "")
        color = "#15803d" if status == "approved" else "#b91c1c"
        tk.Label(
            frame,
            text=f"Phản hồi từ phụ huynh ({payload.get('status_label', '')})",
            font=("Segoe UI", 12, "bold"),
            fg=color,
        ).pack(anchor="w", pady=(0, 8))
        reply = str(payload.get("parent_reply") or "Không có lời nhắn kèm theo.")
        tk.Label(
            frame,
            text=reply,
            font=("Segoe UI", 10),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))
        tk.Button(frame, text="Đóng", command=win.destroy).pack(anchor="e")

    def _show_extra_time_window(self, default_minutes: int = 15) -> None:
        key = "extra_time"
        win, frame = self._acquire_window(key, "OpenGuard Kids — Xin thêm giờ")
        tk.Label(
            frame,
            text="Xin phụ huynh thêm thời gian sử dụng",
            font=("Segoe UI", 12, "bold"),
            fg="#1d4ed8",
        ).pack(anchor="w", pady=(0, 8))

        tk.Label(frame, text="Số phút em muốn xin thêm:", font=("Segoe UI", 10)).pack(
            anchor="w"
        )
        mins_var = tk.StringVar(value=str(default_minutes))
        mins_entry = tk.Entry(frame, textvariable=mins_var, width=12, font=("Segoe UI", 10))
        mins_entry.pack(anchor="w", pady=(2, 8))

        tk.Label(
            frame, text="Lời nhắn gửi phụ huynh (ví dụ: Em làm nốt bài tập):", font=("Segoe UI", 10)
        ).pack(anchor="w")
        msg_entry = tk.Entry(frame, width=48, font=("Segoe UI", 10))
        msg_entry.pack(fill="x", pady=(2, 8))

        feedback = tk.Label(frame, text="", font=("Segoe UI", 9), wraplength=400, justify="left")
        feedback.pack(anchor="w", pady=(0, 8))

        btn_row = tk.Frame(frame)
        btn_row.pack(fill="x")
        submit_btn = tk.Button(btn_row, text="Gửi yêu cầu")

        def _on_feedback(ok: bool, msg: str) -> None:
            if not win.winfo_exists():
                return
            submit_btn.config(state="normal")
            feedback.config(text=msg, fg="#15803d" if ok else "#b91c1c")

        self._form_callbacks[key] = _on_feedback

        def _on_submit() -> None:
            submit_btn.config(state="disabled")
            feedback.config(text="Đang gửi yêu cầu...", fg="#374151")
            raw_mins = mins_var.get()
            raw_msg = msg_entry.get()

            def _worker() -> None:
                resp = self.submit_extra_time_request(raw_mins, raw_msg)
                ok, text = format_submit_result(resp)
                self._ui_queue.put(
                    ("submit_feedback", {"form_key": key, "ok": ok, "message": text})
                )

            threading.Thread(target=_worker, daemon=True).start()

        submit_btn.config(command=_on_submit)
        submit_btn.pack(side="left")
        tk.Button(btn_row, text="Đóng", command=win.destroy).pack(side="right")

    def _show_unblock_domain_window(self, prefill_domain: str = "") -> None:
        key = "unblock_domain"
        win, frame = self._acquire_window(
            key, "OpenGuard Kids — Em nghĩ trang này bị chặn nhầm"
        )
        tk.Label(
            frame,
            text="Báo trang web bị chặn nhầm",
            font=("Segoe UI", 12, "bold"),
            fg="#1d4ed8",
        ).pack(anchor="w", pady=(0, 8))

        tk.Label(
            frame,
            text="Tên miền trang web (ví dụ: khoahoc.edu.vn):",
            font=("Segoe UI", 10),
        ).pack(anchor="w")
        normalized = normalize_domain_input(prefill_domain) or prefill_domain.strip()
        domain_var = tk.StringVar(value=normalized)
        domain_entry = tk.Entry(frame, textvariable=domain_var, width=48, font=("Segoe UI", 10))
        domain_entry.pack(fill="x", pady=(2, 4))
        tk.Label(
            frame,
            text="Hệ thống chỉ gửi tên miền chính, không gửi đường dẫn chi tiết.",
            font=("Segoe UI", 8),
            fg="#4b5563",
        ).pack(anchor="w", pady=(0, 8))

        tk.Label(
            frame, text="Lý do em cần mở trang này:", font=("Segoe UI", 10)
        ).pack(anchor="w")
        msg_entry = tk.Entry(frame, width=48, font=("Segoe UI", 10))
        msg_entry.pack(fill="x", pady=(2, 8))

        feedback = tk.Label(frame, text="", font=("Segoe UI", 9), wraplength=400, justify="left")
        feedback.pack(anchor="w", pady=(0, 8))

        btn_row = tk.Frame(frame)
        btn_row.pack(fill="x")
        submit_btn = tk.Button(btn_row, text="Gửi yêu cầu")

        def _on_feedback(ok: bool, msg: str) -> None:
            if not win.winfo_exists():
                return
            submit_btn.config(state="normal")
            feedback.config(text=msg, fg="#15803d" if ok else "#b91c1c")

        self._form_callbacks[key] = _on_feedback

        def _on_submit() -> None:
            submit_btn.config(state="disabled")
            feedback.config(text="Đang gửi yêu cầu...", fg="#374151")
            raw_dom = domain_var.get()
            raw_msg = msg_entry.get()

            def _worker() -> None:
                resp = self.submit_unblock_domain_request(raw_dom, raw_msg)
                ok, text = format_submit_result(resp)
                self._ui_queue.put(
                    ("submit_feedback", {"form_key": key, "ok": ok, "message": text})
                )

            threading.Thread(target=_worker, daemon=True).start()

        submit_btn.config(command=_on_submit)
        submit_btn.pack(side="left")
        tk.Button(btn_row, text="Đóng", command=win.destroy).pack(side="right")

    def _show_transparency_window(self) -> None:
        win, frame = self._acquire_window("transparency", TRANSPARENCY_TITLE)
        tk.Label(
            frame,
            text=TRANSPARENCY_TITLE,
            font=("Segoe UI", 12, "bold"),
            fg="#1d4ed8",
        ).pack(anchor="w", pady=(0, 8))
        tk.Label(
            frame,
            text=TRANSPARENCY_TEXT,
            font=("Segoe UI", 10),
            justify="left",
            wraplength=480,
        ).pack(anchor="w", pady=(0, 10))
        tk.Button(frame, text="Em đã hiểu", command=win.destroy).pack(anchor="e")

    def _show_info_window(self, title: str, message: str) -> None:
        win, frame = self._acquire_window("info", title)
        tk.Label(
            frame, text=title, font=("Segoe UI", 11, "bold"), fg="#1d4ed8"
        ).pack(anchor="w", pady=(0, 6))
        tk.Label(
            frame, text=message, font=("Segoe UI", 10), wraplength=420, justify="left"
        ).pack(anchor="w", pady=(0, 10))
        tk.Button(frame, text="Đóng", command=win.destroy).pack(anchor="e")

    def run(self) -> int:
        menu = pystray.Menu(
            pystray.MenuItem(
                "Xem trạng thái & thời gian còn lại",
                self._on_check_status,
                default=True,
            ),
            pystray.MenuItem("Hôm nay em đã dùng gì", self._on_open_report),
            pystray.MenuItem("Xin thêm giờ", self._on_open_extra_time),
            pystray.MenuItem(
                "Em nghĩ trang này bị chặn nhầm", self._on_open_unblock_domain
            ),
            pystray.MenuItem(
                "Ứng dụng này ghi nhận gì về em", self._on_open_transparency
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Thoát Tray (dừng Agent)", self._on_exit),
        )
        self._icon = pystray.Icon(
            "OpenGuardKids",
            create_tray_icon_image(),
            "OpenGuard Kids",
            menu=menu,
        )
        self._stop_event.clear()
        self._icon_ready.clear()
        self._startup_failed = False
        self._run_started_mono = time.monotonic()

        try:
            self._root = tk.Tk()
            self._root.withdraw()
            self._ui_active = True
            self._icon.run_detached(setup=self._on_setup)
            self._root.after(100, self._poll_ui_queue)
            self._root.mainloop()
            return 1 if self._startup_failed else 0
        except Exception:
            logger.exception("Không hiển thị được biểu tượng khay hệ thống (NT1/F5)")
            return 1
        finally:
            self.stop()
            if self._root is not None:
                try:
                    self._root.destroy()
                except Exception:
                    pass
                self._root = None

    def stop(self) -> None:
        self._stop_event.set()
        self._ui_active = False
        self._ui_queue.put(("quit", None))
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="OpenGuard Kids Tray UI")
    parser.add_argument("--pipe", default=PIPE_NAME, help="Tên Named Pipe")
    parser.add_argument(
        "--interval",
        type=float,
        default=TRAY_ALIVE_INTERVAL_SEC,
        help="Chu kỳ gửi tray_alive (giây)",
    )
    args = parser.parse_args(argv)
    app = TrayApp(pipe_name=args.pipe, alive_interval_sec=args.interval)
    return app.run()


if __name__ == "__main__":
    sys.exit(main())
