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
from urllib.parse import urlparse, urlunparse

import pystray
from PIL import Image, ImageDraw

from agent.dns.domain_utils import extract_sld, is_valid_domain, normalize_domain
from agent.service.app_blocker import get_foreground_app_name
from agent.service.config import PIPE_NAME
from agent.service.ipc_server import send_pipe_request
from agent.service.time_tracker import get_idle_seconds

logger = logging.getLogger(__name__)

TRAY_ALIVE_INTERVAL_SEC = 10.0

# Stitch Design System — Olive Sage & Sky / Friendly Cushion tokens
STITCH_COLORS = {
    "bg": "#F9FAEF",
    "surface_low": "#F4F4E9",
    "surface_high": "#E2E3D9",
    "card": "#FFFFFF",
    "primary": "#2A4900",
    "primary_hover": "#3F6212",
    "secondary": "#006398",
    "secondary_container": "#CCE5FF",
    "on_secondary_container": "#003351",
    "success": "#15803D",
    "success_container": "#DCFCE7",
    "on_success_container": "#14532D",
    "warning": "#B45309",
    "warning_container": "#FEF3C7",
    "on_warning_container": "#78350F",
    "error": "#BA1A1A",
    "error_container": "#FFDAD6",
    "on_error_container": "#93000A",
    "text": "#1A1C16",
    "muted": "#43493B",
    "border": "#C4C9B7",
}
UI_FONT = "Segoe UI"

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
    draw.polygon(shield, fill=(42, 73, 0, 255), outline=(255, 255, 255, 255))
    cx, cy = size // 2, size // 2
    r = size // 6
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(178, 221, 127, 255))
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
                {
                    "op": "tray_alive",
                    "idle_sec": get_idle_seconds(),
                    "active_app": get_foreground_app_name(),
                },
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
        self,
        key: str,
        title: str,
        *,
        topmost: bool = False,
        bg: str | None = None,
        border_color: str | None = None,
        width: int | None = None,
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
        win.configure(bg=bg or STITCH_COLORS["surface_low"])
        if topmost:
            win.attributes("-topmost", True)
        self._windows[key] = win

        def _on_close() -> None:
            self._windows.pop(key, None)
            self._form_callbacks.pop(key, None)
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _on_close)

        outer = tk.Frame(win, bg=bg or STITCH_COLORS["surface_low"], padx=14, pady=14)
        outer.pack(fill="both", expand=True)

        card_kwargs: dict[str, Any] = {
            "bg": STITCH_COLORS["card"],
            "padx": 18,
            "pady": 16,
            "highlightthickness": 1,
            "highlightbackground": border_color or STITCH_COLORS["border"],
            "highlightcolor": border_color or STITCH_COLORS["border"],
        }
        if width is not None:
            card_kwargs["width"] = width
        frame = tk.Frame(outer, **card_kwargs)
        frame.pack(fill="both", expand=True)
        win.lift()
        return win, frame

    def _stitch_btn(
        self,
        parent: tk.Misc,
        text: str,
        command: Callable[[], Any],
        *,
        variant: str = "ghost",
        anchor: str = "center",
    ) -> tk.Button:
        if variant == "primary":
            bg, fg, active_bg = (
                STITCH_COLORS["primary"],
                "#FFFFFF",
                STITCH_COLORS["primary_hover"],
            )
            bd, hl = 0, STITCH_COLORS["primary"]
        elif variant == "secondary":
            bg, fg, active_bg = (
                STITCH_COLORS["secondary"],
                "#FFFFFF",
                "#004B73",
            )
            bd, hl = 0, STITCH_COLORS["secondary"]
        elif variant == "danger":
            bg, fg, active_bg = (
                STITCH_COLORS["error"],
                "#FFFFFF",
                "#93000A",
            )
            bd, hl = 0, STITCH_COLORS["error"]
        else:
            bg, fg, active_bg = (
                STITCH_COLORS["surface_low"],
                STITCH_COLORS["text"],
                STITCH_COLORS["surface_high"],
            )
            bd, hl = 1, STITCH_COLORS["border"]

        return tk.Button(
            parent,
            text=text,
            command=command,
            font=(UI_FONT, 10, "bold" if variant != "ghost" else "normal"),
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            relief="flat",
            bd=bd,
            highlightthickness=1,
            highlightbackground=hl,
            padx=14,
            pady=7,
            cursor="hand2",
            anchor=anchor,
        )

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

    def _derive_privacy_url(self) -> str:
        status = self.get_status()
        if not status or not status.get("ok"):
            return ""
        report_url = str(status.get("child_report_url") or "").strip()
        if not report_url:
            return ""
        parsed = urlparse(report_url)
        if not parsed.scheme or not parsed.netloc:
            return ""
        if parsed.path.endswith("/child/report"):
            new_path = parsed.path[: -len("/report")] + "/privacy"
        else:
            new_path = "/child/privacy"
        return urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))

    def _show_status_window(self, status: dict[str, Any] | None) -> None:
        """Stitch Screen 11 — Windows Tray Agent Popover (360px)."""
        summary = format_status_summary(status)
        win, frame = self._acquire_window(
            "status", "OpenGuard Kids — Trạng thái", width=332
        )

        # Header
        header = tk.Frame(frame, bg=STITCH_COLORS["card"])
        header.pack(fill="x", pady=(0, 10))
        brand_left = tk.Frame(header, bg=STITCH_COLORS["card"])
        brand_left.pack(side="left")
        badge_box = tk.Label(
            brand_left,
            text="🛡",
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["primary"],
            fg="#FFFFFF",
            width=3,
            pady=3,
        )
        badge_box.pack(side="left", padx=(0, 8))
        title_col = tk.Frame(brand_left, bg=STITCH_COLORS["card"])
        title_col.pack(side="left")
        tk.Label(
            title_col,
            text="OpenGuard Kids",
            font=(UI_FONT, 11, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w")
        tk.Label(
            title_col,
            text="Đang chạy minh bạch",
            font=(UI_FONT, 8, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w")

        if not summary["connected"]:
            pill_bg, pill_fg, pill_txt = (
                STITCH_COLORS["error_container"],
                STITCH_COLORS["on_error_container"],
                "Chưa kết nối",
            )
        elif summary["offline_mode"]:
            pill_bg, pill_fg, pill_txt = (
                STITCH_COLORS["warning_container"],
                STITCH_COLORS["on_warning_container"],
                "Mất đồng bộ",
            )
        elif summary["locked"]:
            pill_bg, pill_fg, pill_txt = (
                STITCH_COLORS["error_container"],
                STITCH_COLORS["on_error_container"],
                "Đang khóa",
            )
        else:
            pill_bg, pill_fg, pill_txt = (
                STITCH_COLORS["success_container"],
                STITCH_COLORS["on_success_container"],
                "● Đang hoạt động",
            )
        tk.Label(
            header,
            text=pill_txt,
            font=(UI_FONT, 8, "bold"),
            bg=pill_bg,
            fg=pill_fg,
            padx=8,
            pady=3,
        ).pack(side="right")

        tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))

        # Remaining Time Card
        time_box = tk.Frame(
            frame,
            bg=STITCH_COLORS["surface_low"],
            padx=12,
            pady=10,
            highlightthickness=1,
            highlightbackground=STITCH_COLORS["border"],
        )
        time_box.pack(fill="x", pady=(0, 12))
        top_line = tk.Frame(time_box, bg=STITCH_COLORS["surface_low"])
        top_line.pack(fill="x", pady=(0, 6))
        tk.Label(
            top_line,
            text="Thời gian còn lại hôm nay",
            font=(UI_FONT, 9, "bold"),
            bg=STITCH_COLORS["surface_low"],
            fg=STITCH_COLORS["muted"],
        ).pack(side="left")
        tk.Label(
            top_line,
            text=summary["remaining_text"],
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["surface_low"],
            fg=STITCH_COLORS["primary"],
        ).pack(side="right")

        # Progress bar canvas
        rem_sec = status.get("remaining_sec") if isinstance(status, dict) else None
        limit_sec = status.get("quota_limit_sec") if isinstance(status, dict) else None
        denom = float(limit_sec) if isinstance(limit_sec, (int, float)) and limit_sec > 0 else 5400.0
        pct = 0.0
        if isinstance(rem_sec, (int, float)) and rem_sec > 0:
            pct = min(1.0, max(0.08, float(rem_sec) / denom))
        bar_canvas = tk.Canvas(
            time_box,
            height=8,
            bg=STITCH_COLORS["surface_high"],
            highlightthickness=0,
        )
        bar_canvas.pack(fill="x", pady=(0, 6))
        bar_canvas.update_idletasks()
        bar_w = max(260, bar_canvas.winfo_width() or 280)
        if pct > 0:
            fill_col = (
                STITCH_COLORS["error"]
                if summary["in_grace_period"] or summary["locked"]
                else STITCH_COLORS["primary"]
            )
            bar_canvas.create_rectangle(0, 0, int(bar_w * pct), 8, fill=fill_col, width=0)

        tk.Label(
            time_box,
            text=summary["pairing_text"],
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["surface_low"],
            fg=STITCH_COLORS["muted"],
            wraplength=296,
            justify="left",
        ).pack(anchor="w")

        for warn in summary["warnings"]:
            tk.Label(
                frame,
                text=f"⚠ {warn}",
                font=(UI_FONT, 9, "bold"),
                fg=STITCH_COLORS["on_error_container"],
                bg=STITCH_COLORS["error_container"],
                padx=10,
                pady=7,
                wraplength=296,
                justify="left",
            ).pack(fill="x", pady=(0, 8))

        # 4 Quick Action Buttons (Stitch Screen 11)
        actions = tk.Frame(frame, bg=STITCH_COLORS["card"])
        actions.pack(fill="x", pady=(0, 10))
        self._stitch_btn(
            actions,
            "⏱  Xin thêm giờ                                        ›",
            lambda: self._show_extra_time_window(15),
            variant="primary",
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        self._stitch_btn(
            actions,
            "⚑  Em nghĩ trang này bị chặn nhầm        ›",
            lambda: self._show_unblock_domain_window(""),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        self._stitch_btn(
            actions,
            "📊  Xem hôm nay em đã dùng gì              ↗",
            lambda: self._on_open_report(self._icon, None),  # type: ignore[arg-type]
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        self._stitch_btn(
            actions,
            "👁  Ứng dụng ghi nhận gì về em?            ↗",
            self._show_transparency_window,
            anchor="w",
        ).pack(fill="x")

        # Footer controls
        footer = tk.Frame(frame, bg=STITCH_COLORS["card"])
        footer.pack(fill="x", pady=(4, 0))
        self._stitch_btn(
            footer,
            "Làm mới",
            lambda: threading.Thread(
                target=lambda: self._dispatch_dialog(
                    "status", {"status": self.get_status()}
                ),
                daemon=True,
            ).start(),
        ).pack(side="left")
        self._stitch_btn(footer, "Đóng", win.destroy).pack(side="right")

    def _show_block_window(self, payload: dict[str, Any]) -> None:
        """Stitch Screen 9 — Giải thích khi bị chặn (Web & Ứng dụng)."""
        kind = str(payload.get("kind") or "app")
        subject = str(payload.get("subject") or "")
        reason = str(payload.get("reason") or "")
        rule_owner = str(payload.get("rule_owner") or "Phụ huynh")
        key = f"block:{kind}:{subject}"
        win, frame = self._acquire_window(
            key, "OpenGuard Kids — Thông báo chặn", topmost=True
        )

        is_domain = kind == "domain"
        badge_bg = (
            STITCH_COLORS["error_container"]
            if is_domain
            else STITCH_COLORS["warning_container"]
        )
        badge_fg = (
            STITCH_COLORS["on_error_container"]
            if is_domain
            else STITCH_COLORS["on_warning_container"]
        )
        heading = (
            "Trang web này tạm thời bị chặn"
            if is_domain
            else "Ứng dụng này tạm thời bị chặn"
        )
        target_label = "Trang web:" if is_domain else "Ứng dụng:"

        header = tk.Frame(frame, bg=STITCH_COLORS["card"])
        header.pack(fill="x", pady=(0, 14))
        tk.Label(
            header,
            text="🌐" if is_domain else "⛔",
            font=(UI_FONT, 16, "bold"),
            bg=badge_bg,
            fg=badge_fg,
            width=3,
            pady=6,
        ).pack(side="left", padx=(0, 12))
        title_col = tk.Frame(header, bg=STITCH_COLORS["card"])
        title_col.pack(side="left", fill="x")
        tk.Label(
            title_col,
            text="Thông báo minh bạch từ OpenGuard Kids",
            font=(UI_FONT, 8, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w")
        tk.Label(
            title_col,
            text=heading,
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w")

        info_box = tk.Frame(
            frame,
            bg=STITCH_COLORS["surface_low"],
            padx=14,
            pady=12,
            highlightthickness=1,
            highlightbackground=STITCH_COLORS["border"],
        )
        info_box.pack(fill="x", pady=(0, 14))

        for lbl, val, bold in (
            (target_label, subject, True),
            ("Lý do:", reason, False),
            ("Người đặt luật:", rule_owner, False),
        ):
            row = tk.Frame(info_box, bg=STITCH_COLORS["surface_low"])
            row.pack(fill="x", pady=3)
            tk.Label(
                row,
                text=lbl,
                font=(UI_FONT, 9, "bold"),
                bg=STITCH_COLORS["surface_low"],
                fg=STITCH_COLORS["muted"],
                width=15,
                anchor="w",
            ).pack(side="left")
            tk.Label(
                row,
                text=val,
                font=(UI_FONT, 10, "bold" if bold else "normal"),
                bg=STITCH_COLORS["surface_low"],
                fg=STITCH_COLORS["text"],
                wraplength=260,
                justify="right",
                anchor="e",
            ).pack(side="right", fill="x", expand=True)

        tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))
        btn_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
        btn_row.pack(fill="x")
        if is_domain:
            self._stitch_btn(
                btn_row,
                "Em nghĩ trang này bị chặn nhầm",
                lambda: self._show_unblock_domain_window(subject),
            ).pack(side="left", padx=(0, 10))
        self._stitch_btn(
            btn_row, "Đã hiểu", win.destroy, variant="primary"
        ).pack(side="right")

    def _show_quota_warning_window(self, payload: dict[str, Any]) -> None:
        """Stitch Screen 10 — Cảnh báo hết giờ (10/5/1p) & Ân hạn 60 giây."""
        raw_mins = payload.get("minutes_left", 5)
        grace_sec = int(payload.get("grace_sec", 60) or 60)
        is_grace = raw_mins == 0 or str(raw_mins) == "0"
        win, frame = self._acquire_window(
            "quota_warning",
            "OpenGuard Kids — Thông báo thời gian",
            topmost=True,
            border_color=STITCH_COLORS["error"] if is_grace else STITCH_COLORS["border"],
        )

        if not is_grace:
            header = tk.Frame(frame, bg=STITCH_COLORS["card"])
            header.pack(fill="x", pady=(0, 12))
            tk.Label(
                header,
                text="🔔",
                font=(UI_FONT, 16),
                bg=STITCH_COLORS["warning_container"],
                fg=STITCH_COLORS["on_warning_container"],
                width=3,
                pady=6,
            ).pack(side="left", padx=(0, 12))
            tcol = tk.Frame(header, bg=STITCH_COLORS["card"])
            tcol.pack(side="left")
            tk.Label(
                tcol,
                text="Nhắc nhở trước khi hết giờ",
                font=(UI_FONT, 8, "bold"),
                bg=STITCH_COLORS["card"],
                fg=STITCH_COLORS["muted"],
            ).pack(anchor="w")
            tk.Label(
                tcol,
                text=f"Còn {raw_mins} phút sử dụng máy tính",
                font=(UI_FONT, 13, "bold"),
                bg=STITCH_COLORS["card"],
                fg=STITCH_COLORS["text"],
            ).pack(anchor="w")

            pills = tk.Frame(frame, bg=STITCH_COLORS["card"])
            pills.pack(fill="x", pady=(0, 12))
            for m_val in (10, 5, 1):
                active = str(raw_mins) == str(m_val)
                tk.Label(
                    pills,
                    text=f"Mốc {m_val} phút" + (" (Hiện tại)" if active else ""),
                    font=(UI_FONT, 8, "bold"),
                    bg=STITCH_COLORS["warning_container"] if active else STITCH_COLORS["surface_low"],
                    fg=STITCH_COLORS["on_warning_container"] if active else STITCH_COLORS["muted"],
                    padx=10,
                    pady=4,
                ).pack(side="left", padx=(0, 6))

            tk.Label(
                frame,
                text=str(
                    payload.get("message")
                    or "Em hãy lưu lại bài tập đang làm trên Word, Scratch hoặc trình duyệt để không bị mất dữ liệu nhé."
                ),
                font=(UI_FONT, 10),
                bg=STITCH_COLORS["card"],
                fg=STITCH_COLORS["text"],
                wraplength=420,
                justify="left",
            ).pack(anchor="w", pady=(0, 14))

            tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))
            btn_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
            btn_row.pack(fill="x")
            self._stitch_btn(
                btn_row, "Xin thêm giờ", lambda: self._show_extra_time_window(15)
            ).pack(side="left")
            self._stitch_btn(
                btn_row, "Em đang lưu bài", win.destroy, variant="primary"
            ).pack(side="right")
            return

        # Grace period 60s countdown variant (Stitch Screen 10 Right)
        header = tk.Frame(frame, bg=STITCH_COLORS["card"])
        header.pack(fill="x", pady=(0, 12))
        tk.Label(
            header,
            text="⏱",
            font=(UI_FONT, 16, "bold"),
            bg=STITCH_COLORS["error_container"],
            fg=STITCH_COLORS["on_error_container"],
            width=3,
            pady=6,
        ).pack(side="left", padx=(0, 12))
        tcol = tk.Frame(header, bg=STITCH_COLORS["card"])
        tcol.pack(side="left")
        tk.Label(
            tcol,
            text="Thời gian ân hạn",
            font=(UI_FONT, 8, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["error"],
        ).pack(anchor="w")
        tk.Label(
            tcol,
            text="Đã hết giờ dùng máy hôm nay",
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w")

        countdown_lbl = tk.Label(
            header,
            text=f"{grace_sec}s",
            font=(UI_FONT, 22, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["error"],
        )
        countdown_lbl.pack(side="right")

        def _tick_countdown(sec_left: int) -> None:
            if not win.winfo_exists():
                return
            countdown_lbl.config(text=f"{max(0, sec_left)}s")
            if sec_left > 0:
                win.after(1000, lambda: _tick_countdown(sec_left - 1))

        win.after(1000, lambda: _tick_countdown(grace_sec - 1))

        tk.Label(
            frame,
            text=f"Máy tính sẽ tự động khóa sau {grace_sec} giây nữa. Em hãy lưu bài ngay hoặc gửi yêu cầu xin thêm giờ cho bố/mẹ.",
            font=(UI_FONT, 10),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        safety_box = tk.Frame(
            frame,
            bg=STITCH_COLORS["surface_low"],
            padx=12,
            pady=10,
            highlightthickness=1,
            highlightbackground=STITCH_COLORS["border"],
        )
        safety_box.pack(fill="x", pady=(0, 14))
        tk.Label(
            safety_box,
            text="☎ Khóa máy không chặn các chức năng liên lạc khẩn cấp và Tổng đài 111.",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["surface_low"],
            fg=STITCH_COLORS["muted"],
            wraplength=396,
            justify="left",
        ).pack(anchor="w")

        tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))
        self._stitch_btn(
            frame,
            "Xin thêm giờ",
            lambda: self._show_extra_time_window(15),
            variant="primary",
        ).pack(fill="x")

    def _show_request_resolved_window(self, payload: dict[str, Any]) -> None:
        win, frame = self._acquire_window(
            "request_resolved",
            "OpenGuard Kids — Phản hồi từ phụ huynh",
            topmost=True,
        )
        status = str(payload.get("status") or "")
        is_ok = status == "approved"
        badge_bg = (
            STITCH_COLORS["success_container"]
            if is_ok
            else STITCH_COLORS["error_container"]
        )
        badge_fg = (
            STITCH_COLORS["on_success_container"]
            if is_ok
            else STITCH_COLORS["on_error_container"]
        )
        tk.Label(
            frame,
            text=f"Phản hồi từ phụ huynh • {payload.get('status_label', '')}",
            font=(UI_FONT, 12, "bold"),
            bg=badge_bg,
            fg=badge_fg,
            padx=12,
            pady=8,
        ).pack(fill="x", pady=(0, 12))
        reply = str(payload.get("parent_reply") or "Không có lời nhắn kèm theo.")
        tk.Label(
            frame,
            text=reply,
            font=(UI_FONT, 10),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
            wraplength=400,
            justify="left",
        ).pack(anchor="w", pady=(0, 14))
        self._stitch_btn(frame, "Đóng", win.destroy, variant="primary").pack(anchor="e")

    def _show_extra_time_window(self, default_minutes: int = 15) -> None:
        """Stitch Screen 8a — Modal Xin thêm giờ."""
        key = "extra_time"
        win, frame = self._acquire_window(key, "OpenGuard Kids — Xin thêm giờ")

        header = tk.Frame(frame, bg=STITCH_COLORS["card"])
        header.pack(fill="x", pady=(0, 14))
        tk.Label(
            header,
            text="⏱",
            font=(UI_FONT, 14, "bold"),
            bg=STITCH_COLORS["secondary_container"],
            fg=STITCH_COLORS["on_secondary_container"],
            width=3,
            pady=6,
        ).pack(side="left", padx=(0, 10))
        tcol = tk.Frame(header, bg=STITCH_COLORS["card"])
        tcol.pack(side="left")
        tk.Label(
            tcol,
            text="Xin thêm giờ",
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w")
        tk.Label(
            tcol,
            text="Gửi lời nhắn để bố/mẹ xem xét mở thêm thời gian cho em.",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w")

        tk.Label(
            frame,
            text="Chọn nhanh mức thời gian đề nghị:",
            font=(UI_FONT, 9, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w", pady=(0, 6))

        mins_var = tk.StringVar(value=str(default_minutes))
        picks = tk.Frame(frame, bg=STITCH_COLORS["card"])
        picks.pack(fill="x", pady=(0, 8))

        pick_15_btn = tk.Button(picks, text="+15 phút", relief="flat", cursor="hand2", pady=7)
        pick_30_btn = tk.Button(picks, text="+30 phút", relief="flat", cursor="hand2", pady=7)

        def _sync_pick_styles() -> None:
            cur = mins_var.get().strip()
            for btn, val in ((pick_15_btn, "15"), (pick_30_btn, "30")):
                active = cur == val
                btn.config(
                    bg=STITCH_COLORS["primary"] if active else STITCH_COLORS["surface_low"],
                    fg="#FFFFFF" if active else STITCH_COLORS["text"],
                    font=(UI_FONT, 10, "bold"),
                    highlightthickness=1,
                    highlightbackground=STITCH_COLORS["primary"] if active else STITCH_COLORS["border"],
                )

        def _choose_mins(val: int) -> None:
            mins_var.set(str(val))
            _sync_pick_styles()

        pick_15_btn.config(command=lambda: _choose_mins(15))
        pick_30_btn.config(command=lambda: _choose_mins(30))
        pick_15_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))
        pick_30_btn.pack(side="left", fill="x", expand=True, padx=(6, 0))
        _sync_pick_styles()

        custom_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
        custom_row.pack(fill="x", pady=(0, 10))
        tk.Label(
            custom_row,
            text="Hoặc nhập số phút khác:",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(side="left", padx=(0, 8))
        mins_entry = tk.Entry(
            custom_row,
            textvariable=mins_var,
            width=8,
            font=(UI_FONT, 10),
            relief="solid",
            bd=1,
        )
        mins_entry.pack(side="left")

        tk.Label(
            frame,
            text="Lý do ngắn gửi bố/mẹ:",
            font=(UI_FONT, 9, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w", pady=(0, 4))
        msg_text = tk.Text(
            frame,
            height=3,
            width=46,
            font=(UI_FONT, 10),
            relief="solid",
            bd=1,
            wrap="word",
        )
        msg_text.pack(fill="x", pady=(0, 10))

        feedback = tk.Label(
            frame,
            text="",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            wraplength=400,
            justify="left",
        )
        feedback.pack(anchor="w", pady=(0, 10))

        tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))
        btn_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
        btn_row.pack(fill="x")
        submit_btn = self._stitch_btn(
            btn_row, "Gửi yêu cầu", lambda: None, variant="primary"
        )

        def _on_feedback(ok: bool, msg: str) -> None:
            if not win.winfo_exists():
                return
            submit_btn.config(state="normal")
            feedback.config(
                text=msg,
                bg=STITCH_COLORS["success_container"] if ok else STITCH_COLORS["error_container"],
                fg=STITCH_COLORS["on_success_container"] if ok else STITCH_COLORS["on_error_container"],
                padx=10,
                pady=6,
            )

        self._form_callbacks[key] = _on_feedback

        def _on_submit() -> None:
            submit_btn.config(state="disabled")
            feedback.config(
                text="Đang gửi yêu cầu...",
                bg=STITCH_COLORS["surface_low"],
                fg=STITCH_COLORS["muted"],
                padx=8,
                pady=4,
            )
            raw_mins = mins_var.get()
            raw_msg = msg_text.get("1.0", "end-1c")

            def _worker() -> None:
                resp = self.submit_extra_time_request(raw_mins, raw_msg)
                ok, text = format_submit_result(resp)
                self._ui_queue.put(
                    ("submit_feedback", {"form_key": key, "ok": ok, "message": text})
                )

            threading.Thread(target=_worker, daemon=True).start()

        submit_btn.config(command=_on_submit)
        self._stitch_btn(btn_row, "Hủy", win.destroy).pack(side="left")
        submit_btn.pack(side="right")

    def _show_unblock_domain_window(self, prefill_domain: str = "") -> None:
        """Stitch Screen 8b — Modal Em nghĩ trang này bị chặn nhầm."""
        key = "unblock_domain"
        win, frame = self._acquire_window(
            key, "OpenGuard Kids — Em nghĩ trang này bị chặn nhầm"
        )

        header = tk.Frame(frame, bg=STITCH_COLORS["card"])
        header.pack(fill="x", pady=(0, 14))
        tk.Label(
            header,
            text="⚑",
            font=(UI_FONT, 14, "bold"),
            bg=STITCH_COLORS["warning_container"],
            fg=STITCH_COLORS["on_warning_container"],
            width=3,
            pady=6,
        ).pack(side="left", padx=(0, 10))
        tcol = tk.Frame(header, bg=STITCH_COLORS["card"])
        tcol.pack(side="left")
        tk.Label(
            tcol,
            text="Em nghĩ trang này bị chặn nhầm",
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w")
        tk.Label(
            tcol,
            text="Nhờ bố/mẹ kiểm tra và mở lại trang web học tập hữu ích.",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w")

        tk.Label(
            frame,
            text="Tên miền website (ví dụ: khoahoc.edu.vn):",
            font=(UI_FONT, 9, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w", pady=(0, 4))
        normalized = normalize_domain_input(prefill_domain) or prefill_domain.strip()
        domain_var = tk.StringVar(value=normalized)
        tk.Entry(
            frame,
            textvariable=domain_var,
            width=46,
            font=(UI_FONT, 10),
            relief="solid",
            bd=1,
        ).pack(fill="x", pady=(0, 3))
        tk.Label(
            frame,
            text="Hệ thống chỉ gửi tên miền chính, không gửi đường dẫn chi tiết (NT2).",
            font=(UI_FONT, 8),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w", pady=(0, 10))

        tk.Label(
            frame,
            text="Lý do ngắn gửi bố/mẹ:",
            font=(UI_FONT, 9, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
        ).pack(anchor="w", pady=(0, 4))
        msg_text = tk.Text(
            frame,
            height=3,
            width=46,
            font=(UI_FONT, 10),
            relief="solid",
            bd=1,
            wrap="word",
        )
        msg_text.pack(fill="x", pady=(0, 10))

        feedback = tk.Label(
            frame,
            text="",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            wraplength=400,
            justify="left",
        )
        feedback.pack(anchor="w", pady=(0, 10))

        tk.Frame(frame, bg=STITCH_COLORS["border"], height=1).pack(fill="x", pady=(0, 12))
        btn_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
        btn_row.pack(fill="x")
        submit_btn = self._stitch_btn(
            btn_row, "Gửi yêu cầu", lambda: None, variant="primary"
        )

        def _on_feedback(ok: bool, msg: str) -> None:
            if not win.winfo_exists():
                return
            submit_btn.config(state="normal")
            feedback.config(
                text=msg,
                bg=STITCH_COLORS["success_container"] if ok else STITCH_COLORS["error_container"],
                fg=STITCH_COLORS["on_success_container"] if ok else STITCH_COLORS["on_error_container"],
                padx=10,
                pady=6,
            )

        self._form_callbacks[key] = _on_feedback

        def _on_submit() -> None:
            submit_btn.config(state="disabled")
            feedback.config(
                text="Đang gửi yêu cầu...",
                bg=STITCH_COLORS["surface_low"],
                fg=STITCH_COLORS["muted"],
                padx=8,
                pady=4,
            )
            raw_dom = domain_var.get()
            raw_msg = msg_text.get("1.0", "end-1c")

            def _worker() -> None:
                resp = self.submit_unblock_domain_request(raw_dom, raw_msg)
                ok, text = format_submit_result(resp)
                self._ui_queue.put(
                    ("submit_feedback", {"form_key": key, "ok": ok, "message": text})
                )

            threading.Thread(target=_worker, daemon=True).start()

        submit_btn.config(command=_on_submit)
        self._stitch_btn(btn_row, "Hủy", win.destroy).pack(side="left")
        submit_btn.pack(side="right")

    def _show_transparency_window(self) -> None:
        """Stitch Screen 7 summary — Ứng dụng này ghi nhận gì về em?"""
        win, frame = self._acquire_window("transparency", TRANSPARENCY_TITLE)
        tk.Label(
            frame,
            text=TRANSPARENCY_TITLE,
            font=(UI_FONT, 13, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["primary"],
        ).pack(anchor="w", pady=(0, 4))
        tk.Label(
            frame,
            text="OpenGuard Kids luôn minh bạch với em và bố mẹ về mọi thông tin được lưu lại.",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["muted"],
        ).pack(anchor="w", pady=(0, 12))

        cols = tk.Frame(frame, bg=STITCH_COLORS["card"])
        cols.pack(fill="x", pady=(0, 12))

        allow_box = tk.Frame(
            cols,
            bg=STITCH_COLORS["success_container"],
            padx=12,
            pady=12,
            highlightthickness=1,
            highlightbackground=STITCH_COLORS["success"],
        )
        allow_box.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(
            allow_box,
            text="✓ Có ghi nhận",
            font=(UI_FONT, 11, "bold"),
            bg=STITCH_COLORS["success_container"],
            fg=STITCH_COLORS["on_success_container"],
        ).pack(anchor="w", pady=(0, 6))
        for item in (
            "• Tên ứng dụng em mở (Scratch, Word)",
            "• Tên miền chính (vd: khanacademy.org)",
            "• Thời lượng sử dụng mỗi ngày",
            "• Thời điểm mở app hoặc bị chặn",
        ):
            tk.Label(
                allow_box,
                text=item,
                font=(UI_FONT, 9),
                bg=STITCH_COLORS["success_container"],
                fg=STITCH_COLORS["on_success_container"],
                justify="left",
            ).pack(anchor="w", pady=2)

        deny_box = tk.Frame(
            cols,
            bg=STITCH_COLORS["error_container"],
            padx=12,
            pady=12,
            highlightthickness=1,
            highlightbackground=STITCH_COLORS["error"],
        )
        deny_box.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(
            deny_box,
            text="✕ KHÔNG bao giờ ghi nhận",
            font=(UI_FONT, 11, "bold"),
            bg=STITCH_COLORS["error_container"],
            fg=STITCH_COLORS["on_error_container"],
        ).pack(anchor="w", pady=(0, 6))
        for item in (
            "• Tin nhắn trò chuyện riêng tư",
            "• Các phím em gõ trên bàn phím",
            "• Ảnh chụp màn hình hay camera",
            "• Địa chỉ URL chi tiết từng trang",
        ):
            tk.Label(
                deny_box,
                text=item,
                font=(UI_FONT, 9),
                bg=STITCH_COLORS["error_container"],
                fg=STITCH_COLORS["on_error_container"],
                justify="left",
            ).pack(anchor="w", pady=2)

        tk.Label(
            frame,
            text="• Dữ liệu cũ tự động xóa sau 90 ngày. Tổng đài 111 & trang học tập (111.gov.vn) luôn được mở.",
            font=(UI_FONT, 9),
            bg=STITCH_COLORS["surface_low"],
            fg=STITCH_COLORS["muted"],
            padx=10,
            pady=8,
            wraplength=480,
            justify="left",
        ).pack(fill="x", pady=(0, 12))

        btn_row = tk.Frame(frame, bg=STITCH_COLORS["card"])
        btn_row.pack(fill="x")
        privacy_url = self._derive_privacy_url()
        if privacy_url:
            self._stitch_btn(
                btn_row,
                "Mở trang chi tiết trên trình duyệt",
                lambda: self._open_url_fn(privacy_url),
            ).pack(side="left")
        self._stitch_btn(frame if not privacy_url else btn_row, "Em đã hiểu", win.destroy, variant="primary").pack(side="right")

    def _show_info_window(self, title: str, message: str) -> None:
        win, frame = self._acquire_window("info", title)
        tk.Label(
            frame,
            text=title,
            font=(UI_FONT, 11, "bold"),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["primary"],
        ).pack(anchor="w", pady=(0, 6))
        tk.Label(
            frame,
            text=message,
            font=(UI_FONT, 10),
            bg=STITCH_COLORS["card"],
            fg=STITCH_COLORS["text"],
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 12))
        self._stitch_btn(frame, "Đóng", win.destroy, variant="primary").pack(anchor="e")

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
