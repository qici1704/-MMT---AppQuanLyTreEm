"""Ứng dụng khay hệ thống (Tray UI) bản Mốc 1 cho OpenGuard Kids."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
from typing import Any, Callable

import pystray
from PIL import Image, ImageDraw

from agent.service.config import PIPE_NAME
from agent.service.ipc_server import send_pipe_request
from agent.service.time_tracker import get_idle_seconds

logger = logging.getLogger(__name__)

TRAY_ALIVE_INTERVAL_SEC = 10.0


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


class TrayApp:
    """Tray thử nghiệm: hiện biểu tượng, thông báo khởi động và gửi tray_alive định kỳ."""

    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        alive_interval_sec: float = TRAY_ALIVE_INTERVAL_SEC,
        send_fn: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
    ) -> None:
        self.pipe_name = pipe_name
        self.alive_interval_sec = alive_interval_sec
        self._send_fn = send_fn or (
            lambda payload, pipe: send_pipe_request(payload, pipe_name=pipe)
        )
        self._stop_event = threading.Event()
        self._icon: pystray.Icon | None = None
        self._hb_thread: threading.Thread | None = None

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
            self._show_notification(notif)
        return resp

    def get_status(self) -> dict[str, Any] | None:
        try:
            return self._send_fn({"op": "get_status"}, self.pipe_name)
        except Exception as exc:
            logger.warning("Không lấy được trạng thái từ service: %s", exc)
            return None

    def _show_notification(self, notif: dict[str, Any]) -> None:
        if self._icon is None:
            return
        op = notif.get("op", "")
        if op == "notify_block":
            msg = (
                f"Đã chặn {notif.get('subject', '')}\n"
                f"Lý do: {notif.get('reason', '')}\n"
                f"Người đặt luật: {notif.get('rule_owner', '')}"
            )
            self._icon.notify(msg, "OpenGuard Kids")
        elif op == "quota_warning":
            self._icon.notify(
                f"Còn {notif.get('minutes_left', '?')} phút sử dụng hôm nay.",
                "OpenGuard Kids",
            )
        elif op == "request_resolved":
            self._icon.notify(
                f"Phụ huynh đã phản hồi ({notif.get('status', '')}): {notif.get('parent_reply', '')}",
                "OpenGuard Kids",
            )

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            self.send_alive_once()
            self._stop_event.wait(self.alive_interval_sec)

    def _on_check_status(self, icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        status = self.get_status()
        if not status or not status.get("ok"):
            icon.notify("Không kết nối được tới Windows Service.", "OpenGuard Kids")
            return
        enrolled = "Đã ghép đôi" if status.get("enrolled") else "Chưa ghép đôi"
        state = status.get("agent_state", "unknown")
        icon.notify(f"Trạng thái: {enrolled} ({state})", "OpenGuard Kids")

    def _on_exit(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.stop()

    def _on_setup(self, icon: pystray.Icon) -> None:
        icon.visible = True
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop, name="OGK-Tray-Alive", daemon=True
        )
        self._hb_thread.start()
        try:
            icon.notify(
                "OpenGuard Kids đang hoạt động để hỗ trợ bạn.",
                "OpenGuard Kids",
            )
        except Exception:
            logger.debug("Bỏ qua lỗi toast khởi động trên môi trường hiện tại")

    def run(self) -> int:
        menu = pystray.Menu(
            pystray.MenuItem("Xem trạng thái", self._on_check_status),
            pystray.MenuItem("Thoát Tray (dừng Agent)", self._on_exit),
        )
        self._icon = pystray.Icon(
            "OpenGuardKids",
            create_tray_icon_image(),
            "OpenGuard Kids",
            menu=menu,
        )
        try:
            self._icon.run(setup=self._on_setup)
            return 0
        except Exception:
            logger.exception("Không hiển thị được biểu tượng khay hệ thống (NT1/F5)")
            return 1
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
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
