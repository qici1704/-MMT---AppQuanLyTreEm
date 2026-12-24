"""Named Pipe IPC server & client giao tiếp giữa Windows Service và Tray UI."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import threading
from collections import deque
from typing import Any, Callable

import ntsecuritycon
import psutil
import pywintypes
import win32api
import win32file
import win32pipe
import win32security
import winerror

from .config import PIPE_NAME

logger = logging.getLogger(__name__)

_BUF_SIZE = 65536


def _build_pipe_security_attributes() -> win32security.SECURITY_ATTRIBUTES:
    """Giữ DACL mặc định của tiến trình (SYSTEM/Admin/owner) và cấp đọc/ghi pipe cho Authenticated Users."""
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
    )
    try:
        dacl = win32security.GetTokenInformation(token, win32security.TokenDefaultDacl)
    finally:
        win32api.CloseHandle(token)

    au_sid = win32security.CreateWellKnownSid(win32security.WinAuthenticatedUserSid)
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE,
        au_sid,
    )
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _get_pipe_client_pid(handle: int) -> int | None:
    """Lấy PID của tiến trình client kết nối Named Pipe (chống giả mạo tray_alive)."""
    try:
        pid = ctypes.c_ulong(0)
        if ctypes.windll.kernel32.GetNamedPipeClientProcessId(int(handle), ctypes.byref(pid)):
            return int(pid.value)
    except Exception:
        return None
    return None


def _is_trusted_tray_client(handle: int) -> bool:
    pid = _get_pipe_client_pid(handle)
    if pid is None:
        return True
    if pid == os.getpid():
        return True
    try:
        cmdline = " ".join(psutil.Process(pid).cmdline()).lower()
        return ("agent.tray" in cmdline) or ("tray_app.py" in cmdline)
    except (psutil.Error, OSError):
        return False


def _read_line_from_handle(handle: int, max_bytes: int = _BUF_SIZE) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            hr, data = win32file.ReadFile(handle, 4096)
        except pywintypes.error as exc:
            if exc.winerror in (
                winerror.ERROR_BROKEN_PIPE,
                winerror.ERROR_NO_DATA,
                winerror.ERROR_PIPE_NOT_CONNECTED,
            ):
                return b"".join(chunks) if chunks else None
            raise
        if not data:
            return b"".join(chunks) if chunks else None
        total += len(data)
        if total > max_bytes:
            raise ValueError("Thông điệp Named Pipe vượt quá giới hạn kích thước")
        chunks.append(data)
        if b"\n" in data:
            return b"".join(chunks)


def send_pipe_request(
    payload: dict[str, Any],
    pipe_name: str = PIPE_NAME,
    timeout_ms: int = 3000,
) -> dict[str, Any]:
    """Gửi 1 thông điệp JSON qua Named Pipe và nhận 1 dòng JSON phản hồi."""
    handle = None
    while handle is None:
        try:
            handle = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_PIPE_BUSY:
                win32pipe.WaitNamedPipe(pipe_name, timeout_ms)
            else:
                raise

    try:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        win32file.WriteFile(handle, raw)
        resp_bytes = _read_line_from_handle(handle)
        if not resp_bytes:
            raise EOFError("Service đóng Named Pipe trước khi trả lời")
        line = resp_bytes.split(b"\n", 1)[0].decode("utf-8")
        return json.loads(line)
    finally:
        win32api.CloseHandle(handle)


class IpcServer:
    """Server Named Pipe nhận lệnh từ Tray và đẩy thông báo ngược lại."""

    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        on_tray_alive: Callable[[], None] | None = None,
        on_tray_idle: Callable[[float], None] | None = None,
        on_active_app: Callable[[str], None] | None = None,
        status_provider: Callable[[], dict[str, Any]] | None = None,
        request_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.pipe_name = pipe_name
        self._on_tray_alive = on_tray_alive
        self._on_tray_idle = on_tray_idle
        self._on_active_app = on_active_app
        self._status_provider = status_provider
        self._request_handler = request_handler
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._notif_lock = threading.Lock()
        self._notifications: deque[dict[str, Any]] = deque(maxlen=100)

    def push_notification(self, notification: dict[str, Any]) -> None:
        with self._notif_lock:
            self._notifications.append(notification)

    def _drain_notifications(self) -> list[dict[str, Any]]:
        with self._notif_lock:
            items = list(self._notifications)
            self._notifications.clear()
            return items

    def start(self, wait_ready_timeout: float = 2.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._ready_event.clear()
        self._thread = threading.Thread(
            target=self._accept_loop, name="OGK-IPC-Server", daemon=True
        )
        self._thread.start()
        self._ready_event.wait(timeout=wait_ready_timeout)

    def stop(self) -> None:
        self._stop_event.set()
        try:
            # Mở kết nối giả để đánh thức ConnectNamedPipe đang block.
            handle = win32file.CreateFile(
                self.pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            win32api.CloseHandle(handle)
        except pywintypes.error:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _create_pipe_instance(self) -> int:
        sa = _build_pipe_security_attributes()
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            _BUF_SIZE,
            _BUF_SIZE,
            0,
            sa,
        )

    def _accept_loop(self) -> None:
        try:
            pipe = self._create_pipe_instance()
        except Exception:
            logger.exception("Không thể tạo Named Pipe %s", self.pipe_name)
            self._ready_event.set()
            return
        self._ready_event.set()

        while not self._stop_event.is_set():
            try:
                win32pipe.ConnectNamedPipe(pipe, None)
            except pywintypes.error as exc:
                if exc.winerror != winerror.ERROR_PIPE_CONNECTED:
                    win32api.CloseHandle(pipe)
                    try:
                        pipe = self._create_pipe_instance()
                    except Exception:
                        logger.exception("Không thể tạo lại Named Pipe %s", self.pipe_name)
                        break
                    continue

            if self._stop_event.is_set():
                try:
                    win32pipe.DisconnectNamedPipe(pipe)
                except pywintypes.error:
                    pass
                win32api.CloseHandle(pipe)
                break

            # Tạo sẵn instance kế tiếp trước khi phục vụ client để không bị hụt pipe khi gọi liên tiếp.
            try:
                next_pipe = self._create_pipe_instance()
            except Exception:
                logger.exception("Không thể tạo Named Pipe kế tiếp %s", self.pipe_name)
                next_pipe = None

            t = threading.Thread(
                target=self._handle_client,
                args=(pipe,),
                name="OGK-IPC-Client",
                daemon=True,
            )
            t.start()
            if next_pipe is None:
                break
            pipe = next_pipe

    def _handle_client(self, pipe: int) -> None:
        try:
            buffer = b""
            while not self._stop_event.is_set():
                raw = _read_line_from_handle(pipe)
                if raw is None:
                    break
                buffer += raw
                while b"\n" in buffer:
                    line_bytes, buffer = buffer.split(b"\n", 1)
                    line = line_bytes.decode("utf-8").strip()
                    if not line:
                        continue
                    resp = self._handle_message(line, trusted_tray=_is_trusted_tray_client(pipe))
                    out = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
                    win32file.WriteFile(pipe, out)
        except ValueError as exc:
            logger.warning("Từ chối thông điệp Named Pipe không hợp lệ: %s", exc)
        except pywintypes.error as exc:
            if exc.winerror not in (
                winerror.ERROR_BROKEN_PIPE,
                winerror.ERROR_NO_DATA,
                winerror.ERROR_PIPE_NOT_CONNECTED,
            ):
                logger.warning("Lỗi Named Pipe client: %s", exc)
        except Exception:
            logger.exception("Lỗi xử lý thông điệp IPC")
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe)
            except pywintypes.error:
                pass
            win32api.CloseHandle(pipe)

    def _handle_message(self, raw_line: str, *, trusted_tray: bool = True) -> dict[str, Any]:
        try:
            msg = json.loads(raw_line)
        except ValueError:
            return {"ok": False, "error": "invalid_json"}

        if not isinstance(msg, dict):
            return {"ok": False, "error": "invalid_payload"}

        op = msg.get("op")
        if op == "tray_alive":
            if not trusted_tray:
                logger.warning("Từ chối tín hiệu tray_alive từ tiến trình không hợp lệ")
                return {"ok": False, "error": "untrusted_client"}
            if self._on_tray_alive is not None:
                self._on_tray_alive()
            if self._on_tray_idle is not None and "idle_sec" in msg:
                try:
                    self._on_tray_idle(float(msg["idle_sec"]))
                except (TypeError, ValueError):
                    pass
            if self._on_active_app is not None and "active_app" in msg:
                try:
                    self._on_active_app(str(msg["active_app"] or "").strip())
                except Exception:
                    pass
            return {
                "ok": True,
                "op": "tray_alive",
                "notifications": self._drain_notifications(),
            }

        if op == "get_status":
            status = self._status_provider() if self._status_provider else {}
            return {"ok": True, "op": "get_status", **status}

        if op == "submit_request":
            if self._request_handler is None:
                return {"ok": False, "error": "request_handler_unavailable"}
            return self._request_handler(msg)

        return {"ok": False, "error": f"unknown_op:{op}"}
