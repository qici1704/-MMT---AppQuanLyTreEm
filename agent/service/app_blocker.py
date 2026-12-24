"""Kiểm soát ứng dụng theo tên tiến trình và SHA-256 tệp thực thi (F2, NT4)."""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import time
from pathlib import Path
from typing import Any, Callable

import psutil

from .storage import AgentStorage, utc_now_iso

logger = logging.getLogger(__name__)

# Các tiến trình cốt lõi không bao giờ bị kết thúc ở chế độ allowlist để tránh treo Windows.
_PROTECTED_SYSTEM_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "explorer.exe",
        "conhost.exe",
    }
)


def get_foreground_app_name() -> str:
    """Lấy tên tiến trình của cửa sổ đang hoạt động (NT2: chỉ tên tiến trình, không đọc tiêu đề cửa sổ)."""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return ""
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value <= 4:
            return ""
        return str(psutil.Process(pid.value).name() or "").strip()
    except (AttributeError, OSError, psutil.Error):
        return ""


def compute_file_sha256(path: Path) -> str:
    """Tính SHA-256 hex chữ thường của một tệp thực thi."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


class AppBlocker:
    """Quét tiến trình, đối chiếu tên + SHA-256 (có cache), kết thúc và đẩy lý do ra Tray."""

    def __init__(
        self,
        storage: AgentStorage,
        notify_fn: Callable[[dict[str, Any]], None],
        *,
        process_iter_fn: Callable[..., Any] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        block_cooldown_sec: float = 5.0,
    ) -> None:
        self.storage = storage
        self._notify_fn = notify_fn
        self._process_iter_fn = process_iter_fn or psutil.process_iter
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._block_cooldown_sec = block_cooldown_sec

        self._own_pid = os.getpid()
        self._hash_cache: dict[str, tuple[int, int, str]] = {}
        self._recent_blocks: dict[int, float] = {}

    def get_exe_sha256(self, exe_path: str | None) -> str:
        """Lấy SHA-256 tệp thực thi, tái sử dụng cache nếu mtime và size không đổi."""
        if not exe_path:
            return ""
        try:
            st = os.stat(exe_path)
            key = os.path.normcase(os.path.abspath(exe_path))
            cached = self._hash_cache.get(key)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                return cached[2]
            digest = compute_file_sha256(Path(exe_path))
            self._hash_cache[key] = (st.st_mtime_ns, st.st_size, digest)
            return digest
        except OSError:
            return ""

    @staticmethod
    def _terminate_process(proc: Any) -> bool:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=0.3)
            except psutil.TimeoutExpired:
                proc.kill()
            return True
        except psutil.NoSuchProcess:
            return True
        except psutil.AccessDenied:
            logger.warning("Không đủ quyền kết thúc tiến trình pid=%s", getattr(proc, "pid", "?"))
            return False

    def _match_blocklist(
        self,
        proc_name: str,
        exe_path: str | None,
        name_rules: dict[str, dict[str, Any]],
        sha_rules: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        if proc_name in name_rules:
            return name_rules[proc_name]
        if sha_rules and exe_path:
            digest = self.get_exe_sha256(exe_path)
            if digest and digest in sha_rules:
                return sha_rules[digest]
        return None

    @staticmethod
    def _is_tray_process(proc: Any) -> bool:
        try:
            cmdline = " ".join(proc.cmdline()).lower()
            return ("agent.tray" in cmdline) or ("tray_app.py" in cmdline)
        except (AttributeError, psutil.Error, OSError):
            return False

    def _is_allowed(
        self,
        proc: Any,
        proc_name: str,
        exe_path: str | None,
        allow_rules: list[tuple[str, str]],
    ) -> bool:
        if proc_name in _PROTECTED_SYSTEM_NAMES or self._is_tray_process(proc):
            return True
        digest: str | None = None
        for r_name, r_sha in allow_rules:
            if r_name and r_sha:
                if proc_name != r_name:
                    continue
                if digest is None and exe_path:
                    digest = self.get_exe_sha256(exe_path)
                if digest and digest == r_sha:
                    return True
            elif r_name and proc_name == r_name:
                return True
            elif r_sha:
                if digest is None and exe_path:
                    digest = self.get_exe_sha256(exe_path)
                if digest and digest == r_sha:
                    return True
        return False

    def scan_and_enforce(
        self,
        policy: dict[str, Any],
        device_id: str,
        child_id: str,
    ) -> list[dict[str, str]]:
        """Quét tiến trình đang chạy theo chính sách apps. Trả về danh sách tiến trình đã chặn."""
        apps_cfg = policy.get("apps") or {}
        mode = str(apps_cfg.get("mode", "blocklist")).strip().lower()
        rules = apps_cfg.get("rules") or []
        if mode == "blocklist" and not rules:
            return []

        now_mono = self._monotonic_fn()
        self._recent_blocks = {
            pid: ts for pid, ts in self._recent_blocks.items() if (now_mono - ts) < 30.0
        }

        policy_id = str(policy.get("policy_id", ""))
        updated_by = str(policy.get("updated_by", "Phụ huynh"))

        name_block_rules: dict[str, dict[str, Any]] = {}
        sha_block_rules: dict[str, dict[str, Any]] = {}
        allow_rules: list[tuple[str, str]] = []

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            action = str(rule.get("action", "block")).strip().lower()
            r_name = str(rule.get("name", "")).strip().lower()
            r_sha = str(rule.get("sha256", "")).strip().lower()
            if action == "block":
                if r_name:
                    name_block_rules[r_name] = rule
                if r_sha:
                    sha_block_rules[r_sha] = rule
            elif action == "allow" and (r_name or r_sha):
                allow_rules.append((r_name, r_sha))

        if mode == "blocklist" and not name_block_rules and not sha_block_rules:
            return []

        blocked: list[dict[str, str]] = []
        for proc in self._process_iter_fn(["pid", "name", "exe"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                if pid <= 4 or pid == self._own_pid:
                    continue
                if (now_mono - self._recent_blocks.get(pid, -1e9)) < self._block_cooldown_sec:
                    continue

                raw_name = str(info.get("name") or "")
                proc_name = raw_name.strip().lower()
                exe_path = info.get("exe")
                if not proc_name:
                    continue

                matched_rule: dict[str, Any] | None = None
                if mode == "allowlist":
                    matched_rule = self._match_blocklist(
                        proc_name, exe_path, name_block_rules, sha_block_rules
                    )
                    if matched_rule is None and not self._is_allowed(
                        proc, proc_name, exe_path, allow_rules
                    ):
                        matched_rule = {
                            "name": raw_name,
                            "reason": "Ứng dụng không nằm trong danh sách được phép",
                        }
                else:
                    matched_rule = self._match_blocklist(
                        proc_name, exe_path, name_block_rules, sha_block_rules
                    )

                if matched_rule is None:
                    continue

                if not self._terminate_process(proc):
                    continue

                self._recent_blocks[pid] = now_mono
                subject = raw_name or str(matched_rule.get("name", "unknown"))
                reason = str(
                    matched_rule.get("reason") or "Ứng dụng nằm trong danh sách bị chặn"
                )
                self.storage.enqueue_event(
                    {
                        "ts": utc_now_iso(),
                        "device_id": device_id,
                        "child_id": child_id,
                        "type": "blocked_app",
                        "subject": subject,
                        "duration_sec": 0,
                        "policy_id": policy_id,
                    }
                )
                self._notify_fn(
                    {
                        "op": "notify_block",
                        "kind": "app",
                        "subject": subject,
                        "reason": reason,
                        "rule_owner": updated_by,
                    }
                )
                blocked.append(
                    {"subject": subject, "reason": reason, "rule_owner": updated_by}
                )
                logger.info("Đã chặn ứng dụng %s (lý do=%s)", subject, reason)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return blocked
