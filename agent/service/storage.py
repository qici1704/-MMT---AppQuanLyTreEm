"""Kho lưu trữ SQLite cục bộ, mã hóa DPAPI và khóa ACL thư mục cho Agent."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import win32crypt

from .config import DEFAULT_OFFLINE_MAX_DAYS, EVENT_FIELDS, VALID_EVENT_TYPES

_DPAPI_LOCAL_MACHINE = 0x04

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS device_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    device_id TEXT NOT NULL,
    child_id TEXT NOT NULL,
    child_name TEXT NOT NULL,
    access_token_enc BLOB NOT NULL,
    refresh_token_enc BLOB NOT NULL,
    hmac_secret_enc BLOB NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    quota_used_sec INTEGER NOT NULL DEFAULT 0,
    quota_date TEXT NOT NULL DEFAULT '',
    last_sync_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_cache (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    policy_json TEXT NOT NULL,
    hmac_sha256 TEXT NOT NULL,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    device_id TEXT NOT NULL,
    child_id TEXT NOT NULL,
    type TEXT NOT NULL,
    subject TEXT NOT NULL,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    policy_id TEXT NOT NULL,
    batch_idempotency_key TEXT
);

CREATE TABLE IF NOT EXISTS applied_commands (
    command_id TEXT PRIMARY KEY,
    command_type TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def dpapi_encrypt(plaintext: str) -> bytes:
    if not plaintext:
        return b""
    return win32crypt.CryptProtectData(
        plaintext.encode("utf-8"),
        "OpenGuardKids",
        None,
        None,
        None,
        _DPAPI_LOCAL_MACHINE,
    )


def dpapi_decrypt(blob: bytes) -> str:
    if not blob:
        return ""
    _, data = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
    return data.decode("utf-8")


def secure_data_dir(data_dir: Path) -> None:
    """Tạo thư mục dữ liệu và đặt ACL chỉ cho SYSTEM & Administrators toàn quyền."""
    data_dir.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [
            "icacls",
            str(data_dir),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PermissionError(
            f"Không thể đặt ACL cho {data_dir}: {res.stderr.strip() or res.stdout.strip()}"
        )


class AgentStorage:
    """Quản lý SQLite cục bộ cho định danh thiết bị, chính sách, hàng đợi sự kiện và lệnh."""

    def __init__(self, db_path: Path, apply_acl: bool = False) -> None:
        self.db_path = Path(db_path)
        if apply_acl:
            secure_data_dir(self.db_path.parent)
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path), timeout=5.0, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AgentStorage:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def save_enrollment(
        self,
        device_id: str,
        child_id: str,
        child_name: str,
        access_token: str,
        refresh_token: str,
        hmac_secret: str,
        synced_at: str | None = None,
    ) -> None:
        now = synced_at or utc_now_iso()
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT device_id, child_id, revoked FROM device_state WHERE id = 1"
            ).fetchone()
            should_reset_stale = existing is not None and (
                existing["device_id"] != device_id
                or existing["child_id"] != child_id
                or bool(existing["revoked"])
            )
            if should_reset_stale:
                self._conn.execute("DELETE FROM policy_cache")
                self._conn.execute("DELETE FROM event_queue")
                self._conn.execute("DELETE FROM applied_commands")

            self._conn.execute(
                """
                INSERT INTO device_state (
                    id, device_id, child_id, child_name,
                    access_token_enc, refresh_token_enc, hmac_secret_enc,
                    revoked, quota_used_sec, quota_date, last_sync_at, updated_at
                ) VALUES (1, ?, ?, ?, ?, ?, ?, 0, 0, '', ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    device_id = excluded.device_id,
                    child_id = excluded.child_id,
                    child_name = excluded.child_name,
                    access_token_enc = excluded.access_token_enc,
                    refresh_token_enc = excluded.refresh_token_enc,
                    hmac_secret_enc = excluded.hmac_secret_enc,
                    revoked = 0,
                    quota_used_sec = CASE WHEN ? THEN 0 ELSE device_state.quota_used_sec END,
                    quota_date = CASE WHEN ? THEN '' ELSE device_state.quota_date END,
                    last_sync_at = excluded.last_sync_at,
                    updated_at = excluded.updated_at
                """,
                (
                    device_id,
                    child_id,
                    child_name,
                    dpapi_encrypt(access_token),
                    dpapi_encrypt(refresh_token),
                    dpapi_encrypt(hmac_secret),
                    now,
                    now,
                    1 if should_reset_stale else 0,
                    1 if should_reset_stale else 0,
                ),
            )

    def get_device_state(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM device_state WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        return {
            "device_id": row["device_id"],
            "child_id": row["child_id"],
            "child_name": row["child_name"],
            "access_token": dpapi_decrypt(bytes(row["access_token_enc"])),
            "refresh_token": dpapi_decrypt(bytes(row["refresh_token_enc"])),
            "hmac_secret": dpapi_decrypt(bytes(row["hmac_secret_enc"])),
            "revoked": bool(row["revoked"]),
            "quota_used_sec": row["quota_used_sec"],
            "quota_date": row["quota_date"],
            "last_sync_at": row["last_sync_at"],
            "updated_at": row["updated_at"],
        }

    def update_tokens(self, access_token: str, refresh_token: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE device_state
                SET access_token_enc = ?, refresh_token_enc = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    dpapi_encrypt(access_token),
                    dpapi_encrypt(refresh_token),
                    utc_now_iso(),
                ),
            )

    def mark_revoked(self) -> None:
        """Xóa token cục bộ và đánh dấu thiết bị bị thu hồi (F5)."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE device_state
                SET access_token_enc = ?, refresh_token_enc = ?, revoked = 1, updated_at = ?
                WHERE id = 1
                """,
                (b"", b"", utc_now_iso()),
            )

    def update_last_sync(self, synced_at: str | None = None) -> None:
        now = synced_at or utc_now_iso()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE device_state SET last_sync_at = ?, updated_at = ? WHERE id = 1",
                (now, now),
            )

    def get_quota_used(self, today_date: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT quota_used_sec, quota_date FROM device_state WHERE id = 1"
            ).fetchone()
        if row is None or row["quota_date"] != today_date:
            return 0
        return int(row["quota_used_sec"])

    def add_quota_used(self, seconds: int, today_date: str) -> int:
        if seconds < 0:
            raise ValueError("seconds phải >= 0")
        with self._lock:
            current = self.get_quota_used(today_date)
            new_total = current + seconds
            with self._conn:
                self._conn.execute(
                    """
                    UPDATE device_state
                    SET quota_used_sec = ?, quota_date = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (new_total, today_date, utc_now_iso()),
                )
            return new_total

    def save_policy(
        self, policy: dict[str, Any], hmac_sha256: str, verified_at: str | None = None
    ) -> bool:
        """Lưu chính sách nếu policy_version >= phiên bản cục bộ (chống hạ cấp)."""
        new_version = int(policy["policy_version"])
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_version FROM policy_cache WHERE id = 1"
            ).fetchone()
            if row is not None and new_version < int(row["policy_version"]):
                return False

            now = verified_at or utc_now_iso()
            payload = json.dumps(policy, ensure_ascii=False, separators=(",", ":"))
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO policy_cache (
                        id, policy_id, policy_version, policy_json, hmac_sha256, verified_at
                    ) VALUES (1, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        policy_id = excluded.policy_id,
                        policy_version = excluded.policy_version,
                        policy_json = excluded.policy_json,
                        hmac_sha256 = excluded.hmac_sha256,
                        verified_at = excluded.verified_at
                    """,
                    (policy["policy_id"], new_version, payload, hmac_sha256, now),
                )
                self._conn.execute(
                    "UPDATE device_state SET last_sync_at = ?, updated_at = ? WHERE id = 1",
                    (now, now),
                )
            return True

    def get_policy(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM policy_cache WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        return {
            "policy": json.loads(row["policy_json"]),
            "policy_id": row["policy_id"],
            "policy_version": int(row["policy_version"]),
            "hmac_sha256": row["hmac_sha256"],
            "verified_at": row["verified_at"],
        }

    def is_offline_expired(
        self, now: datetime | None = None, max_days: int | None = None
    ) -> bool:
        state = self.get_device_state()
        if state is None:
            return False
        cached = self.get_policy()
        if max_days is None:
            max_days = (
                int(cached["policy"].get("offline_max_days", DEFAULT_OFFLINE_MAX_DAYS))
                if cached
                else DEFAULT_OFFLINE_MAX_DAYS
            )
        ref = now or datetime.now(timezone.utc)
        last_sync = parse_utc_iso(state["last_sync_at"])
        return (ref - last_sync) > timedelta(days=max_days)


    def enqueue_event(self, event: dict[str, Any]) -> int:
        """Ghi sự kiện vào hàng đợi, chỉ giữ đúng 7 trường chuẩn F3/NT2."""
        missing = [f for f in EVENT_FIELDS if f not in event]
        if missing:
            raise ValueError(f"Thiếu trường sự kiện bắt buộc: {missing}")
        if event["type"] not in VALID_EVENT_TYPES:
            raise ValueError(f"Loại sự kiện không hợp lệ: {event['type']}")

        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO event_queue (
                    ts, device_id, child_id, type, subject, duration_sec, policy_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(event["ts"]),
                    str(event["device_id"]),
                    str(event["child_id"]),
                    str(event["type"]),
                    str(event["subject"]),
                    int(event["duration_sec"]),
                    str(event["policy_id"]),
                ),
            )
        return int(cur.lastrowid)

    def peek_event_batch(self, limit: int = 100) -> tuple[str, list[dict[str, Any]]] | None:
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT batch_idempotency_key FROM event_queue
                WHERE batch_idempotency_key IS NOT NULL
                ORDER BY id ASC LIMIT 1
                """
            ).fetchone()
            if existing is not None:
                key = str(existing["batch_idempotency_key"])
                rows = self._conn.execute(
                    """
                    SELECT ts, device_id, child_id, type, subject, duration_sec, policy_id
                    FROM event_queue
                    WHERE batch_idempotency_key = ?
                    ORDER BY id ASC
                    """,
                    (key,),
                ).fetchall()
                return key, [{f: r[f] for f in EVENT_FIELDS} for r in rows]

            rows = self._conn.execute(
                """
                SELECT id, ts, device_id, child_id, type, subject, duration_sec, policy_id
                FROM event_queue
                ORDER BY id ASC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            if not rows:
                return None

            key = str(uuid.uuid4())
            ids = [r["id"] for r in rows]
            placeholders = ",".join("?" for _ in ids)
            with self._conn:
                self._conn.execute(
                    f"UPDATE event_queue SET batch_idempotency_key = ? WHERE id IN ({placeholders})",
                    [key, *ids],
                )
            return key, [{f: r[f] for f in EVENT_FIELDS} for r in rows]

    def delete_event_batch(self, idempotency_key: str) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM event_queue WHERE batch_idempotency_key = ?",
                (idempotency_key,),
            )
        return int(cur.rowcount)

    def count_events(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM event_queue").fetchone()
        return int(row["c"])

    def wipe_cache(self) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM event_queue")
            self._conn.execute("VACUUM")
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def reset_all(self) -> None:
        """Xóa toàn bộ trạng thái cục bộ (device_state, policy_cache, event_queue, applied_commands)."""
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM device_state")
                self._conn.execute("DELETE FROM policy_cache")
                self._conn.execute("DELETE FROM event_queue")
                self._conn.execute("DELETE FROM applied_commands")
            self._conn.execute("VACUUM")
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def mark_command_applied(
        self, command_id: str, command_type: str, applied_at: str | None = None
    ) -> bool:
        now = applied_at or utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO applied_commands (command_id, command_type, applied_at)
                VALUES (?, ?, ?)
                """,
                (command_id, command_type, now),
            )
        return cur.rowcount == 1

    def is_command_applied(self, command_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM applied_commands WHERE command_id = ?", (command_id,)
            ).fetchone()
        return row is not None
