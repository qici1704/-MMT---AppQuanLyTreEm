"""Cấu hình trung tâm"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DATA_DIR = Path(r"C:\ProgramData\OpenGuardKids")
DEFAULT_SERVER_URL = "https://localhost:8443/api/v1"
PIPE_NAME = r"\\.\pipe\OpenGuardKidsAgent"

HEARTBEAT_INTERVAL_SEC = 60
TRAY_ALIVE_TIMEOUT_SEC = 30
DEFAULT_OFFLINE_MAX_DAYS = 7
CLOCK_DRIFT_WARN_SEC = 120

EVENT_FIELDS: tuple[str, ...] = (
    "ts",
    "device_id",
    "child_id",
    "type",
    "subject",
    "duration_sec",
    "policy_id",
)

VALID_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)


def _normalize_fingerprint(raw: str) -> str:
    return raw.strip().lower().replace(":", "")


@dataclass(frozen=True)
class AgentConfig:
    data_dir: Path
    db_path: Path
    server_url: str
    cert_sha256: str
    pipe_name: str = PIPE_NAME
    heartbeat_interval_sec: int = HEARTBEAT_INTERVAL_SEC
    tray_alive_timeout_sec: int = TRAY_ALIVE_TIMEOUT_SEC
    offline_max_days: int = DEFAULT_OFFLINE_MAX_DAYS
    clock_drift_warn_sec: int = CLOCK_DRIFT_WARN_SEC
    dns_enabled: bool = True
    dns_host: str = "127.0.0.1"
    dns_port: int = 53


def _parse_bool(val: object, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def load_config(data_dir: Path | None = None) -> AgentConfig:
    """Nạp cấu hình theo thứ tự ưu tiên: biến môi trường -> config.json -> mặc định."""
    resolved_dir = Path(
        data_dir or os.environ.get("OGK_DATA_DIR") or DEFAULT_DATA_DIR
    )
    file_cfg: dict = {}
    cfg_file = resolved_dir / "config.json"
    if cfg_file.is_file():
        file_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))

    server_url = (
        os.environ.get("OGK_SERVER_URL")
        or file_cfg.get("server_url")
        or DEFAULT_SERVER_URL
    ).rstrip("/")
    cert_sha256 = _normalize_fingerprint(
        os.environ.get("OGK_CERT_SHA256")
        or file_cfg.get("cert_sha256")
        or ""
    )
    dns_enabled = _parse_bool(
        os.environ.get("OGK_DNS_ENABLED")
        if "OGK_DNS_ENABLED" in os.environ
        else file_cfg.get("dns_enabled"),
        True,
    )
    dns_host = str(
        os.environ.get("OGK_DNS_HOST") or file_cfg.get("dns_host") or "127.0.0.1"
    ).strip()
    dns_port = int(
        os.environ.get("OGK_DNS_PORT")
        if "OGK_DNS_PORT" in os.environ
        else file_cfg.get("dns_port", 53)
    )
    return AgentConfig(
        data_dir=resolved_dir,
        db_path=resolved_dir / "agent.db",
        server_url=server_url,
        cert_sha256=cert_sha256,
        dns_enabled=dns_enabled,
        dns_host=dns_host,
        dns_port=dns_port,
    )
