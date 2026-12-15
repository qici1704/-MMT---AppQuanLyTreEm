"""Chạy độc lập DNS Proxy để kiểm thử nhanh trên Linux/Windows (python3 -m agent.dns)."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from .categories import DEFAULT_CHILD_6_11_POLICY
from .proxy import DnsProxy


def _load_policy(path: str | None) -> dict[str, Any]:
    if not path:
        return dict(DEFAULT_CHILD_6_11_POLICY)
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("dns"), dict):
        return data["dns"]
    if isinstance(data, dict):
        return data
    raise ValueError("File chính sách DNS phải là JSON object")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OpenGuard Kids — DNS Proxy cục bộ (chế độ chạy thử độc lập)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="IP lắng nghe (mặc định 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=5353,
        help="Cổng UDP (mặc định 5353 để chạy không cần root; Windows Service dùng 53)",
    )
    parser.add_argument("--upstream", default="1.1.1.1", help="Upstream DNS chính")
    parser.add_argument("--upstream-port", type=int, default=53, help="Cổng upstream DNS")
    parser.add_argument(
        "--policy-file",
        default=None,
        help="Đường dẫn file JSON chứa chính sách DNS (mặc định dùng luật trẻ 6–11 tuổi)",
    )
    parser.add_argument(
        "--block-mode",
        choices=("nxdomain", "zero_ip"),
        default="nxdomain",
        help="Kiểu phản hồi khi chặn tên miền",
    )
    parser.add_argument("--verbose", action="store_true", help="In chi tiết từng sự kiện DNS")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    policy = _load_policy(args.policy_file)

    def _print_event(event: dict[str, Any]) -> None:
        if args.verbose or event.get("type") == "blocked_domain":
            print(json.dumps(event, ensure_ascii=False), flush=True)

    proxy = DnsProxy(
        host=args.host,
        port=args.port,
        upstream=(args.upstream, args.upstream_port),
        initial_policy=policy,
        policy_id="pol_demo_6_11",
        updated_by="Chính sách mặc định 6–11 tuổi",
        block_mode=args.block_mode,
    )

    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    proxy.start(_print_event)
    addr = proxy.bound_address or (args.host, args.port)
    print(
        f"OpenGuard Kids DNS Proxy đang chạy tại {addr[0]}:{addr[1]} "
        f"(Ctrl+C để dừng). Thử: dig @{addr[0]} -p {addr[1]} example-social.test",
        flush=True,
    )
    try:
        while not stop_evt.is_set():
            stop_evt.wait(0.5)
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
