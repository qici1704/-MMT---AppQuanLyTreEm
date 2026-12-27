"""DNS Proxy cục bộ (127.0.0.1:53) bám chuẩn DnsProxyProtocol trong docs/api_contract.md."""

from __future__ import annotations

import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable

from .categories import DomainCatalog
from .domain_utils import utc_now_iso
from .packet import (
    DnsPacketError,
    DnsQuery,
    QTYPE_A,
    QTYPE_AAAA,
    build_blocked_response,
    build_dns_query,
    build_nxdomain_response,
    build_safesearch_response,
    build_servfail_response,
    extract_response_records,
    parse_dns_query,
)
from .policy import DnsDecision, DnsPolicyEngine
from .safesearch import SafeSearchTarget

logger = logging.getLogger(__name__)

UpstreamResolverFn = Callable[[bytes], bytes]
EventCallbackFn = Callable[[dict[str, Any]], None]


@dataclass
class DnsProxyStats:
    """Bộ đếm phục vụ giám sát và đo hiệu năng (M4)."""

    total_queries: int = 0
    blocked_queries: int = 0
    safesearch_queries: int = 0
    forwarded_queries: int = 0
    malformed_packets: int = 0
    upstream_errors: int = 0


class DnsProxy:
    """UDP DNS Proxy cục bộ chạy nền trong tiến trình của Windows Service (hoặc Linux để test).

    Thực thi đầy đủ giao diện `DnsProxyProtocol` (mục 4 `docs/api_contract.md`):
    - `start(on_event)`
    - `stop()`
    - `update_policy(dns_policy, policy_id, updated_by)`
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream: tuple[str, int] = ("1.1.1.1", 53),
        fallback_upstream: tuple[str, int] | None = ("8.8.8.8", 53),
        upstream_timeout_sec: float = 2.0,
        catalog: DomainCatalog | None = None,
        initial_policy: dict[str, Any] | None = None,
        policy_id: str = "",
        updated_by: str = "",
        upstream_resolver: UpstreamResolverFn | None = None,
        block_mode: str = "nxdomain",
        emit_allowed_events: bool = True,
        event_dedupe_sec: float = 0.0,
        resolve_safesearch_upstream: bool | None = None,
        max_workers: int = 16,
    ) -> None:
        self.host = host
        self.port = port
        self.upstream = upstream
        self.fallback_upstream = fallback_upstream
        self.upstream_timeout_sec = upstream_timeout_sec
        self.block_mode = block_mode
        self.emit_allowed_events = emit_allowed_events
        self.event_dedupe_sec = max(0.0, float(event_dedupe_sec))
        # Khi chạy thật (không truyền upstream_resolver giả lập), tự hỏi upstream lấy IP
        # SafeSearch mới nhất (cache 5 phút, tự rơi về IP dự phòng khi mất mạng).
        self.resolve_safesearch_upstream = (
            (upstream_resolver is None)
            if resolve_safesearch_upstream is None
            else bool(resolve_safesearch_upstream)
        )
        self._max_workers = max(1, int(max_workers))
        self._upstream_resolver = upstream_resolver

        self.engine = DnsPolicyEngine(
            catalog=catalog,
            initial_policy=initial_policy,
            policy_id=policy_id,
            updated_by=updated_by,
        )

        self._lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self._stats = DnsProxyStats()
        self._on_event: EventCallbackFn | None = None
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._stop_event = threading.Event()
        self._bound_address: tuple[str, int] | None = None

        # Cache IP cho đích SafeSearch (tránh truy vấn upstream lặp lại)
        self._ss_cache_lock = threading.Lock()
        self._ss_cache: dict[tuple[str, int], tuple[float, list[str]]] = {}

        # Bộ chống trùng sự kiện tùy chọn (mặc định 0.0s = không ẩn sự kiện nào)
        self._dedupe_lock = threading.Lock()
        self._last_event_ts: dict[tuple[str, str], float] = {}
        # Tuần tự hóa callback on_event để tránh nhiều worker cùng ghi vào SQLite của Service
        self._event_lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return (
            self._thread is not None
            and self._thread.is_alive()
            and not self._stop_event.is_set()
        )

    @property
    def bound_address(self) -> tuple[str, int] | None:
        """Địa chỉ `(host, port)` thực tế đang lắng nghe (hữu ích khi truyền `port=0`)."""
        return self._bound_address

    @property
    def stats(self) -> DnsProxyStats:
        with self._stats_lock:
            return DnsProxyStats(
                total_queries=self._stats.total_queries,
                blocked_queries=self._stats.blocked_queries,
                safesearch_queries=self._stats.safesearch_queries,
                forwarded_queries=self._stats.forwarded_queries,
                malformed_packets=self._stats.malformed_packets,
                upstream_errors=self._stats.upstream_errors,
            )

    def __enter__(self) -> DnsProxy:
        self.start(self._on_event)
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def start(self, on_event: EventCallbackFn | None = None) -> None:
        """Khởi động UDP DNS Proxy trên luồng nền (không chặn vòng lặp Service)."""
        with self._lock:
            if on_event is not None:
                self._on_event = on_event
            if self.is_running:
                return

            self._stop_event.clear()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Trên Windows, tắt cờ SIO_UDP_CONNRESET để tránh WinError 10054 khi client UDP đóng sớm
            if hasattr(socket, "SIO_UDP_CONNRESET"):
                try:
                    sock.ioctl(socket.SIO_UDP_CONNRESET, False)
                except OSError:
                    pass
            try:
                sock.bind((self.host, self.port))
            except OSError:
                sock.close()
                raise
            sock.settimeout(0.25)

            self._sock = sock
            self._bound_address = sock.getsockname()
            self._executor = ThreadPoolExecutor(
                max_workers=self._max_workers, thread_name_prefix="ogk-dns-worker"
            )
            self._thread = threading.Thread(
                target=self._serve_loop,
                name="ogk-dns-proxy",
                daemon=True,
            )
            self._thread.start()
            logger.info(
                "DNS Proxy đã lắng nghe tại %s:%d (upstream=%s:%d)",
                self._bound_address[0],
                self._bound_address[1],
                self.upstream[0],
                self.upstream[1],
            )

    def stop(self) -> None:
        """Dừng DNS Proxy, đóng socket UDP và dọn luồng nền an toàn."""
        with self._lock:
            self._stop_event.set()
            sock = self._sock
            self._sock = None
            thread = self._thread
            self._thread = None
            executor = self._executor
            self._executor = None

        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

        self._bound_address = None
        logger.info("DNS Proxy đã dừng")

    def update_policy(
        self, dns_policy: dict[str, Any], policy_id: str, updated_by: str
    ) -> None:
        """Cập nhật chính sách DNS nóng từ AgentRunner (không cần khởi động lại socket)."""
        snap = self.engine.update_policy(
            dns_policy=dns_policy,
            policy_id=policy_id,
            updated_by=updated_by,
        )
        logger.info(
            "Đã cập nhật chính sách DNS policy_id=%s safe_search=%s blocked_domains=%d blocked_categories=%d",
            snap.policy_id,
            snap.safe_search,
            len(snap.blocked_domains),
            len(snap.blocked_categories),
        )

    def handle_packet(self, data: bytes) -> tuple[bytes | None, DnsDecision | None]:
        """Xử lý trực tiếp 1 gói DNS truy vấn và trả `(gói_phản_hồi, quyết_định)`.

        Tách thành hàm riêng giúp kiểm thử đơn vị nhanh và tái sử dụng cho cả UDP loop.
        """
        try:
            query = parse_dns_query(data)
        except DnsPacketError as exc:
            logger.debug("Bỏ qua gói tin DNS không hợp lệ: %s", exc)
            with self._stats_lock:
                self._stats.malformed_packets += 1
            return None, None

        decision = self.engine.evaluate(query.qname)
        with self._stats_lock:
            self._stats.total_queries += 1

        if decision.action == "block":
            with self._stats_lock:
                self._stats.blocked_queries += 1
            if decision.force_nxdomain:
                response = build_nxdomain_response(query)
            else:
                response = build_blocked_response(query, mode=self.block_mode)
            if not decision.suppress_event:
                self._emit_event(decision)
            return response, decision

        if decision.action == "safesearch" and decision.safesearch_target is not None:
            with self._stats_lock:
                self._stats.safesearch_queries += 1
            response = self._build_safesearch_packet(query, decision.safesearch_target)
            if self.emit_allowed_events:
                self._emit_event(decision)
            return response, decision

        # Cho phép truy cập -> chuyển tiếp tới upstream DNS
        with self._stats_lock:
            self._stats.forwarded_queries += 1
        response = self._forward_to_upstream(query)
        if self.emit_allowed_events:
            self._emit_event(decision)
        return response, decision

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                data, client_addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                logger.debug("Socket DNS đóng hoặc lỗi đọc", exc_info=True)
                continue

            executor = self._executor
            if executor is None or self._stop_event.is_set():
                break
            try:
                executor.submit(self._process_and_reply, sock, data, client_addr)
            except RuntimeError:
                break

    def _process_and_reply(
        self,
        sock: socket.socket,
        data: bytes,
        client_addr: tuple[str, int],
    ) -> None:
        try:
            response, _decision = self.handle_packet(data)
            if response is not None and not self._stop_event.is_set():
                sock.sendto(response, client_addr)
        except OSError:
            if not self._stop_event.is_set():
                logger.debug("Không thể gửi phản hồi DNS tới %s", client_addr)
        except Exception:
            logger.exception("Lỗi không mong muốn khi xử lý truy vấn DNS")

    def _build_safesearch_packet(
        self, query: DnsQuery, target: SafeSearchTarget
    ) -> bytes:
        ipv4 = list(target.fallback_ipv4)
        ipv6 = list(target.fallback_ipv6)

        if self.resolve_safesearch_upstream:
            resolved_v4 = self._resolve_target_ips(target.cname_target, QTYPE_A)
            if resolved_v4:
                ipv4 = resolved_v4
            if query.qtype == QTYPE_AAAA and target.fallback_ipv6:
                resolved_v6 = self._resolve_target_ips(target.cname_target, QTYPE_AAAA)
                if resolved_v6:
                    ipv6 = resolved_v6

        return build_safesearch_response(
            query=query,
            cname_target=target.cname_target,
            ipv4_list=ipv4,
            ipv6_list=ipv6,
        )

    def _resolve_target_ips(self, hostname: str, qtype: int) -> list[str]:
        now = time.monotonic()
        key = (hostname, qtype)
        with self._ss_cache_lock:
            cached = self._ss_cache.get(key)
            if cached is not None and cached[0] > now:
                return list(cached[1])

        raw_query = build_dns_query(hostname, qtype=qtype, tx_id=0x5AFE)
        try:
            raw_resp = self._send_upstream(raw_query)
            _rcode, records = extract_response_records(raw_resp)
            ips = [val for _name, rtype, val in records if rtype == qtype]
        except Exception:
            ips = []

        if ips:
            with self._ss_cache_lock:
                self._ss_cache[key] = (now + 300.0, list(ips))
        return ips

    def _forward_to_upstream(self, query: DnsQuery) -> bytes:
        try:
            return self._send_upstream(query.raw)
        except Exception as exc:
            logger.warning("Lỗi chuyển tiếp DNS upstream cho %s: %s", query.qname, exc)
            with self._stats_lock:
                self._stats.upstream_errors += 1
            return build_servfail_response(query)

    def _send_upstream(self, raw_query: bytes) -> bytes:
        if self._upstream_resolver is not None:
            return self._upstream_resolver(raw_query)

        upstreams = [self.upstream]
        if self.fallback_upstream is not None and self.fallback_upstream != self.upstream:
            upstreams.append(self.fallback_upstream)

        last_err: Exception | None = None
        for server in upstreams:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
                    up_sock.settimeout(self.upstream_timeout_sec)
                    up_sock.sendto(raw_query, server)
                    response, _addr = up_sock.recvfrom(4096)
                    return response
            except OSError as exc:
                last_err = exc
                continue
        raise OSError(f"Tất cả upstream DNS đều thất bại: {last_err}")

    def _should_emit(self, ev_type: str, subject: str) -> bool:
        if self.event_dedupe_sec <= 0.0:
            return True
        now = time.monotonic()
        key = (ev_type, subject)
        with self._dedupe_lock:
            prev = self._last_event_ts.get(key)
            if prev is not None and (now - prev) < self.event_dedupe_sec:
                return False
            self._last_event_ts[key] = now
            return True

    def _emit_event(self, decision: DnsDecision) -> None:
        callback = self._on_event
        if callback is None or not decision.sld:
            return

        if decision.action == "block":
            ev_type = "blocked_domain"
            if not self._should_emit(ev_type, decision.sld):
                return
            payload: dict[str, Any] = {
                "type": ev_type,
                "subject": decision.sld,
                "policy_id": decision.policy_id,
                "reason": decision.reason,
                "rule_owner": decision.rule_owner or "Phụ huynh",
                "ts": utc_now_iso(),
            }
        else:
            ev_type = "domain_query"
            if not self._should_emit(ev_type, decision.sld):
                return
            payload = {
                "type": ev_type,
                "subject": decision.sld,
                "policy_id": decision.policy_id,
                "ts": utc_now_iso(),
            }

        try:
            with self._event_lock:
                callback(payload)
        except Exception:
            logger.exception("Lỗi trong callback on_event của DNS Proxy")
