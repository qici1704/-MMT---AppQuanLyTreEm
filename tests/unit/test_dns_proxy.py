"""Kiểm thử đơn vị và tích hợp UDP cục bộ cho mô-đun agent/dns (Người 3 — F2, NT2, NT4, NT6)."""

from __future__ import annotations

import json
import socket
import struct
import threading
import unittest
from pathlib import Path
from typing import Any

from agent.dns import (
    CANONICAL_CATEGORIES,
    DEFAULT_CHILD_6_11_POLICY,
    DnsPacketError,
    DnsPolicyEngine,
    DnsProxy,
    DomainCatalog,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_CNAME,
    QTYPE_HTTPS,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    RCODE_SERVFAIL,
    build_blocked_response,
    build_dns_query,
    build_safesearch_response,
    canonicalize_category,
    domain_matches,
    extract_response_records,
    extract_sld,
    is_valid_domain,
    normalize_domain,
    parse_dns_query,
)
from agent.dns.packet import DNS_HEADER_FMT, QCLASS_IN

TEST_DOMAINS_50_PATH = (
    Path(__file__).resolve().parents[2]
    / "agent"
    / "dns"
    / "data"
    / "test_domains_50.json"
)


def _fake_upstream_a(ip: str = "93.184.216.34"):
    """Tạo hàm giả lập upstream DNS trả bản ghi A ổn định (chạy test offline hoàn toàn)."""

    def _resolver(raw_query: bytes) -> bytes:
        query = parse_dns_query(raw_query)
        q_bytes = raw_query[12 : query.question_end]
        flags = 0x8180  # QR=1, RD=1, RA=1, NOERROR
        if query.qtype == QTYPE_A:
            answer = (
                b"\xc0\x0c"
                + struct.pack("!HHIH", QTYPE_A, QCLASS_IN, 120, 4)
                + socket.inet_aton(ip)
            )
            header = struct.pack(DNS_HEADER_FMT, query.tx_id, flags, 1, 1, 0, 0)
            return header + q_bytes + answer
        header = struct.pack(DNS_HEADER_FMT, query.tx_id, flags, 1, 0, 0, 0)
        return header + q_bytes

    return _resolver


def _udp_query(
    addr: tuple[str, int], qname: str, qtype: int = QTYPE_A, tx_id: int = 0x4242
) -> bytes:
    packet = build_dns_query(qname, qtype=qtype, tx_id=tx_id)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(packet, addr)
        resp, _ = sock.recvfrom(4096)
        return resp


class TestDomainUtils(unittest.TestCase):
    def test_normalize_and_match_subdomain_strictly(self) -> None:
        self.assertEqual(normalize_domain("  Sub.Example.COM. "), "sub.example.com")
        self.assertEqual(normalize_domain("*.example.com"), "example.com")

        self.assertTrue(domain_matches("example.com", "example.com"))
        self.assertTrue(domain_matches("sub.example.com", "example.com"))
        self.assertTrue(domain_matches("a.b.c.example.com", "example.com"))
        # Tên gần giống nhưng không phải miền con -> không được khớp nhầm
        self.assertFalse(domain_matches("notexample.com", "example.com"))
        self.assertFalse(domain_matches("example.com.vn", "example.com"))

    def test_extract_sld_handles_vietnam_and_standard_tlds(self) -> None:
        self.assertEqual(extract_sld("111.gov.vn"), "111.gov.vn")
        self.assertEqual(extract_sld("portal.moet.gov.vn"), "moet.gov.vn")
        self.assertEqual(extract_sld("courses.fit.hcmus.edu.vn"), "hcmus.edu.vn")
        self.assertEqual(extract_sld("m.example-social.test"), "example-social.test")
        self.assertEqual(extract_sld("www.google.com"), "google.com")
        self.assertEqual(extract_sld("www.google.com.vn"), "google.com.vn")


class TestDnsPacketCodec(unittest.TestCase):
    def test_roundtrip_and_edns_additional_stripped(self) -> None:
        base = build_dns_query("Sub.Example.Test", qtype=QTYPE_A, tx_id=0xABCD)
        # Gắn thêm bản ghi giả lập EDNS0 OPT ở phần Additional (ARCOUNT=1)
        tx_id, flags, qd, an, ns, _ar = struct.unpack(DNS_HEADER_FMT, base[:12])
        edns_opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        with_edns = struct.pack(DNS_HEADER_FMT, tx_id, flags, qd, an, ns, 1) + base[12:] + edns_opt

        parsed = parse_dns_query(with_edns)
        self.assertEqual(parsed.tx_id, 0xABCD)
        self.assertEqual(parsed.qname, "Sub.Example.Test")
        self.assertEqual(parsed.qtype, QTYPE_A)

        resp = build_blocked_response(parsed, mode="nxdomain")
        rcode, records = extract_response_records(resp)
        self.assertEqual(rcode, RCODE_NXDOMAIN)
        self.assertEqual(records, [])

    def test_zero_ip_block_mode(self) -> None:
        query_a = parse_dns_query(build_dns_query("blocked.test", qtype=QTYPE_A))
        resp_a = build_blocked_response(query_a, mode="zero_ip")
        rcode, records = extract_response_records(resp_a)
        self.assertEqual(rcode, RCODE_NOERROR)
        self.assertEqual(records, [("blocked.test", QTYPE_A, "0.0.0.0")])

        query_aaaa = parse_dns_query(build_dns_query("blocked.test", qtype=QTYPE_AAAA))
        resp_aaaa = build_blocked_response(query_aaaa, mode="zero_ip")
        rcode6, records6 = extract_response_records(resp_aaaa)
        self.assertEqual(rcode6, RCODE_NOERROR)
        self.assertEqual(records6, [("blocked.test", QTYPE_AAAA, "::")])

    def test_safesearch_response_formats(self) -> None:
        q_a = parse_dns_query(build_dns_query("www.google.com", qtype=QTYPE_A))
        resp = build_safesearch_response(
            q_a, "forcesafesearch.google.com", ["216.239.38.120"]
        )
        rcode, records = extract_response_records(resp)
        self.assertEqual(rcode, RCODE_NOERROR)
        self.assertEqual(
            records,
            [
                ("www.google.com", QTYPE_CNAME, "forcesafesearch.google.com"),
                ("forcesafesearch.google.com", QTYPE_A, "216.239.38.120"),
            ],
        )

        # Truy vấn HTTPS (type 65) phải trả NODATA để tránh vượt SafeSearch qua SVCB
        q_https = parse_dns_query(build_dns_query("www.google.com", qtype=QTYPE_HTTPS))
        resp_https = build_safesearch_response(
            q_https, "forcesafesearch.google.com", ["216.239.38.120"]
        )
        rcode_h, records_h = extract_response_records(resp_https)
        self.assertEqual(rcode_h, RCODE_NOERROR)
        self.assertEqual(records_h, [])

    def test_malformed_packet_raises(self) -> None:
        with self.assertRaises(DnsPacketError):
            parse_dns_query(b"\x00\x01\x02")
        # Vòng lặp con trỏ nén tại byte 12 tự trỏ về byte 12
        loop_pkt = struct.pack(DNS_HEADER_FMT, 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        with self.assertRaises(DnsPacketError):
            parse_dns_query(loop_pkt)


class TestCatalogAndF2Acceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = DomainCatalog.load_default()

    def test_catalog_has_six_categories_and_at_least_200_valid_entries(self) -> None:
        self.assertGreaterEqual(self.catalog.total_entries, 200)
        counts = self.catalog.category_counts()
        for cat in CANONICAL_CATEGORIES:
            self.assertGreater(counts[cat], 0, f"Nhóm {cat} không được rỗng")
            for domain in self.catalog.domains_in_category(cat):
                self.assertTrue(is_valid_domain(domain), f"Tên miền lỗi cú pháp: {domain}")

    def test_category_alias_adult_sim_matches_inappropriate_sim(self) -> None:
        for alias in ("adult_sim", "gambling", "violence", "malware"):
            self.assertEqual(canonicalize_category(alias), "inappropriate_sim")
        engine = DnsPolicyEngine(
            catalog=self.catalog,
            initial_policy={
                "safe_search": False,
                "always_allow_domains": [],
                "allowed_domains": [],
                "blocked_domains": [],
                "blocked_categories": ["adult_sim"],
                "doh_blocklist": [],
            },
            policy_id="pol_alias",
            updated_by="Phụ huynh A",
        )
        decision = engine.evaluate("sub.example-adult.test")
        self.assertEqual(decision.action, "block")
        self.assertIn("Không phù hợp lứa tuổi", decision.reason)

    def test_f2_50_domain_acceptance_benchmark(self) -> None:
        """Nghiệm thu F2: chặn >= 95% tập dự kiến chặn và 0 dương tính giả trên 20 miền giáo dục."""
        data = json.loads(TEST_DOMAINS_50_PATH.read_text(encoding="utf-8"))
        edu_20: list[str] = data["education_allow_20"]
        blocked_20: list[str] = data["expected_blocked_20"]
        special_10: list[dict[str, Any]] = data["special_cases_10"]

        self.assertEqual(len(edu_20), 20)
        self.assertEqual(len(blocked_20), 20)
        self.assertEqual(len(special_10), 10)
        self.assertEqual(len(edu_20) + len(blocked_20) + len(special_10), 50)

        engine = DnsPolicyEngine(
            catalog=self.catalog,
            initial_policy=DEFAULT_CHILD_6_11_POLICY,
            policy_id="pol_6_11",
            updated_by="Chính sách 6-11 tuổi",
        )

        # 1) 0 dương tính giả trên 20 tên miền giáo dục
        false_positives = [
            d for d in edu_20 if engine.evaluate(d).action == "block"
        ]
        self.assertEqual(
            false_positives,
            [],
            f"Phát hiện dương tính giả trên tập giáo dục: {false_positives}",
        )

        # 2) Chặn >= 95% trên 20 tên miền dự kiến bị chặn
        blocked_hits = [
            d for d in blocked_20 if engine.evaluate(d).action == "block"
        ]
        block_rate = len(blocked_hits) / len(blocked_20)
        self.assertGreaterEqual(
            block_rate,
            0.95,
            f"Tỷ lệ chặn {block_rate:.1%} thấp hơn ngưỡng 95%",
        )

        # 3) Kiểm tra 10 tình huống đặc biệt (NT6, chung, tên gần giống, SafeSearch, DoH)
        for case in special_10:
            dec = engine.evaluate(case["domain"])
            self.assertEqual(
                dec.action,
                case["expected_action"],
                f"Sai hành động cho {case['domain']} ({case['note']}): nhận {dec.action}",
            )


class TestPolicyPriority(unittest.TestCase):
    def test_priority_order_always_allow_over_block_and_doh(self) -> None:
        engine = DnsPolicyEngine(
            initial_policy={
                "safe_search": True,
                "always_allow_domains": ["111.gov.vn", "edu.vn"],
                "allowed_domains": ["chess.com", "google.com"],
                "blocked_domains": ["111.gov.vn", "example-social.test", "chess.com"],
                "blocked_categories": ["games", "social"],
                "doh_blocklist": ["dns.google"],
            },
            policy_id="pol_prio",
            updated_by="Phụ huynh A",
        )

        # NT6 always_allow thắng cả blocked_domains
        self.assertEqual(engine.evaluate("111.gov.vn").action, "allow")
        self.assertEqual(engine.evaluate("hotline.111.gov.vn").action, "allow")
        self.assertEqual(engine.evaluate("hcmus.edu.vn").action, "allow")

        # allowed_domains thắng blocked_domains & blocked_categories
        self.assertEqual(engine.evaluate("www.chess.com").action, "allow")
        # allowed_domains vẫn áp SafeSearch nếu bật
        self.assertEqual(engine.evaluate("www.google.com").action, "safesearch")

        # blocked_domains chặn đúng miền & miền con, không chặn tên gần giống
        self.assertEqual(engine.evaluate("m.example-social.test").action, "block")
        self.assertEqual(engine.evaluate("notexample-social.test").action, "allow")

        # DoH & canary luôn bị chặn với force_nxdomain=True
        doh_dec = engine.evaluate("dns.google")
        self.assertEqual(doh_dec.action, "block")
        self.assertTrue(doh_dec.force_nxdomain)

        canary_dec = engine.evaluate("use-application-dns.net")
        self.assertEqual(canary_dec.action, "block")
        self.assertTrue(canary_dec.force_nxdomain)
        self.assertTrue(canary_dec.suppress_event)

    def test_nt6_hotline_floor_preserved_even_if_removed_from_policy(self) -> None:
        engine = DnsPolicyEngine(
            initial_policy={
                "safe_search": True,
                "always_allow_domains": [],
                "allowed_domains": [],
                "blocked_domains": ["111.gov.vn", "tongdai111.vn"],
                "blocked_categories": ["uncategorized"],
                "doh_blocklist": [],
            },
            policy_id="pol_nt6_floor",
            updated_by="Phụ huynh A",
        )
        self.assertEqual(engine.evaluate("111.gov.vn").action, "allow")
        self.assertEqual(engine.evaluate("sub.111.gov.vn").action, "allow")
        self.assertEqual(engine.evaluate("tongdai111.vn").action, "allow")


class TestDnsProxyLiveUdpAndContract(unittest.TestCase):
    def test_udp_roundtrip_hot_update_and_offline_relaxation(self) -> None:
        events: list[dict[str, Any]] = []
        event_lock = threading.Lock()

        def on_event(ev: dict[str, Any]) -> None:
            with event_lock:
                events.append(ev)

        proxy = DnsProxy(
            host="127.0.0.1",
            port=0,  # OS tự chọn cổng trống -> chạy được trên Linux không cần root
            upstream_resolver=_fake_upstream_a("93.184.216.34"),
            block_mode="nxdomain",
        )
        proxy.start(on_event)
        try:
            self.assertTrue(proxy.is_running)
            addr = proxy.bound_address
            self.assertIsNotNone(addr)
            assert addr is not None

            # Áp chính sách giống y cấu trúc Service.update_policy của Người 1
            proxy.update_policy(
                {
                    "safe_search": True,
                    "always_allow_domains": ["111.gov.vn"],
                    "allowed_domains": [],
                    "blocked_domains": ["example-social.test"],
                    "blocked_categories": ["social"],
                    "doh_blocklist": ["dns.google"],
                },
                "pol_v1",
                "Phụ huynh A",
            )

            # 1) Miền bị chặn (subdomain) -> NXDOMAIN + sự kiện blocked_domain đúng hợp đồng
            resp_block = _udp_query(addr, "m.example-social.test", tx_id=0x1001)
            rcode, records = extract_response_records(resp_block)
            self.assertEqual(rcode, RCODE_NXDOMAIN)
            self.assertEqual(records, [])

            # 2) Miền miễn chặn NT6 -> chuyển tiếp upstream trả IP thật + domain_query
            resp_allow = _udp_query(addr, "111.gov.vn", tx_id=0x1002)
            rcode2, records2 = extract_response_records(resp_allow)
            self.assertEqual(rcode2, RCODE_NOERROR)
            self.assertEqual(records2, [("111.gov.vn", QTYPE_A, "93.184.216.34")])

            # 3) SafeSearch Google -> CNAME forcesafesearch.google.com + A 216.239.38.120
            resp_ss = _udp_query(addr, "www.google.com", tx_id=0x1003)
            rcode3, records3 = extract_response_records(resp_ss)
            self.assertEqual(rcode3, RCODE_NOERROR)
            self.assertIn(
                ("www.google.com", QTYPE_CNAME, "forcesafesearch.google.com"), records3
            )
            self.assertIn(
                ("forcesafesearch.google.com", QTYPE_A, "216.239.38.120"), records3
            )

            # 4) DoH canary -> bắt buộc NXDOMAIN
            resp_canary = _udp_query(addr, "use-application-dns.net", tx_id=0x1004)
            rcode4, _ = extract_response_records(resp_canary)
            self.assertEqual(rcode4, RCODE_NXDOMAIN)

            # Kiểm tra cấu trúc sự kiện khớp docs/api_contract.md mục 4 & service.py
            with event_lock:
                blocked_events = [e for e in events if e["type"] == "blocked_domain"]
                query_events = [e for e in events if e["type"] == "domain_query"]

            # DoH canary trả NXDOMAIN nhưng không phát sự kiện blocked_domain (tránh bật popup Tray nhầm)
            self.assertEqual(len(blocked_events), 1)
            first_block = blocked_events[0]
            self.assertEqual(first_block["subject"], "example-social.test")
            self.assertEqual(first_block["policy_id"], "pol_v1")
            self.assertEqual(first_block["rule_owner"], "Phụ huynh A")
            self.assertTrue(first_block["reason"])
            self.assertTrue(first_block["ts"].endswith("Z"))

            self.assertTrue(any(e["subject"] == "111.gov.vn" for e in query_events))

            # 5) Cập nhật luật nóng (không cần restart proxy)
            proxy.update_policy(
                {
                    "safe_search": True,
                    "always_allow_domains": ["111.gov.vn"],
                    "allowed_domains": [],
                    "blocked_domains": ["new-game.test"],
                    "blocked_categories": [],
                    "doh_blocklist": [],
                },
                "pol_v2",
                "Phụ huynh B",
            )
            resp_new = _udp_query(addr, "play.new-game.test", tx_id=0x1005)
            self.assertEqual(extract_response_records(resp_new)[0], RCODE_NXDOMAIN)

            # 6) Nới lỏng chính sách sau >7 ngày mất mạng (đúng payload _relax_dns_policy của Người 1)
            proxy.update_policy(
                {
                    "safe_search": False,
                    "always_allow_domains": [],
                    "allowed_domains": [],
                    "blocked_domains": [],
                    "blocked_categories": [],
                    "doh_blocklist": [],
                },
                "",
                "",
            )
            resp_relaxed = _udp_query(addr, "play.new-game.test", tx_id=0x1006)
            self.assertEqual(extract_response_records(resp_relaxed)[0], RCODE_NOERROR)
            # Khi đã nới lỏng hoàn toàn, cả google.com và canary đều đi thẳng upstream
            resp_google_relaxed = _udp_query(addr, "www.google.com", tx_id=0x1007)
            self.assertEqual(
                extract_response_records(resp_google_relaxed)[1],
                [("www.google.com", QTYPE_A, "93.184.216.34")],
            )
            resp_canary_relaxed = _udp_query(addr, "use-application-dns.net", tx_id=0x1008)
            self.assertEqual(
                extract_response_records(resp_canary_relaxed)[0], RCODE_NOERROR
            )
        finally:
            proxy.stop()
            self.assertFalse(proxy.is_running)

    def test_concurrent_udp_queries_and_upstream_failure_servfail(self) -> None:
        def _failing_upstream(_raw: bytes) -> bytes:
            raise OSError("upstream down")

        proxy = DnsProxy(
            host="127.0.0.1",
            port=0,
            upstream_resolver=_failing_upstream,
            initial_policy={
                "safe_search": False,
                "always_allow_domains": [],
                "allowed_domains": [],
                "blocked_domains": ["blocked.test"],
                "blocked_categories": [],
                "doh_blocklist": [],
            },
        )
        with proxy:
            addr = proxy.bound_address
            assert addr is not None

            # Upstream lỗi -> trả SERVFAIL thay vì treo hoặc sập proxy
            resp_err = _udp_query(addr, "allowed.test", tx_id=0x2001)
            self.assertEqual(extract_response_records(resp_err)[0], RCODE_SERVFAIL)

            # 20 truy vấn song song tới miền bị chặn đều trả đúng TXID và NXDOMAIN
            results: list[tuple[int, int]] = []
            lock = threading.Lock()

            def _worker(idx: int) -> None:
                tx = 0x3000 + idx
                resp = _udp_query(addr, f"sub{idx}.blocked.test", tx_id=tx)
                resp_tx = struct.unpack("!H", resp[:2])[0]
                rcode, _ = extract_response_records(resp)
                with lock:
                    results.append((resp_tx, rcode))

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)

            self.assertEqual(len(results), 20)
            self.assertEqual(
                {tx for tx, _ in results}, {0x3000 + i for i in range(20)}
            )
            self.assertTrue(all(rcode == RCODE_NXDOMAIN for _, rcode in results))
            self.assertEqual(proxy.stats.blocked_queries, 20)
            self.assertEqual(proxy.stats.upstream_errors, 1)

    def test_safesearch_resolves_upstream_caches_and_falls_back(self) -> None:
        # Chế độ chạy thật mặc định phải tự bật resolve_safesearch_upstream
        prod_proxy = DnsProxy()
        self.assertTrue(prod_proxy.resolve_safesearch_upstream)

        upstream_calls: list[str] = []

        def _counting_upstream(raw_query: bytes) -> bytes:
            q = parse_dns_query(raw_query)
            upstream_calls.append(q.qname.lower())
            if q.qname.lower() == "safe.duckduckgo.com":
                return _fake_upstream_a("52.142.99.88")(raw_query)
            raise OSError("upstream unreachable")

        proxy = DnsProxy(
            host="127.0.0.1",
            port=0,
            upstream_resolver=_counting_upstream,
            resolve_safesearch_upstream=True,
            initial_policy={
                "safe_search": True,
                "always_allow_domains": [],
                "allowed_domains": [],
                "blocked_domains": [],
                "blocked_categories": [],
                "doh_blocklist": [],
            },
        )
        with proxy:
            addr = proxy.bound_address
            assert addr is not None

            # Lần 1: hỏi upstream lấy IP mới của safe.duckduckgo.com
            resp1 = _udp_query(addr, "duckduckgo.com", tx_id=0x4001)
            rcode1, recs1 = extract_response_records(resp1)
            self.assertEqual(rcode1, RCODE_NOERROR)
            self.assertEqual(
                recs1,
                [
                    ("duckduckgo.com", QTYPE_CNAME, "safe.duckduckgo.com"),
                    ("safe.duckduckgo.com", QTYPE_A, "52.142.99.88"),
                ],
            )
            self.assertEqual(upstream_calls.count("safe.duckduckgo.com"), 1)

            # Lần 2: dùng cache RAM 5 phút -> không gọi lại upstream
            resp2 = _udp_query(addr, "www.duckduckgo.com", tx_id=0x4002)
            rcode2, recs2 = extract_response_records(resp2)
            self.assertEqual(rcode2, RCODE_NOERROR)
            self.assertIn(("safe.duckduckgo.com", QTYPE_A, "52.142.99.88"), recs2)
            self.assertEqual(upstream_calls.count("safe.duckduckgo.com"), 1)

            # Khi upstream lỗi -> tự rơi về IP dự phòng cho Bing SafeSearch
            resp3 = _udp_query(addr, "www.bing.com", tx_id=0x4003)
            rcode3, recs3 = extract_response_records(resp3)
            self.assertEqual(rcode3, RCODE_NOERROR)
            self.assertEqual(
                recs3,
                [
                    ("www.bing.com", QTYPE_CNAME, "strict.bing.com"),
                    ("strict.bing.com", QTYPE_A, "204.79.197.220"),
                ],
            )


if __name__ == "__main__":
    unittest.main()
