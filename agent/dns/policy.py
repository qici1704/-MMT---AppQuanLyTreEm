"""Bộ máy đánh giá luật lọc DNS theo thứ tự ưu tiên chuẩn (F2, NT4, NT6)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

from .categories import (
    DOH_CANARY_DOMAINS,
    HARDCODED_NT6_DOMAINS,
    DomainCatalog,
    canonicalize_category,
    category_label_vi,
)
from .domain_utils import (
    extract_sld,
    iter_domain_suffixes,
    normalize_domain,
)
from .safesearch import SafeSearchTarget, lookup_safesearch


@dataclass(frozen=True)
class DnsPolicySnapshot:
    """Bản chụp bất biến của chính sách DNS hiện hành (an toàn đa luồng)."""

    policy_id: str = ""
    updated_by: str = ""
    safe_search: bool = False
    always_allow_domains: frozenset[str] = frozenset()
    allowed_domains: frozenset[str] = frozenset()
    blocked_domains: frozenset[str] = frozenset()
    blocked_categories: frozenset[str] = frozenset()
    doh_blocklist: frozenset[str] = frozenset()

    @property
    def is_filtering_active(self) -> bool:
        """Trả False khi chính sách đã được nới lỏng hoàn toàn (vd: offline > 7 ngày hoặc revoked)."""
        return bool(
            self.safe_search
            or self.blocked_domains
            or self.blocked_categories
            or self.doh_blocklist
        )


@dataclass(frozen=True)
class DnsDecision:
    """Kết quả đánh giá cho một truy vấn tên miền."""

    action: str  # "allow" | "block" | "safesearch"
    domain: str
    sld: str
    category: str
    reason: str
    matched_rule: str = ""
    policy_id: str = ""
    rule_owner: str = ""
    force_nxdomain: bool = False
    suppress_event: bool = False
    safesearch_target: SafeSearchTarget | None = None


def _normalize_domain_set(values: Any) -> frozenset[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return frozenset()
    result: set[str] = set()
    for item in values:
        if isinstance(item, str):
            norm = normalize_domain(item)
            if norm:
                result.add(norm)
    return frozenset(result)


def _normalize_category_set(values: Any) -> frozenset[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return frozenset()
    result: set[str] = set()
    for item in values:
        if isinstance(item, str) and item.strip():
            result.add(canonicalize_category(item))
    return frozenset(result)


def _match_in_set(suffixes: list[str], domain_set: frozenset[str]) -> str | None:
    """Tìm hậu tố khớp cụ thể nhất trong `domain_set` (O(số nhãn tên miền))."""
    if not domain_set:
        return None
    for suffix in suffixes:
        if suffix in domain_set:
            return suffix
    return None


class DnsPolicyEngine:
    """Đánh giá chính sách DNS an toàn đa luồng theo thứ tự ưu tiên:

    1. `always_allow_domains` (NT6 — ưu tiên cao nhất, không bao giờ bị chặn)
    2. DoH canary (`use-application-dns.net`...) & `doh_blocklist` (trả NXDOMAIN)
    3. `allowed_domains` (ngoại lệ cho phép do phụ huynh đặt; vẫn áp SafeSearch nếu bật)
    4. `blocked_domains` (chặn đích danh miền gốc và toàn bộ miền con)
    5. `blocked_categories` (chặn theo 6 nhóm phân loại)
    6. `safe_search` (cưỡng chế SafeSearch cho công cụ tìm kiếm)
    7. Cho phép chuyển tiếp tới upstream DNS
    """

    def __init__(
        self,
        catalog: DomainCatalog | None = None,
        initial_policy: dict[str, Any] | None = None,
        policy_id: str = "",
        updated_by: str = "",
    ) -> None:
        self.catalog = catalog if catalog is not None else DomainCatalog.load_default()
        self._lock = threading.RLock()
        self._snapshot = DnsPolicySnapshot()
        if initial_policy is not None:
            self.update_policy(initial_policy, policy_id=policy_id, updated_by=updated_by)

    @property
    def snapshot(self) -> DnsPolicySnapshot:
        with self._lock:
            return self._snapshot

    def update_policy(
        self, dns_policy: dict[str, Any], policy_id: str = "", updated_by: str = ""
    ) -> DnsPolicySnapshot:
        """Cập nhật chính sách DNS nguyên tử (atomic swap) từ `policy["dns"]`."""
        if not isinstance(dns_policy, dict):
            dns_policy = {}

        safe_search = bool(dns_policy.get("safe_search", False))
        always_allow = _normalize_domain_set(dns_policy.get("always_allow_domains"))
        allowed_domains = _normalize_domain_set(dns_policy.get("allowed_domains"))
        blocked_domains = _normalize_domain_set(dns_policy.get("blocked_domains"))
        blocked_categories = _normalize_category_set(
            dns_policy.get("blocked_categories")
        )
        doh_blocklist = _normalize_domain_set(dns_policy.get("doh_blocklist"))

        # NT6: Khi bộ lọc đang hoạt động, luôn giữ sàn cứng đường dây nóng bảo vệ trẻ em
        if safe_search or blocked_domains or blocked_categories or doh_blocklist:
            always_allow = always_allow | HARDCODED_NT6_DOMAINS

        new_snapshot = DnsPolicySnapshot(
            policy_id=str(policy_id or ""),
            updated_by=str(updated_by or ""),
            safe_search=safe_search,
            always_allow_domains=always_allow,
            allowed_domains=allowed_domains,
            blocked_domains=blocked_domains,
            blocked_categories=blocked_categories,
            doh_blocklist=doh_blocklist,
        )
        with self._lock:
            self._snapshot = new_snapshot
        return new_snapshot

    def evaluate(self, qname: str) -> DnsDecision:
        """Quyết định hành động (`allow`, `block`, `safesearch`) cho một tên miền truy vấn."""
        domain = normalize_domain(qname)
        sld = extract_sld(domain)
        suffixes = iter_domain_suffixes(domain)
        category, cat_matched = self.catalog.lookup(domain)

        snap = self.snapshot
        rule_owner = snap.updated_by or "Phụ huynh"

        if not domain:
            return DnsDecision(
                action="allow",
                domain="",
                sld="",
                category="uncategorized",
                reason="Tên miền rỗng",
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
            )

        # 1. NT6: Danh sách miễn chặn vĩnh viễn luôn có độ ưu tiên cao nhất
        matched_essential = _match_in_set(suffixes, snap.always_allow_domains)
        if matched_essential is not None:
            return DnsDecision(
                action="allow",
                domain=domain,
                sld=sld,
                category=category,
                reason="Thuộc danh sách miễn chặn thiết yếu (NT6)",
                matched_rule=matched_essential,
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
            )

        # 2. Đối phó DNS-over-HTTPS (DoH): canary domain & danh sách điểm cuối DoH
        if snap.is_filtering_active:
            matched_canary = _match_in_set(suffixes, DOH_CANARY_DOMAINS)
            if matched_canary is not None:
                return DnsDecision(
                    action="block",
                    domain=domain,
                    sld=sld,
                    category=category,
                    reason="Vô hiệu hóa DNS-over-HTTPS trình duyệt (tên miền canary)",
                    matched_rule=matched_canary,
                    policy_id=snap.policy_id,
                    rule_owner=rule_owner,
                    force_nxdomain=True,
                    suppress_event=True,
                )

        matched_doh = _match_in_set(suffixes, snap.doh_blocklist)
        if matched_doh is not None:
            return DnsDecision(
                action="block",
                domain=domain,
                sld=sld,
                category=category,
                reason="Điểm cuối DNS-over-HTTPS (DoH) bị chặn theo chính sách an toàn mạng",
                matched_rule=matched_doh,
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
                force_nxdomain=True,
            )

        # 3. Danh sách cho phép tường minh của phụ huynh (ưu tiên hơn danh sách chặn)
        matched_allowed = _match_in_set(suffixes, snap.allowed_domains)
        if matched_allowed is not None:
            if snap.safe_search:
                ss_target = lookup_safesearch(domain)
                if ss_target is not None:
                    return DnsDecision(
                        action="safesearch",
                        domain=domain,
                        sld=sld,
                        category=category,
                        reason=f"Áp dụng {ss_target.service_name}",
                        matched_rule=matched_allowed,
                        policy_id=snap.policy_id,
                        rule_owner=rule_owner,
                        safesearch_target=ss_target,
                    )
            return DnsDecision(
                action="allow",
                domain=domain,
                sld=sld,
                category=category,
                reason="Được phép theo danh sách cho phép của phụ huynh",
                matched_rule=matched_allowed,
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
            )

        # 4. Danh sách chặn tường minh (khớp miền gốc và toàn bộ miền con)
        matched_blocked = _match_in_set(suffixes, snap.blocked_domains)
        if matched_blocked is not None:
            return DnsDecision(
                action="block",
                domain=domain,
                sld=sld,
                category=category,
                reason=f"Tên miền {matched_blocked} nằm trong danh sách bị chặn",
                matched_rule=matched_blocked,
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
            )

        # 5. Chặn theo 6 nhóm phân loại
        if category in snap.blocked_categories:
            vi_label = category_label_vi(category)
            return DnsDecision(
                action="block",
                domain=domain,
                sld=sld,
                category=category,
                reason=f"Thuộc nhóm {vi_label}",
                matched_rule=f"category:{category}({cat_matched or domain})",
                policy_id=snap.policy_id,
                rule_owner=rule_owner,
            )

        # 6. Cưỡng chế SafeSearch cho công cụ tìm kiếm
        if snap.safe_search:
            ss_target = lookup_safesearch(domain)
            if ss_target is not None:
                return DnsDecision(
                    action="safesearch",
                    domain=domain,
                    sld=sld,
                    category=category,
                    reason=f"Áp dụng {ss_target.service_name}",
                    matched_rule=f"safesearch:{ss_target.cname_target}",
                    policy_id=snap.policy_id,
                    rule_owner=rule_owner,
                    safesearch_target=ss_target,
                )

        # 7. Mặc định cho phép
        return DnsDecision(
            action="allow",
            domain=domain,
            sld=sld,
            category=category,
            reason="Được phép truy cập",
            policy_id=snap.policy_id,
            rule_owner=rule_owner,
        )
