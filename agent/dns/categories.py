"""Hạ tầng phân loại tên miền theo 6 nhóm và chính sách mặc định cho trẻ 6–11 tuổi (F2)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .domain_utils import iter_domain_suffixes, normalize_domain

# 6 nhóm chuẩn theo mục F2 của đề bài QuanLyMayTinhTreEm.docx
CANONICAL_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "inappropriate_sim",
    "uncategorized",
)

CATEGORY_LABELS_VI: dict[str, str] = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "inappropriate_sim": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại",
}

# Ánh xạ bí danh để tương thích giữa tên nhóm trong api_contract.md ("adult_sim")
# và tên nhóm chuẩn theo đề bài F2 ("inappropriate_sim").
CATEGORY_ALIASES: dict[str, str] = {
    "edu": "education",
    "giao_duc": "education",
    "giai_tri": "entertainment",
    "video": "entertainment",
    "mang_xa_hoi": "social",
    "social_media": "social",
    "game": "games",
    "gaming": "games",
    "tro_choi": "games",
    "adult_sim": "inappropriate_sim",
    "gambling": "inappropriate_sim",
    "violence": "inappropriate_sim",
    "malware": "inappropriate_sim",
    "inappropriate": "inappropriate_sim",
    "age_inappropriate": "inappropriate_sim",
    "khong_phu_hop": "inappropriate_sim",
    "other": "uncategorized",
    "chua_phan_loai": "uncategorized",
}

# Tên miền DoH canary chuẩn của Firefox (trả NXDOMAIN để báo hiệu tắt DoH cục bộ)
DOH_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    }
)

# Danh sách điểm cuối DNS-over-HTTPS phổ biến (mục F2 - Nên có)
DEFAULT_DOH_BLOCKLIST: tuple[str, ...] = (
    "dns.google",
    "dns.google.com",
    "8888.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
)

# Sàn cứng NT6: Tổng đài Quốc gia Bảo vệ Trẻ em luôn được miễn chặn khi bộ lọc đang bật
HARDCODED_NT6_DOMAINS: frozenset[str] = frozenset(
    {
        "111.gov.vn",
        "tongdai111.vn",
    }
)

# Danh sách miễn chặn vĩnh viễn theo NT6 (ưu tiên cao nhất)
DEFAULT_ALWAYS_ALLOW_DOMAINS: tuple[str, ...] = (
    "111.gov.vn",
    "tongdai111.vn",
    "moet.gov.vn",
    "edu.vn",
    "gov.vn",
    "chinhphu.vn",
    "moh.gov.vn",
    "who.int",
    "unicef.org",
    "unicef.vn",
)

# Chính sách DNS mặc định khuyến nghị cho trẻ 6–11 tuổi (mục F2)
DEFAULT_CHILD_6_11_POLICY: dict[str, Any] = {
    "safe_search": True,
    "always_allow_domains": list(DEFAULT_ALWAYS_ALLOW_DOMAINS),
    "allowed_domains": [],
    "blocked_domains": [],
    "blocked_categories": ["social", "games", "inappropriate_sim"],
    "doh_blocklist": list(DEFAULT_DOH_BLOCKLIST),
}

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent / "data" / "domain_catalog.json"


def canonicalize_category(category: str) -> str:
    """Chuẩn hóa tên nhóm về một trong 6 mã nhóm chuẩn."""
    key = category.strip().lower().replace("-", "_").replace(" ", "_")
    if key in CATEGORY_LABELS_VI:
        return key
    return CATEGORY_ALIASES.get(key, key)


def category_label_vi(category: str) -> str:
    """Trả tên tiếng Việt hiển thị cho trẻ trên Tray (NT4)."""
    canonical = canonicalize_category(category)
    return CATEGORY_LABELS_VI.get(canonical, canonical)


class DomainCatalog:
    """Kho phân loại tên miền theo 6 nhóm, tra cứu theo miền gốc và mọi miền con."""

    def __init__(self, entries: dict[str, str] | None = None) -> None:
        self._domain_to_category: dict[str, str] = {}
        if entries:
            for domain, category in entries.items():
                self.add(domain, category)

    def add(self, domain: str, category: str) -> None:
        norm = normalize_domain(domain)
        if not norm:
            return
        self._domain_to_category[norm] = canonicalize_category(category)

    def lookup(self, domain: str) -> tuple[str, str | None]:
        """Tra cứu nhóm của `domain` (ưu tiên hậu tố dài/cụ thể nhất).

        Trả về `(category, matched_domain)`. Nếu không có trong bảng thì trả
        `("uncategorized", None)`.
        """
        for suffix in iter_domain_suffixes(domain):
            cat = self._domain_to_category.get(suffix)
            if cat is not None:
                return cat, suffix
        return "uncategorized", None

    @property
    def total_entries(self) -> int:
        return len(self._domain_to_category)

    def category_counts(self) -> dict[str, int]:
        counts = {cat: 0 for cat in CANONICAL_CATEGORIES}
        for cat in self._domain_to_category.values():
            counts[cat] = counts.get(cat, 0) + 1
        return counts

    def domains_in_category(self, category: str) -> list[str]:
        target = canonicalize_category(category)
        return sorted(
            d for d, cat in self._domain_to_category.items() if cat == target
        )

    @classmethod
    def load_default(cls, path: Path | None = None) -> DomainCatalog:
        """Nạp bảng phân loại mặc định (≥ 200 mục an toàn) từ file JSON."""
        catalog_path = path or DEFAULT_CATALOG_PATH
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
        categories_map = raw.get("categories", {})
        catalog = cls()
        for cat_name, domains in categories_map.items():
            if not isinstance(domains, list):
                continue
            for item in domains:
                if isinstance(item, str):
                    catalog.add(item, cat_name)
        return catalog
