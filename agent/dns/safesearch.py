"""Quy tắc cưỡng chế SafeSearch qua bản ghi DNS (Google, Bing, DuckDuckGo, YouTube)."""

from __future__ import annotations

from dataclasses import dataclass

from .domain_utils import normalize_domain


@dataclass(frozen=True)
class SafeSearchTarget:
    """Thông tin ánh xạ SafeSearch cho một công cụ tìm kiếm / nền tảng video."""

    service_name: str
    cname_target: str
    fallback_ipv4: tuple[str, ...]
    fallback_ipv6: tuple[str, ...] = ()


# Các đích SafeSearch chính thức do nhà cung cấp công bố:
# - Google: forcesafesearch.google.com (216.239.38.120)
# - Bing: strict.bing.com (204.79.197.220)
# - DuckDuckGo: safe.duckduckgo.com (52.142.124.215)
# - YouTube Restricted Mode: restrict.youtube.com (216.239.38.120)
GOOGLE_SAFESEARCH = SafeSearchTarget(
    service_name="Google SafeSearch",
    cname_target="forcesafesearch.google.com",
    fallback_ipv4=("216.239.38.120",),
    fallback_ipv6=("2001:4860:4802:32::78",),
)

BING_SAFESEARCH = SafeSearchTarget(
    service_name="Bing SafeSearch",
    cname_target="strict.bing.com",
    fallback_ipv4=("204.79.197.220",),
)

DUCKDUCKGO_SAFESEARCH = SafeSearchTarget(
    service_name="DuckDuckGo SafeSearch",
    cname_target="safe.duckduckgo.com",
    fallback_ipv4=("52.142.124.215",),
)

YOUTUBE_RESTRICT = SafeSearchTarget(
    service_name="YouTube Restricted Mode",
    cname_target="restrict.youtube.com",
    fallback_ipv4=("216.239.38.120",),
    fallback_ipv6=("2001:4860:4802:32::78",),
)

# Danh sách các tên miền cần ép sang bản ghi SafeSearch
SAFESEARCH_DOMAIN_MAP: dict[str, SafeSearchTarget] = {
    # Google (quốc tế và Việt Nam + các miền vùng phổ biến)
    "google.com": GOOGLE_SAFESEARCH,
    "www.google.com": GOOGLE_SAFESEARCH,
    "google.com.vn": GOOGLE_SAFESEARCH,
    "www.google.com.vn": GOOGLE_SAFESEARCH,
    "google.co.uk": GOOGLE_SAFESEARCH,
    "www.google.co.uk": GOOGLE_SAFESEARCH,
    "google.co.jp": GOOGLE_SAFESEARCH,
    "www.google.co.jp": GOOGLE_SAFESEARCH,
    "google.com.au": GOOGLE_SAFESEARCH,
    "www.google.com.au": GOOGLE_SAFESEARCH,
    "google.com.sg": GOOGLE_SAFESEARCH,
    "www.google.com.sg": GOOGLE_SAFESEARCH,
    "google.de": GOOGLE_SAFESEARCH,
    "www.google.de": GOOGLE_SAFESEARCH,
    "google.fr": GOOGLE_SAFESEARCH,
    "www.google.fr": GOOGLE_SAFESEARCH,
    # Bing
    "bing.com": BING_SAFESEARCH,
    "www.bing.com": BING_SAFESEARCH,
    "cn.bing.com": BING_SAFESEARCH,
    # DuckDuckGo
    "duckduckgo.com": DUCKDUCKGO_SAFESEARCH,
    "www.duckduckgo.com": DUCKDUCKGO_SAFESEARCH,
    "start.duckduckgo.com": DUCKDUCKGO_SAFESEARCH,
    "html.duckduckgo.com": DUCKDUCKGO_SAFESEARCH,
    "lite.duckduckgo.com": DUCKDUCKGO_SAFESEARCH,
    # YouTube Restricted Mode
    "youtube.com": YOUTUBE_RESTRICT,
    "www.youtube.com": YOUTUBE_RESTRICT,
    "m.youtube.com": YOUTUBE_RESTRICT,
    "youtubei.googleapis.com": YOUTUBE_RESTRICT,
    "youtube.googleapis.com": YOUTUBE_RESTRICT,
    "www.youtube-nocookie.com": YOUTUBE_RESTRICT,
}

# Các đích SafeSearch bản thân chúng không được ánh xạ vòng lặp lại
_SAFESEARCH_TARGETS: frozenset[str] = frozenset(
    t.cname_target for t in SAFESEARCH_DOMAIN_MAP.values()
)


def lookup_safesearch(domain: str) -> SafeSearchTarget | None:
    """Trả về đích SafeSearch nếu `domain` thuộc danh sách công cụ tìm kiếm cần cưỡng chế."""
    d = normalize_domain(domain)
    if not d or d in _SAFESEARCH_TARGETS:
        return None
    return SAFESEARCH_DOMAIN_MAP.get(d)
