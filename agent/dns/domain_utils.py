"""Tiện ích chuẩn hóa tên miền, so khớp miền con và rút gọn tên miền cấp hai (SLD)."""

from __future__ import annotations

from datetime import datetime, timezone

# Danh sách hậu tố hai bậc phổ biến (đặc biệt tên miền Việt Nam và quốc tế)
# để rút gọn đúng SLD theo nguyên tắc tối thiểu dữ liệu NT2 (vd: portal.moet.gov.vn -> moet.gov.vn).
MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "gov.vn",
        "edu.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "ac.vn",
        "biz.vn",
        "info.vn",
        "int.vn",
        "health.vn",
        "name.vn",
        "pro.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "edu.au",
        "gov.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "com.sg",
        "edu.sg",
        "gov.sg",
        "org.sg",
        "com.tw",
        "edu.tw",
        "gov.tw",
        "com.hk",
        "edu.hk",
        "gov.hk",
        "co.kr",
        "or.kr",
        "go.kr",
        "ac.kr",
    }
)


def utc_now_iso() -> str:
    """Trả thời gian hiện tại theo chuẩn ISO-8601 UTC có hậu tố Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_domain(domain: str) -> str:
    """Chuẩn hóa tên miền về chữ thường, bỏ khoảng trắng và dấu chấm cuối."""
    cleaned = domain.strip().lower().rstrip(".")
    # Loại bỏ tiền tố wildcard kiểu "*.example.com" nếu người nhập lỡ gõ vào luật
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


def is_valid_domain(domain: str) -> bool:
    """Kiểm tra cú pháp cơ bản của tên miền theo RFC 1035."""
    d = normalize_domain(domain)
    if not d or len(d) > 253 or ".." in d:
        return False
    labels = d.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch in ("-", "_") for ch in label):
            return False
    return True


def domain_matches(domain: str, pattern: str) -> bool:
    """Kiểm tra `domain` có khớp chính xác `pattern` hoặc là miền con trực tiếp/gián tiếp.

    Ví dụ:
    - domain_matches("example.com", "example.com") -> True
    - domain_matches("a.b.example.com", "example.com") -> True
    - domain_matches("notexample.com", "example.com") -> False
    """
    d = normalize_domain(domain)
    p = normalize_domain(pattern)
    if not d or not p:
        return False
    return d == p or d.endswith("." + p)


def iter_domain_suffixes(domain: str) -> list[str]:
    """Sinh các hậu tố từ cụ thể đến tổng quát nhất (dùng tra bảng O(k) với k là số nhãn).

    Ví dụ: "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com", "com"]
    """
    d = normalize_domain(domain)
    if not d:
        return []
    parts = d.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def extract_sld(domain: str) -> str:
    """Rút gọn tên miền về tên miền cấp hai (hoặc cấp ba với hậu tố .gov.vn/.edu.vn...).

    Đảm bảo nguyên tắc NT2: chỉ ghi nhận tên miền cấp hai vào trường `subject`,
    không lưu URL đầy đủ hay subdomain sâu không cần thiết.
    """
    d = normalize_domain(domain)
    if not d:
        return ""
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return last_two
