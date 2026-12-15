"""Bộ phân tích và tạo gói tin DNS thuần Python theo chuẩn RFC 1035 (không cần thư viện ngoài)."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

# Các loại bản ghi DNS (QTYPE) thông dụng
QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_PTR = 12
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_SRV = 33
QTYPE_OPT = 41
QTYPE_HTTPS = 65
QTYPE_ANY = 255

QCLASS_IN = 1

# Mã phản hồi DNS (RCODE)
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

DNS_HEADER_FMT = "!HHHHHH"
DNS_HEADER_SIZE = 12


class DnsPacketError(ValueError):
    """Lỗi khi gói tin DNS không hợp lệ hoặc bị cắt cụt."""


@dataclass(frozen=True)
class DnsQuery:
    """Thông tin câu hỏi chính trích từ gói tin DNS truy vấn."""

    tx_id: int
    flags: int
    qname: str
    qtype: int
    qclass: int
    question_end: int
    raw: bytes

    @property
    def rd(self) -> bool:
        """Cờ Recursion Desired từ client."""
        return bool(self.flags & 0x0100)


def decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Giải mã tên miền dạng nhãn RFC 1035 (có hỗ trợ nén con trỏ và chống vòng lặp)."""
    labels: list[str] = []
    jumped = False
    original_next = offset
    visited: set[int] = set()

    while True:
        if offset >= len(data):
            raise DnsPacketError("Tên miền DNS bị cắt cụt")
        if offset in visited:
            raise DnsPacketError("Phát hiện vòng lặp con trỏ nén DNS")
        visited.add(offset)

        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                original_next = offset
            break

        # Con trỏ nén: 2 bit cao là 11 (0xC0)
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise DnsPacketError("Con trỏ nén DNS bị cắt cụt")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                original_next = offset + 2
                jumped = True
            offset = pointer
            continue

        if (length & 0xC0) != 0:
            raise DnsPacketError(f"Độ dài nhãn DNS không hợp lệ: {length}")

        offset += 1
        end = offset + length
        if end > len(data):
            raise DnsPacketError("Nhãn DNS vượt quá kích thước gói tin")
        try:
            labels.append(data[offset:end].decode("ascii"))
        except UnicodeDecodeError:
            labels.append(data[offset:end].decode("latin-1"))
        offset = end

    return ".".join(labels), original_next


def encode_dns_name(name: str) -> bytes:
    """Mã hóa tên miền thành chuỗi nhãn RFC 1035 kết thúc bằng byte 0x00."""
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("ascii")
        if not encoded or len(encoded) > 63:
            raise DnsPacketError(f"Nhãn tên miền không hợp lệ: {label!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def parse_dns_query(data: bytes) -> DnsQuery:
    """Phân tích gói tin DNS truy vấn UDP và lấy câu hỏi đầu tiên."""
    if len(data) < DNS_HEADER_SIZE:
        raise DnsPacketError("Gói tin DNS ngắn hơn 12 byte header")

    tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack(
        DNS_HEADER_FMT, data[:DNS_HEADER_SIZE]
    )
    if qdcount < 1:
        raise DnsPacketError("Gói tin DNS không có câu hỏi (QDCOUNT=0)")

    qname, pos = decode_dns_name(data, DNS_HEADER_SIZE)
    if pos + 4 > len(data):
        raise DnsPacketError("Thiếu QTYPE/QCLASS trong phần Question")

    qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
    question_end = pos + 4
    return DnsQuery(
        tx_id=tx_id,
        flags=flags,
        qname=qname,
        qtype=qtype,
        qclass=qclass,
        question_end=question_end,
        raw=data,
    )


def build_dns_query(
    qname: str, qtype: int = QTYPE_A, tx_id: int = 0x1234, rd: bool = True
) -> bytes:
    """Tạo gói tin DNS truy vấn hợp lệ (dùng cho giải phân giải SafeSearch và kiểm thử)."""
    flags = 0x0100 if rd else 0x0000
    header = struct.pack(DNS_HEADER_FMT, tx_id & 0xFFFF, flags, 1, 0, 0, 0)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, QCLASS_IN)
    return header + question


def _response_flags(query: DnsQuery, rcode: int) -> int:
    """Dựng trường flags cho phản hồi chuẩn: QR=1, RA=1, giữ nguyên RD và OPCODE."""
    opcode = query.flags & 0x7800
    rd = query.flags & 0x0100
    return 0x8000 | opcode | rd | 0x0080 | (rcode & 0x000F)


def _question_bytes(query: DnsQuery) -> bytes:
    """Lấy đúng phần Question (bỏ qua EDNS OPT ở Additional nếu có để phản hồi sạch)."""
    return query.raw[DNS_HEADER_SIZE : query.question_end]


def _build_rr(name_wire: bytes, rtype: int, rdata: bytes, ttl: int = 60) -> bytes:
    """Tạo một Resource Record RFC 1035."""
    return name_wire + struct.pack("!HHIH", rtype, QCLASS_IN, ttl, len(rdata)) + rdata


def build_rcode_response(query: DnsQuery, rcode: int) -> bytes:
    """Tạo gói phản hồi không có Answer với mã RCODE chỉ định (vd: NXDOMAIN, SERVFAIL, NOERROR)."""
    header = struct.pack(
        DNS_HEADER_FMT,
        query.tx_id,
        _response_flags(query, rcode),
        1,
        0,
        0,
        0,
    )
    return header + _question_bytes(query)


def build_nxdomain_response(query: DnsQuery) -> bytes:
    """Tạo phản hồi NXDOMAIN (RCODE=3) dùng khi chặn tên miền hoặc DoH canary."""
    return build_rcode_response(query, RCODE_NXDOMAIN)


def build_servfail_response(query: DnsQuery) -> bytes:
    """Tạo phản hồi SERVFAIL (RCODE=2) khi upstream DNS gặp lỗi hoặc quá thời gian."""
    return build_rcode_response(query, RCODE_SERVFAIL)


def build_blocked_response(query: DnsQuery, mode: str = "nxdomain") -> bytes:
    """Tạo phản hồi chặn tên miền theo chế độ `nxdomain` (mặc định) hoặc `zero_ip`."""
    if mode != "zero_ip":
        return build_nxdomain_response(query)

    # Trỏ về 0.0.0.0 cho A, :: cho AAAA, và NODATA cho các loại khác
    qname_ptr = b"\xc0\x0c"  # Con trỏ nén về QNAME tại byte 12
    if query.qtype == QTYPE_A:
        answer = _build_rr(qname_ptr, QTYPE_A, socket.inet_aton("0.0.0.0"), ttl=60)
        ancount = 1
    elif query.qtype == QTYPE_AAAA:
        answer = _build_rr(
            qname_ptr, QTYPE_AAAA, socket.inet_pton(socket.AF_INET6, "::"), ttl=60
        )
        ancount = 1
    else:
        answer = b""
        ancount = 0

    header = struct.pack(
        DNS_HEADER_FMT,
        query.tx_id,
        _response_flags(query, RCODE_NOERROR),
        1,
        ancount,
        0,
        0,
    )
    return header + _question_bytes(query) + answer


def build_safesearch_response(
    query: DnsQuery,
    cname_target: str,
    ipv4_list: list[str],
    ipv6_list: list[str] | None = None,
    ttl: int = 300,
) -> bytes:
    """Tạo phản hồi DNS cưỡng chế SafeSearch (CNAME -> target + bản ghi A/AAAA tương ứng).

    - Với truy vấn A: trả CNAME sang miền SafeSearch + danh sách bản ghi A.
    - Với truy vấn CNAME: trả bản ghi CNAME.
    - Với truy vấn AAAA: nếu có IPv6 SafeSearch thì trả CNAME + AAAA; ngược lại trả
      NOERROR rỗng (NODATA) để trình duyệt dùng IPv4 SafeSearch, tránh vượt rào qua IPv6.
    - Với truy vấn HTTPS (type 65): trả NODATA để trình duyệt không lấy IP trực tiếp từ SVCB.
    """
    qname_ptr = b"\xc0\x0c"
    target_wire = encode_dns_name(cname_target)
    answers: list[bytes] = []

    if query.qtype == QTYPE_CNAME:
        answers.append(_build_rr(qname_ptr, QTYPE_CNAME, target_wire, ttl=ttl))
    elif query.qtype == QTYPE_A:
        answers.append(_build_rr(qname_ptr, QTYPE_CNAME, target_wire, ttl=ttl))
        for ip in ipv4_list:
            answers.append(
                _build_rr(target_wire, QTYPE_A, socket.inet_aton(ip), ttl=ttl)
            )
    elif query.qtype == QTYPE_AAAA:
        if ipv6_list:
            answers.append(_build_rr(qname_ptr, QTYPE_CNAME, target_wire, ttl=ttl))
            for ip6 in ipv6_list:
                answers.append(
                    _build_rr(
                        target_wire,
                        QTYPE_AAAA,
                        socket.inet_pton(socket.AF_INET6, ip6),
                        ttl=ttl,
                    )
                )
    elif query.qtype == QTYPE_HTTPS:
        # NODATA để trình duyệt quay về truy vấn A/AAAA có SafeSearch
        pass
    else:
        answers.append(_build_rr(qname_ptr, QTYPE_CNAME, target_wire, ttl=ttl))

    header = struct.pack(
        DNS_HEADER_FMT,
        query.tx_id,
        _response_flags(query, RCODE_NOERROR),
        1,
        len(answers),
        0,
        0,
    )
    return header + _question_bytes(query) + b"".join(answers)


def extract_response_records(data: bytes) -> tuple[int, list[tuple[str, int, str]]]:
    """Đọc RCODE và danh sách bản ghi Answer `(name, rtype, value)` từ gói phản hồi DNS."""
    if len(data) < DNS_HEADER_SIZE:
        raise DnsPacketError("Gói phản hồi DNS ngắn hơn 12 byte")

    _tx_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
        DNS_HEADER_FMT, data[:DNS_HEADER_SIZE]
    )
    rcode = flags & 0x000F
    pos = DNS_HEADER_SIZE

    for _ in range(qdcount):
        _, pos = decode_dns_name(data, pos)
        pos += 4
        if pos > len(data):
            raise DnsPacketError("Phần Question của phản hồi bị cắt cụt")

    records: list[tuple[str, int, str]] = []
    for _ in range(ancount):
        if pos >= len(data):
            break
        name, pos = decode_dns_name(data, pos)
        if pos + 10 > len(data):
            raise DnsPacketError("Header bản ghi Answer bị cắt cụt")
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(data):
            raise DnsPacketError("RDATA bản ghi Answer bị cắt cụt")
        rdata_start = pos
        rdata = data[pos : pos + rdlength]
        pos += rdlength

        if rtype == QTYPE_A and rdlength == 4:
            records.append((name, rtype, socket.inet_ntoa(rdata)))
        elif rtype == QTYPE_AAAA and rdlength == 16:
            records.append((name, rtype, socket.inet_ntop(socket.AF_INET6, rdata)))
        elif rtype == QTYPE_CNAME:
            cname, _ = decode_dns_name(data, rdata_start)
            records.append((name, rtype, cname))
        else:
            records.append((name, rtype, rdata.hex()))

    return rcode, records
