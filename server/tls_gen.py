"""Generate self-signed RSA-2048 X.509 certificate for LAN/Lab TLS 1.2+ deployment (F5)."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_self_signed_cert(
    out_dir: Path,
    *,
    common_name: str = "localhost",
    extra_ips: list[str] | None = None,
    extra_dns: list[str] | None = None,
    valid_days: int = 365,
) -> tuple[Path, Path, str]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "server.crt"
    key_path = out_dir / "server.key"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    for dns_name in extra_dns or []:
        if dns_name and dns_name != "localhost":
            san_entries.append(x509.DNSName(dns_name))
    for ip_str in extra_ips or []:
        if ip_str and ip_str != "127.0.0.1":
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    sha256_hex = hashlib.sha256(der_bytes).hexdigest().lower()

    key_path.write_bytes(key_bytes)
    cert_path.write_bytes(cert_bytes)
    (out_dir / "cert_sha256.txt").write_text(sha256_hex + "\n", encoding="utf-8")

    return cert_path, key_path, sha256_hex


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate self-signed TLS 1.2+ certificate for OpenGuard Kids Server")
    parser.add_argument("--out-dir", type=Path, default=Path("server/certs"))
    parser.add_argument("--cn", default="localhost")
    parser.add_argument("--ip", action="append", default=[], help="Extra LAN IP to include in SAN (repeatable)")
    parser.add_argument("--dns", action="append", default=[], help="Extra DNS hostname to include in SAN (repeatable)")
    parser.add_argument("--days", type=int, default=365)
    args = parser.parse_args()

    cert_path, key_path, sha256_hex = generate_self_signed_cert(
        args.out_dir,
        common_name=args.cn,
        extra_ips=args.ip,
        extra_dns=args.dns,
        valid_days=args.days,
    )
    print(f"Cert:        {cert_path}")
    print(f"Key:         {key_path}")
    print(f"OGK_CERT_SHA256={sha256_hex}")


if __name__ == "__main__":
    main()
