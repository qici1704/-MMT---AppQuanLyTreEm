"""Run OpenGuard Kids Server over HTTPS/WSS with TLS 1.2+ enforced (port 8443)."""

from __future__ import annotations

import argparse
import os
import ssl
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import uvicorn

from server.tls_gen import generate_self_signed_cert


def main() -> None:
    parser = argparse.ArgumentParser(description="Start OpenGuard Kids Server with TLS 1.2+")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert-dir", type=Path, default=REPO_ROOT / "server" / "certs")
    parser.add_argument("--lan-ip", action="append", default=[], help="LAN IP to include in self-signed SAN")
    args = parser.parse_args()

    cert_path = args.cert_dir / "server.crt"
    key_path = args.cert_dir / "server.key"
    sha_file = args.cert_dir / "cert_sha256.txt"

    if not cert_path.is_file() or not key_path.is_file():
        cert_path, key_path, sha256_hex = generate_self_signed_cert(
            args.cert_dir, extra_ips=args.lan_ip
        )
        print(f"[TLS] Generated self-signed cert. OGK_CERT_SHA256={sha256_hex}")
    elif sha_file.is_file():
        print(f"[TLS] Using existing cert. OGK_CERT_SHA256={sha_file.read_text(encoding='utf-8').strip()}")

    os.environ.setdefault("COOKIE_SECURE", "true")

    uvicorn.run(
        "server.main:app",
        host=args.host,
        port=args.port,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        ssl_cert_reqs=ssl.CERT_NONE,
    )


if __name__ == "__main__":
    main()
