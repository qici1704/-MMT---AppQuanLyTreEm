import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.config import settings

_password_hasher = PasswordHasher()
_ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def validate_password_policy(password: str) -> None:
    """Enforce F5 minimum password length (>= 10 characters)."""
    if len(password) < settings.min_password_length:
        raise ValueError(
            f"Mật khẩu phải có tối thiểu {settings.min_password_length} ký tự (yêu cầu F5)."
        )


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def generate_hmac_secret_hex() -> str:
    """32-byte hex secret matching docs/api_contract.md section 2.1."""
    return secrets.token_hex(32)


def generate_enroll_code(length: int | None = None) -> str:
    size = length or settings.enroll_code_length
    return "".join(secrets.choice(_ENROLL_ALPHABET) for _ in range(size))


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _get_aes_key() -> bytes:
    return hashlib.sha256(settings.data_encryption_key.encode("utf-8")).digest()


def encrypt_aes_gcm(plaintext: str) -> str:
    key = _get_aes_key()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_aes_gcm(ciphertext_b64: str) -> str:
    key = _get_aes_key()
    raw = base64.urlsafe_b64decode(ciphertext_b64.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


def create_device_access_token(device_id: str, child_id: str, ttl_seconds: int | None = None) -> str:
    now = datetime.now(timezone.utc)
    ttl = settings.device_token_ttl_seconds if ttl_seconds is None else ttl_seconds
    payload = {
        "sub": device_id,
        "child_id": child_id,
        "type": "device_access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm="HS256")


def decode_device_access_token(token: str) -> dict[str, Any]:
    payload = jwt.decode(token, settings.jwt_secret_key, algorithms=["HS256"])
    if payload.get("type") != "device_access" or not payload.get("sub"):
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def canonical_json(data: dict[str, Any]) -> bytes:
    """Identical canonicalization to agent/service/api_client.py."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_policy_hmac(policy: dict[str, Any], hmac_secret: str) -> str:
    return hmac.new(hmac_secret.encode("utf-8"), canonical_json(policy), hashlib.sha256).hexdigest()
