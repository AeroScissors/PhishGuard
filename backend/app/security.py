from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .config import get_settings

_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing-equalisation")

MIN_PASSWORD_LENGTH = 12
API_KEY_PREFIX = "pgk"


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def validate_password_strength(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    if len(password) > 256:
        return "Password is too long."
    if len(set(password)) < 5:
        return "Password is too repetitive."
    return None


def keyed_hash(value: str) -> str:
    """HMAC-SHA256 with the server secret. Used for tokens that already have
    high entropy (session tokens, API keys, enrolment codes)."""
    return hmac.new(get_settings().secret_bytes, value.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def new_api_key() -> tuple[str, str, str]:
    """Return (full_key, key_id, secret_hash). Only the hash is stored."""
    key_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    full = f"{API_KEY_PREFIX}_{key_id}_{secret}"
    return full, key_id, keyed_hash(secret)


def parse_api_key(full: str) -> tuple[str, str] | None:
    parts = full.split("_", 2)
    if len(parts) != 3 or parts[0] != API_KEY_PREFIX or len(parts[1]) != 16 or len(parts[2]) < 20:
        return None
    return parts[1], parts[2]


def new_enrollment_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii").rstrip("=")
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def normalise_enrollment_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())
