"""Cryptographic operations, key generation, and token management."""

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt


def generate_secure_token(nbytes: int = 32) -> str:
    """Generate a URL-safe random string containing at least nbytes of cryptographic entropy."""
    return secrets.token_urlsafe(nbytes)


def generate_api_key(environment: str = "live") -> tuple[str, str, str, str]:
    """Generate a cryptographically secure structured API key.

    Returns:
        tuple of (plaintext_key, key_id, prefix, secret)
        - plaintext_key: Full string shown ONCE to the user (e.g. qg_live_a1b2c3d4e5f6_xyz...)
        - key_id: 12-character public identifier for O(1) indexed lookup
        - prefix: Human-readable prefix hint (e.g. qg_live_a1b2c3d4e5f6)
        - secret: The confidential 256-bit entropy portion (to be hashed with pepper)
    """
    key_id = secrets.token_hex(6)  # 12 hex characters
    secret = secrets.token_urlsafe(32)  # 256 bits of CSPRNG entropy
    prefix = f"qg_{environment}_{key_id}"
    plaintext_key = f"{prefix}_{secret}"
    return plaintext_key, key_id, prefix, secret


def parse_api_key(plaintext_key: str) -> tuple[str, str]:
    """Parse an incoming API key into (key_id, secret).

    Format expected: qg_<env>_<key_id>_<secret>
    Raises ValueError if format is invalid.
    """
    parts = plaintext_key.split("_")
    if len(parts) < 4 or parts[0] != "qg":
        raise ValueError("Invalid API key format. Expected format: qg_<env>_<key_id>_<secret>")

    key_id = parts[2]
    # secret might contain underscores depending on encoding, join remainder
    secret = "_".join(parts[3:])
    return key_id, secret


def hash_api_key_secret(secret: str, pepper: str) -> str:
    """Derive HMAC-SHA256 digest using the out-of-band master pepper."""
    return hmac.new(
        pepper.encode("utf-8"),
        secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_api_key_secret(secret: str, stored_hash: str, pepper: str) -> bool:
    """Verify an API key secret against its stored digest in constant time."""
    calculated_hash = hash_api_key_secret(secret, pepper)
    return secrets.compare_digest(stored_hash, calculated_hash)


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a unique random salt."""
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against salt$hash in constant time."""
    try:
        salt, expected_hash = hashed_password.split("$", 1)
        dk = hashlib.pbkdf2_hmac(
            "sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), 100_000
        )
        return secrets.compare_digest(expected_hash, dk.hex())
    except (ValueError, AttributeError):
        return False


def create_jwt_token(
    data: dict[str, Any],
    secret_key: str,
    algorithm: str = "HS256",
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT token with expiration and issue timestamp."""
    to_encode = data.copy()
    now = datetime.now(UTC)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=60)

    to_encode.update({"iat": now, "exp": expire})
    token = jwt.encode(to_encode, secret_key, algorithm=algorithm)
    return str(token)


def decode_jwt_token(
    token: str,
    secret_key: str,
    algorithm: str = "HS256",
) -> dict[str, Any]:
    """Decode and validate a signed JWT token."""
    return jwt.decode(token, secret_key, algorithms=[algorithm])
