import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote
from werkzeug.security import check_password_hash, generate_password_hash


def generate_totp_secret() -> str:
    """Generate a 160-bit base32-encoded TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def get_otpauth_uri(secret: str, username: str, issuer: str = "SharePad") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def verify_totp(secret: str, code: str, window: int = 1, now: float | None = None) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code within +/- `window` 30s steps."""
    if not secret or not isinstance(code, str):
        return False
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    t = time.time() if now is None else now
    counter = int(t // 30)
    for offset in range(-window, window + 1):
        expected = _totp_at(secret, counter + offset)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def generate_backup_codes(count: int = 8) -> tuple[list[str], str]:
    """Generate one-time backup recovery codes and their hashed JSON representation."""
    plain = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]
    hashed = [generate_password_hash(code) for code in plain]
    return plain, json.dumps(hashed)


def consume_backup_code(hashed_json: str | None, candidate: str) -> tuple[bool, str | None]:
    """Verify and consume a one-time backup code if valid."""
    if not hashed_json or not candidate:
        return False, hashed_json
    cleaned = candidate.strip().upper()
    try:
        hashes = json.loads(hashed_json)
    except (ValueError, TypeError):
        return False, hashed_json

    for idx, h in enumerate(hashes):
        if check_password_hash(h, cleaned):
            remaining = hashes[:idx] + hashes[idx + 1 :]
            return True, json.dumps(remaining)
    return False, hashed_json
