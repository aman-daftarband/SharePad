import base64
import binascii
import re

PAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def decode_base64_any(value: str) -> bytes:
    """Decode standard or URL-safe base64 (with or without padding)."""
    if not isinstance(value, str) or not value:
        raise ValueError("Value must be a non-empty base64 string")
    padded = value + "=" * (-len(value) % 4)
    try:
        if "-" in padded or "_" in padded:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        return base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("Invalid base64 encoding") from exc


def validate_base64_field(
    value,
    name: str,
    *,
    exact_bytes: int | None = None,
    min_bytes: int | None = None,
    max_bytes: int | None = None,
    required: bool = True,
) -> tuple[bool, str | None]:
    if value is None or value == "":
        if required:
            return False, f"{name} is required"
        return True, None
    try:
        raw = decode_base64_any(value)
    except ValueError as exc:
        return False, f"{name}: {exc}"

    if exact_bytes is not None and len(raw) != exact_bytes:
        return False, f"{name} must be exactly {exact_bytes} bytes"
    if min_bytes is not None and len(raw) < min_bytes:
        return False, f"{name} must be at least {min_bytes} bytes"
    if max_bytes is not None and len(raw) > max_bytes:
        return False, f"{name} must not exceed {max_bytes} bytes"
    return True, None


def validate_pad_id(pad_id: str) -> bool:
    return isinstance(pad_id, str) and bool(PAD_ID_RE.match(pad_id))


def validate_encrypted_payload(data: dict) -> tuple[bool, str | None]:
    """Validate ciphertext and cryptographic metadata without inspecting content."""
    if not isinstance(data, dict):
        return False, "Request body must be a JSON object"

    # AES-256-GCM ciphertext always includes at least a 16-byte authentication tag
    ok, err = validate_base64_field(
        data.get("ciphertext"), "ciphertext", min_bytes=16, max_bytes=4 * 1024 * 1024, required=True
    )
    if not ok:
        return False, err

    # AES-GCM standard IV is 12 bytes (96 bits)
    ok, err = validate_base64_field(data.get("iv"), "iv", exact_bytes=12, required=True)
    if not ok:
        return False, err

    # Optional PBKDF2 salt (16 bytes)
    ok, err = validate_base64_field(data.get("salt"), "salt", exact_bytes=16, required=False)
    if not ok:
        return False, err

    # Optional encrypted title
    if data.get("title_ciphertext") is not None:
        ok, err = validate_base64_field(
            data.get("title_ciphertext"), "title_ciphertext", min_bytes=16, max_bytes=4096, required=False
        )
        if not ok:
            return False, err
        ok, err = validate_base64_field(data.get("title_iv"), "title_iv", exact_bytes=12, required=True)
        if not ok:
            return False, err

    # Optional encrypted tags/folder
    if data.get("tags_ciphertext") is not None:
        ok, err = validate_base64_field(
            data.get("tags_ciphertext"), "tags_ciphertext", min_bytes=16, max_bytes=4096, required=False
        )
        if not ok:
            return False, err
        ok, err = validate_base64_field(data.get("tags_iv"), "tags_iv", exact_bytes=12, required=True)
        if not ok:
            return False, err

    return True, None
