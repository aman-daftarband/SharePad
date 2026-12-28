import secrets
from datetime import timedelta
from app.extensions import db
from app.models.pad import AuditEvent, Pad
from app.models.user import User, utcnow
from app.models.version import PadVersion
from app.security.validation import validate_encrypted_payload, validate_pad_id


def generate_pad_id() -> str:
    return secrets.token_urlsafe(9)


def create_pad(data: dict, user: User | None) -> tuple[Pad | None, str | None]:
    ok, err = validate_encrypted_payload(data)
    if not ok:
        return None, err

    requested_id = (data.get("pad_id") or "").strip()
    if requested_id:
        if not validate_pad_id(requested_id):
            return None, "pad_id must be 4-64 characters (A-Z, a-z, 0-9, _, -)"
        if Pad.query.filter_by(pad_id=requested_id).first():
            return None, "Pad ID already exists"
        pad_id = requested_id
    else:
        pad_id = generate_pad_id()
        while Pad.query.filter_by(pad_id=pad_id).first():
            pad_id = generate_pad_id()

    expires_at = None
    expires_in_hours = data.get("expires_in_hours")
    if expires_in_hours is not None:
        try:
            hours = float(expires_in_hours)
            if hours <= 0 or hours > 8760:
                return None, "expires_in_hours must be between 0 and 8760"
            expires_at = utcnow() + timedelta(hours=hours)
        except (TypeError, ValueError):
            return None, "Invalid expires_in_hours"

    kdf_algo = (data.get("kdf_algo") or "pbkdf2").lower()
    if kdf_algo not in ("pbkdf2", "argon2id"):
        return None, "kdf_algo must be 'pbkdf2' or 'argon2id'"

    kdf_iterations = data.get("kdf_iterations", 600000 if kdf_algo == "pbkdf2" else 3)
    try:
        kdf_iterations = int(kdf_iterations)
        if kdf_iterations < 1 or kdf_iterations > 2000000:
            return None, "kdf_iterations out of valid range"
    except (TypeError, ValueError):
        return None, "Invalid kdf_iterations"

    pad = Pad(
        pad_id=pad_id,
        owner_id=user.id if user else None,
        title_ciphertext=data.get("title_ciphertext"),
        title_iv=data.get("title_iv"),
        tags_ciphertext=data.get("tags_ciphertext"),
        tags_iv=data.get("tags_iv"),
        ciphertext=data["ciphertext"],
        iv=data["iv"],
        salt=data.get("salt"),
        kdf_algo=kdf_algo,
        kdf_iterations=kdf_iterations,
        has_password=bool(data.get("has_password", False)),
        is_readonly=bool(data.get("is_readonly", False)),
        self_destruct=bool(data.get("self_destruct", False)),
        expires_at=expires_at,
        version=1,
    )
    db.session.add(pad)
    db.session.flush()

    db.session.add(
        PadVersion(
            pad_id=pad.id,
            version_number=1,
            ciphertext=pad.ciphertext,
            iv=pad.iv,
            salt=pad.salt,
        )
    )
    db.session.add(
        AuditEvent(
            pad_id=pad.pad_id,
            user_id=user.id if user else None,
            event_type="pad_created",
        )
    )
    db.session.commit()
    return pad, None


def update_pad(
    pad: Pad, data: dict, user: User | None, role: str
) -> tuple[Pad | None, str | None, int]:
    ok, err = validate_encrypted_payload(data)
    if not ok:
        return None, err, 400

    expected_version = data.get("expected_version")
    if expected_version is not None and int(expected_version) != pad.version:
        return None, "Version conflict: pad was modified by another collaborator", 409

    pad.ciphertext = data["ciphertext"]
    pad.iv = data["iv"]
    if "salt" in data:
        pad.salt = data.get("salt")
    if "title_ciphertext" in data:
        pad.title_ciphertext = data.get("title_ciphertext")
        pad.title_iv = data.get("title_iv")
    if "tags_ciphertext" in data:
        pad.tags_ciphertext = data.get("tags_ciphertext")
        pad.tags_iv = data.get("tags_iv")

    if role == "owner":
        if "is_readonly" in data:
            pad.is_readonly = bool(data["is_readonly"])
        if "self_destruct" in data:
            pad.self_destruct = bool(data["self_destruct"])

    pad.version += 1
    pad.updated_at = utcnow()

    if data.get("save_version"):
        db.session.add(
            PadVersion(
                pad_id=pad.id,
                version_number=pad.version,
                ciphertext=pad.ciphertext,
                iv=pad.iv,
                salt=pad.salt,
            )
        )

    db.session.add(
        AuditEvent(
            pad_id=pad.pad_id,
            user_id=user.id if user else None,
            event_type="pad_updated",
        )
    )
    db.session.commit()
    return pad, None, 200
