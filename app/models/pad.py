from typing import Any
from app.extensions import db
from app.models.user import utcnow


class Pad(db.Model):
    """Encrypted notepad document. Never stores plaintext or encryption keys."""

    __tablename__ = "pads"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)

    title_ciphertext = db.Column(db.Text, nullable=True)
    title_iv = db.Column(db.String(64), nullable=True)
    tags_ciphertext = db.Column(db.Text, nullable=True)
    tags_iv = db.Column(db.String(64), nullable=True)

    ciphertext = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(64), nullable=False)
    salt = db.Column(db.String(64), nullable=True)
    kdf_algo = db.Column(db.String(32), default="pbkdf2", nullable=False, server_default="pbkdf2")
    kdf_iterations = db.Column(db.Integer, default=600000, nullable=False)

    has_password = db.Column(db.Boolean, default=False, nullable=False)
    is_readonly = db.Column(db.Boolean, default=False, nullable=False)
    self_destruct = db.Column(db.Boolean, default=False, nullable=False)
    version = db.Column(db.Integer, default=1, nullable=False)

    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    permissions = db.relationship(
        "PadPermission", backref="pad", lazy="dynamic", cascade="all, delete-orphan"
    )
    versions = db.relationship(
        "PadVersion", backref="pad", lazy="dynamic", cascade="all, delete-orphan"
    )
    favorites = db.relationship(
        "Favorite", backref="pad", lazy="dynamic", cascade="all, delete-orphan"
    )
    attachments = db.relationship(
        "PadAttachment", backref="pad", lazy="dynamic", cascade="all, delete-orphan"
    )
    user_shares = db.relationship(
        "PadUserShare", backref="pad", lazy="dynamic", cascade="all, delete-orphan"
    )

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return utcnow() >= self.expires_at

    def to_dict(self, include_ciphertext: bool = True) -> dict:
        data = {
            "pad_id": self.pad_id,
            "owner_id": self.owner_id,
            "title_ciphertext": self.title_ciphertext,
            "title_iv": self.title_iv,
            "tags_ciphertext": self.tags_ciphertext,
            "tags_iv": self.tags_iv,
            "salt": self.salt,
            "kdf_algo": self.kdf_algo,
            "kdf_iterations": self.kdf_iterations,
            "has_password": self.has_password,
            "is_readonly": self.is_readonly,
            "self_destruct": self.self_destruct,
            "version": self.version,
            "expires_at": self.expires_at.isoformat() + "Z" if self.expires_at else None,
            "created_at": self.created_at.isoformat() + "Z",
            "updated_at": self.updated_at.isoformat() + "Z",
        }
        if include_ciphertext:
            data.update(
                {
                    "ciphertext": self.ciphertext,
                    "iv": self.iv,
                    "salt": self.salt,
                    "kdf_iterations": self.kdf_iterations,
                }
            )
        return data


class Favorite(db.Model):
    """User favorite pads."""

    __tablename__ = "favorites"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    pad_id = db.Column(db.Integer, db.ForeignKey("pads.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    __table_args__ = (db.UniqueConstraint("user_id", "pad_id", name="uq_user_pad_favorite"),)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)


class AuditEvent(db.Model):
    """Non-sensitive security event log (no plaintext, no keys)."""

    __tablename__ = "audit_events"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.String(64), nullable=True, index=True)
    user_id = db.Column(db.Integer, nullable=True, index=True)
    event_type = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
