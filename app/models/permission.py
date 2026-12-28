from typing import Any
from app.extensions import db
from app.models.user import utcnow


class PadPermission(db.Model):
    """Sharing permissions for an encrypted pad."""

    __tablename__ = "pad_permissions"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.Integer, db.ForeignKey("pads.id"), nullable=False, index=True)
    share_token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    permission = db.Column(db.String(16), default="read", nullable=False)  # "read" or "edit"
    expires_at = db.Column(db.DateTime, nullable=True)
    is_revoked = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def is_active(self) -> bool:
        if self.is_revoked:
            return False
        if self.expires_at is not None and utcnow() >= self.expires_at:
            return False
        return True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "share_token": self.share_token,
            "permission": self.permission,
            "is_revoked": self.is_revoked,
            "is_active": self.is_active(),
            "expires_at": self.expires_at.isoformat() + "Z" if self.expires_at else None,
            "created_at": self.created_at.isoformat() + "Z",
        }


class PadUserShare(db.Model):
    """Account-to-account ECDH wrapped key share."""

    __tablename__ = "pad_user_shares"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.Integer, db.ForeignKey("pads.id"), nullable=False, index=True)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    wrapped_key_ciphertext = db.Column(db.Text, nullable=False)
    wrapped_key_iv = db.Column(db.String(64), nullable=False)
    sender_public_key = db.Column(db.Text, nullable=False)
    permission = db.Column(db.String(16), default="read", nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    __table_args__ = (db.UniqueConstraint("pad_id", "recipient_id", name="uq_pad_recipient_share"),)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "pad_id": self.pad_id,
            "recipient_id": self.recipient_id,
            "sender_id": self.sender_id,
            "wrapped_key_ciphertext": self.wrapped_key_ciphertext,
            "wrapped_key_iv": self.wrapped_key_iv,
            "sender_public_key": self.sender_public_key,
            "permission": self.permission,
            "created_at": self.created_at.isoformat() + "Z",
        }
