from typing import Any
from app.extensions import db
from app.models.user import utcnow


class PadAttachment(db.Model):
    """Client-side encrypted file or image attachment."""

    __tablename__ = "pad_attachments"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.Integer, db.ForeignKey("pads.id"), nullable=False, index=True)
    attachment_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    filename_ciphertext = db.Column(db.Text, nullable=False)
    filename_iv = db.Column(db.String(64), nullable=False)
    mime_type = db.Column(db.String(128), default="application/octet-stream", nullable=False)
    ciphertext = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(64), nullable=False)
    size_bytes = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def to_dict(self, include_ciphertext: bool = True) -> dict:
        data = {
            "attachment_id": self.attachment_id,
            "filename_ciphertext": self.filename_ciphertext,
            "filename_iv": self.filename_iv,
            "mime_type": self.mime_type,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at.isoformat() + "Z",
        }
        if include_ciphertext:
            data["ciphertext"] = self.ciphertext
            data["iv"] = self.iv
        return data
