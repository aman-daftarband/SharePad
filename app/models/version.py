from typing import Any
from app.extensions import db
from app.models.user import utcnow


class PadVersion(db.Model):
    """Encrypted historical revision of a pad."""

    __tablename__ = "pad_versions"

    id = db.Column(db.Integer, primary_key=True)
    pad_id = db.Column(db.Integer, db.ForeignKey("pads.id"), nullable=False, index=True)
    version_number = db.Column(db.Integer, nullable=False)
    ciphertext = db.Column(db.Text, nullable=False)
    iv = db.Column(db.String(64), nullable=False)
    salt = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "version_number": self.version_number,
            "ciphertext": self.ciphertext,
            "iv": self.iv,
            "salt": self.salt,
            "created_at": self.created_at.isoformat() + "Z",
        }
