import secrets
from datetime import timedelta
from app.extensions import db
from app.models.pad import AuditEvent, Pad
from app.models.permission import PadPermission
from app.models.user import User, utcnow


def create_share_link(
    pad: Pad, permission: str, expires_in_hours: float | None, user: User | None
) -> tuple[PadPermission | None, str | None]:
    if permission not in ("read", "edit"):
        return None, "Permission must be 'read' or 'edit'"

    expires_at = None
    if expires_in_hours is not None:
        try:
            hours = float(expires_in_hours)
            if hours <= 0 or hours > 8760:
                return None, "expires_in_hours must be between 0 and 8760"
            expires_at = utcnow() + timedelta(hours=hours)
        except (TypeError, ValueError):
            return None, "Invalid expires_in_hours"

    perm = PadPermission(
        pad_id=pad.id,
        share_token=secrets.token_urlsafe(18),
        permission=permission,
        expires_at=expires_at,
    )
    db.session.add(perm)
    db.session.add(
        AuditEvent(
            pad_id=pad.pad_id,
            user_id=user.id if user else None,
            event_type="share_created",
        )
    )
    db.session.commit()
    return perm, None


def revoke_share_link(pad: Pad, share_id: int, user: User | None) -> bool:
    perm = PadPermission.query.filter_by(id=share_id, pad_id=pad.id).first()
    if not perm:
        return False
    perm.is_revoked = True
    db.session.add(
        AuditEvent(
            pad_id=pad.pad_id,
            user_id=user.id if user else None,
            event_type="share_revoked",
        )
    )
    db.session.commit()
    return True
