from app.models.pad import Pad
from app.models.permission import PadPermission, PadUserShare
from app.models.user import User


def resolve_pad_access(
    pad: Pad, user: User | None, share_token: str | None = None
) -> tuple[bool, str]:
    """
    Determine whether the caller may access `pad` and at what level.

    Returns (allowed, role) where role is one of:
    'owner', 'edit', 'read', 'revoked', 'none'.
    """
    if pad.owner_id is not None and user is not None and pad.owner_id == user.id:
        return True, "owner"

    if user is not None:
        user_share = PadUserShare.query.filter_by(pad_id=pad.id, recipient_id=user.id).first()
        if user_share is not None:
            if pad.is_readonly:
                return True, "read"
            return True, user_share.permission

    if share_token:
        perm = PadPermission.query.filter_by(pad_id=pad.id, share_token=share_token).first()
        if perm is None:
            return False, "none"
        if not perm.is_active():
            return False, "revoked"
        if pad.is_readonly:
            return True, "read"
        return True, perm.permission

    # Anonymous pads (no owner) are accessible via pad_id (content remains E2EE)
    if pad.owner_id is None:
        if pad.is_readonly:
            return True, "read"
        return True, "edit"

    return False, "none"
