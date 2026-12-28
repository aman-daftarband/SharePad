from flask import Blueprint, jsonify, request
from app.auth.services import get_current_user, login_required
from app.extensions import db
from app.models.pad import Pad
from app.models.permission import PadPermission, PadUserShare
from app.models.user import User
from app.sharing.services import create_share_link, revoke_share_link

sharing_bp = Blueprint("sharing", __name__, url_prefix="/api/pads")


def _can_manage_shares(pad: Pad, user) -> bool:
    if pad.owner_id is None:
        return True
    return user is not None and pad.owner_id == user.id


@sharing_bp.post("/<pad_id>/share")
def create_share_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    if not _can_manage_shares(pad, user):
        return jsonify({"error": "Only the owner can manage sharing"}), 403

    data = request.get_json(silent=True) or {}
    perm, err = create_share_link(
        pad,
        data.get("permission", "read"),
        data.get("expires_in_hours"),
        user,
    )
    if err:
        return jsonify({"error": err}), 400

    return jsonify({"share": perm.to_dict()}), 201


@sharing_bp.get("/<pad_id>/share")
def list_shares_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    if not _can_manage_shares(pad, user):
        return jsonify({"error": "Only the owner can view shares"}), 403

    shares = PadPermission.query.filter_by(pad_id=pad.id).order_by(PadPermission.created_at.desc()).all()
    return jsonify({"shares": [s.to_dict() for s in shares]}), 200


@sharing_bp.delete("/<pad_id>/share/<int:share_id>")
def revoke_share_route(pad_id: str, share_id: int):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    if not _can_manage_shares(pad, user):
        return jsonify({"error": "Only the owner can revoke shares"}), 403

    if not revoke_share_link(pad, share_id, user):
        return jsonify({"error": "Share link not found"}), 404

    return jsonify({"message": "Share link revoked"}), 200


@sharing_bp.post("/<pad_id>/share-user")
@login_required
def share_with_user_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    if not _can_manage_shares(pad, user):
        return jsonify({"error": "Only the owner can share this pad"}), 403

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    permission = data.get("permission", "read")
    if permission not in ("read", "edit"):
        return jsonify({"error": "Permission must be 'read' or 'edit'"}), 400

    recipient = User.query.filter_by(username=username).first()
    if not recipient or not recipient.ecdh_public_key:
        return jsonify({"error": "Recipient not found or has not configured ECDH keys"}), 404

    wrapped_ct = data.get("wrapped_key_ciphertext")
    wrapped_iv = data.get("wrapped_key_iv")
    sender_pub = data.get("sender_public_key")
    if not all([wrapped_ct, wrapped_iv, sender_pub]):
        return jsonify({"error": "Wrapped key payload is incomplete"}), 400

    existing = PadUserShare.query.filter_by(pad_id=pad.id, recipient_id=recipient.id).first()
    if existing:
        existing.wrapped_key_ciphertext = wrapped_ct
        existing.wrapped_key_iv = wrapped_iv
        existing.sender_public_key = sender_pub
        existing.permission = permission
        share_obj = existing
    else:
        share_obj = PadUserShare(
            pad_id=pad.id,
            recipient_id=recipient.id,
            sender_id=user.id,
            wrapped_key_ciphertext=wrapped_ct,
            wrapped_key_iv=wrapped_iv,
            sender_public_key=sender_pub,
            permission=permission,
        )
        db.session.add(share_obj)

    db.session.commit()
    return jsonify({"user_share": share_obj.to_dict()}), 201


@sharing_bp.get("/<pad_id>/wrapped-key")
@login_required
def get_wrapped_key_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404
    user = get_current_user()
    share_obj = PadUserShare.query.filter_by(pad_id=pad.id, recipient_id=user.id).first()
    if not share_obj:
        return jsonify({"error": "No user-wrapped key found for this pad"}), 404
    return jsonify({"user_share": share_obj.to_dict()}), 200
