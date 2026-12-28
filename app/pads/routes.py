import secrets
from flask import Blueprint, jsonify, request
from app.auth.services import get_current_user, login_required
from app.extensions import db
from app.models.attachment import PadAttachment
from app.models.pad import AuditEvent, Favorite, Pad
from app.models.permission import PadUserShare
from app.models.version import PadVersion
from app.pads.permissions import resolve_pad_access
from app.pads.services import create_pad, generate_pad_id, update_pad
from app.security.rate_limit import rate_limit
from app.security.validation import validate_base64_field, validate_encrypted_payload

pads_bp = Blueprint("pads", __name__, url_prefix="/api")


def _get_share_token() -> str | None:
    return request.args.get("share") or request.headers.get("X-Share-Token")


@pads_bp.post("/pads")
@rate_limit(limit=60, window_seconds=60)
def create_pad_route():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    pad, err = create_pad(data, user)
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"pad": pad.to_dict(), "role": "owner" if user else "edit"}), 201


@pads_bp.get("/pads/<pad_id>")
def get_pad_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    if pad.is_expired():
        db.session.delete(pad)
        db.session.commit()
        return jsonify({"error": "Pad has expired"}), 410

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, _get_share_token())
    if not allowed:
        status = 403 if role == "revoked" else 403
        msg = "Sharing link has been revoked or expired" if role == "revoked" else "Access denied"
        return jsonify({"error": msg}), status

    payload = pad.to_dict(include_ciphertext=True)
    is_fav = False
    if user:
        is_fav = Favorite.query.filter_by(user_id=user.id, pad_id=pad.id).first() is not None

    # Self-destructing pad: destroy after first non-owner read (or explicit burn)
    destructed = False
    if pad.self_destruct and role != "owner":
        db.session.add(AuditEvent(pad_id=pad.pad_id, event_type="pad_self_destructed"))
        db.session.delete(pad)
        db.session.commit()
        destructed = True

    return jsonify(
        {
            "pad": payload,
            "role": role,
            "is_favorite": is_fav,
            "self_destructed": destructed,
        }
    ), 200


@pads_bp.put("/pads/<pad_id>")
@rate_limit(limit=120, window_seconds=60)
def update_pad_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    if pad.is_expired():
        db.session.delete(pad)
        db.session.commit()
        return jsonify({"error": "Pad has expired"}), 410

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, _get_share_token())
    if not allowed or role == "read":
        return jsonify({"error": "Write permission denied"}), 403

    data = request.get_json(silent=True) or {}
    updated, err, code = update_pad(pad, data, user, role)
    if err:
        return jsonify({"error": err, "current_version": pad.version}), code

    return jsonify({"pad": updated.to_dict(), "role": role}), 200


@pads_bp.delete("/pads/<pad_id>")
def delete_pad_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    if pad.owner_id is not None and (not user or pad.owner_id != user.id):
        return jsonify({"error": "Only the owner can delete this pad"}), 403

    db.session.add(
        AuditEvent(
            pad_id=pad.pad_id,
            user_id=user.id if user else None,
            event_type="pad_deleted",
        )
    )
    db.session.delete(pad)
    db.session.commit()
    return jsonify({"message": "Pad deleted"}), 200


@pads_bp.post("/pads/<pad_id>/duplicate")
def duplicate_pad_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404
    if pad.is_expired():
        return jsonify({"error": "Pad has expired"}), 410

    user = get_current_user()
    allowed, _ = resolve_pad_access(pad, user, _get_share_token())
    if not allowed:
        return jsonify({"error": "Access denied"}), 403

    new_id = generate_pad_id()
    while Pad.query.filter_by(pad_id=new_id).first():
        new_id = generate_pad_id()

    clone = Pad(
        pad_id=new_id,
        owner_id=user.id if user else None,
        title_ciphertext=pad.title_ciphertext,
        title_iv=pad.title_iv,
        ciphertext=pad.ciphertext,
        iv=pad.iv,
        salt=pad.salt,
        kdf_iterations=pad.kdf_iterations,
        has_password=pad.has_password,
        is_readonly=False,
        self_destruct=False,
        version=1,
    )
    db.session.add(clone)
    db.session.commit()
    return jsonify({"pad": clone.to_dict()}), 201


@pads_bp.post("/pads/<pad_id>/favorite")
@login_required
def toggle_favorite_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    allowed, _ = resolve_pad_access(pad, user, _get_share_token())
    if not allowed:
        return jsonify({"error": "Access denied"}), 403

    existing = Favorite.query.filter_by(user_id=user.id, pad_id=pad.id).first()
    if existing:
        db.session.delete(existing)
        db.session.commit()
        return jsonify({"is_favorite": False}), 200

    db.session.add(Favorite(user_id=user.id, pad_id=pad.id))
    db.session.commit()
    return jsonify({"is_favorite": True}), 201


@pads_bp.get("/pads/<pad_id>/versions")
def get_versions_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    allowed, _ = resolve_pad_access(pad, user, _get_share_token())
    if not allowed:
        return jsonify({"error": "Access denied"}), 403

    versions = (
        PadVersion.query.filter_by(pad_id=pad.id)
        .order_by(PadVersion.version_number.desc())
        .limit(50)
        .all()
    )
    return jsonify({"versions": [v.to_dict() for v in versions]}), 200


@pads_bp.post("/pads/<pad_id>/versions")
def create_version_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, _get_share_token())
    if not allowed or role == "read":
        return jsonify({"error": "Write permission denied"}), 403

    data = request.get_json(silent=True) or {}
    ok, err = validate_encrypted_payload(data)
    if not ok:
        return jsonify({"error": err}), 400

    latest = (
        PadVersion.query.filter_by(pad_id=pad.id)
        .order_by(PadVersion.version_number.desc())
        .first()
    )
    next_num = (latest.version_number + 1) if latest else 1
    ver = PadVersion(
        pad_id=pad.id,
        version_number=next_num,
        ciphertext=data["ciphertext"],
        iv=data["iv"],
        salt=data.get("salt"),
    )
    db.session.add(ver)
    db.session.commit()
    return jsonify({"version": ver.to_dict()}), 201


@pads_bp.get("/dashboard")
@login_required
def dashboard_route():
    user = get_current_user()
    owned_pads = (
        Pad.query.filter_by(owner_id=user.id)
        .order_by(Pad.updated_at.desc())
        .all()
    )
    active_pads = [p for p in owned_pads if not p.is_expired()]

    fav_ids = {f.pad_id for f in Favorite.query.filter_by(user_id=user.id).all()}
    recent = []
    favorites = []
    for p in active_pads:
        meta = p.to_dict(include_ciphertext=False)
        meta["is_favorite"] = p.id in fav_ids
        recent.append(meta)
        if p.id in fav_ids:
            favorites.append(meta)

    shared_rows = PadUserShare.query.filter_by(recipient_id=user.id).all()
    shared_with_me = []
    for s in shared_rows:
        if s.pad and not s.pad.is_expired():
            meta = s.pad.to_dict(include_ciphertext=False)
            meta["share_permission"] = s.permission
            shared_with_me.append(meta)

    return jsonify({"recent": recent, "favorites": favorites, "shared_with_me": shared_with_me}), 200


@pads_bp.get("/pads/<pad_id>/attachments")
def list_attachments_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404
    user = get_current_user()
    allowed, _ = resolve_pad_access(pad, user, _get_share_token())
    if not allowed:
        return jsonify({"error": "Access denied"}), 403
    atts = PadAttachment.query.filter_by(pad_id=pad.id).order_by(PadAttachment.created_at.desc()).all()
    return jsonify({"attachments": [a.to_dict() for a in atts]}), 200


@pads_bp.post("/pads/<pad_id>/attachments")
@rate_limit(limit=30, window_seconds=60)
def upload_attachment_route(pad_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404
    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, _get_share_token())
    if not allowed or role == "read":
        return jsonify({"error": "Write permission denied"}), 403

    data = request.get_json(silent=True) or {}
    for field, kwargs in (
        ("ciphertext", {"min_bytes": 16, "max_bytes": 25 * 1024 * 1024, "required": True}),
        ("iv", {"exact_bytes": 12, "required": True}),
        ("filename_ciphertext", {"min_bytes": 16, "max_bytes": 2048, "required": True}),
        ("filename_iv", {"exact_bytes": 12, "required": True}),
    ):
        ok, err = validate_base64_field(data.get(field), field, **kwargs)
        if not ok:
            return jsonify({"error": err}), 400

    att = PadAttachment(
        pad_id=pad.id,
        attachment_id=secrets.token_urlsafe(9),
        filename_ciphertext=data["filename_ciphertext"],
        filename_iv=data["filename_iv"],
        mime_type=str(data.get("mime_type") or "application/octet-stream")[:128],
        ciphertext=data["ciphertext"],
        iv=data["iv"],
        size_bytes=int(data.get("size_bytes") or 0),
    )
    db.session.add(att)
    db.session.commit()
    return jsonify({"attachment": att.to_dict()}), 201


@pads_bp.delete("/pads/<pad_id>/attachments/<attachment_id>")
def delete_attachment_route(pad_id: str, attachment_id: str):
    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad:
        return jsonify({"error": "Pad not found"}), 404
    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, _get_share_token())
    if not allowed or role == "read":
        return jsonify({"error": "Write permission denied"}), 403

    att = PadAttachment.query.filter_by(pad_id=pad.id, attachment_id=attachment_id).first()
    if not att:
        return jsonify({"error": "Attachment not found"}), 404
    db.session.delete(att)
    db.session.commit()
    return jsonify({"message": "Attachment deleted"}), 200
