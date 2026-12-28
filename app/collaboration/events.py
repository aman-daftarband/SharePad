from flask import request
from flask_socketio import emit, join_room, leave_room
from app.auth.services import get_current_user
from app.collaboration.services import add_member, remove_member, remove_member_all
from app.extensions import socketio
from app.models.pad import Pad
from app.pads.permissions import resolve_pad_access
from app.security.validation import validate_base64_field, validate_encrypted_payload


@socketio.on("join_pad")
def handle_join_pad(data):
    data = data or {}
    pad_id = data.get("pad_id")
    share_token = data.get("share_token")
    if not pad_id:
        return

    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad or pad.is_expired():
        emit("pad_error", {"error": "Pad not found or expired"})
        return

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, share_token)
    if not allowed:
        emit("pad_error", {"error": "Access denied"})
        return

    join_room(pad_id)
    count = add_member(pad_id, request.sid)
    emit("presence_update", {"pad_id": pad_id, "active_users": count}, to=pad_id)


@socketio.on("leave_pad")
def handle_leave_pad(data):
    data = data or {}
    pad_id = data.get("pad_id")
    if not pad_id:
        return
    leave_room(pad_id)
    count = remove_member(pad_id, request.sid)
    emit("presence_update", {"pad_id": pad_id, "active_users": count}, to=pad_id)


@socketio.on("pad_update")
def handle_pad_update(data):
    """Relay encrypted pad updates to collaborators in the same room."""
    data = data or {}
    pad_id = data.get("pad_id")
    share_token = data.get("share_token")
    if not pad_id:
        return

    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad or pad.is_expired():
        return

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, share_token)
    if not allowed or role == "read":
        emit("pad_error", {"error": "Write permission denied"})
        return

    ok, err = validate_encrypted_payload(data)
    if not ok:
        emit("pad_error", {"error": err})
        return

    # Broadcast only encrypted ciphertext + cryptographic metadata
    emit(
        "pad_remote_update",
        {
            "pad_id": pad_id,
            "ciphertext": data["ciphertext"],
            "iv": data["iv"],
            "salt": data.get("salt"),
            "title_ciphertext": data.get("title_ciphertext"),
            "title_iv": data.get("title_iv"),
            "version": data.get("version"),
        },
        to=pad_id,
        include_self=False,
    )


@socketio.on("crdt_update")
def handle_crdt_update(data):
    """Relay encrypted Yjs CRDT binary delta updates to collaborators."""
    data = data or {}
    pad_id = data.get("pad_id")
    share_token = data.get("share_token")
    if not pad_id:
        return

    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad or pad.is_expired():
        return

    user = get_current_user()
    allowed, role = resolve_pad_access(pad, user, share_token)
    if not allowed or role == "read":
        emit("pad_error", {"error": "Write permission denied"})
        return

    ok, err = validate_base64_field(
        data.get("ciphertext"), "ciphertext", min_bytes=16, max_bytes=2 * 1024 * 1024, required=True
    )
    if not ok:
        emit("pad_error", {"error": err})
        return

    ok, err = validate_base64_field(data.get("iv"), "iv", exact_bytes=12, required=True)
    if not ok:
        emit("pad_error", {"error": err})
        return

    emit(
        "crdt_remote_update",
        {
            "pad_id": pad_id,
            "ciphertext": data["ciphertext"],
            "iv": data["iv"],
        },
        to=pad_id,
        include_self=False,
    )


@socketio.on("crdt_sync_request")
def handle_crdt_sync_request(data):
    """Ask peers in the pad room for an encrypted CRDT state snapshot."""
    data = data or {}
    pad_id = data.get("pad_id")
    share_token = data.get("share_token")
    if not pad_id:
        return

    pad = Pad.query.filter_by(pad_id=pad_id).first()
    if not pad or pad.is_expired():
        return

    user = get_current_user()
    allowed, _ = resolve_pad_access(pad, user, share_token)
    if not allowed:
        return

    emit("crdt_sync_request", {"pad_id": pad_id}, to=pad_id, include_self=False)


@socketio.on("disconnect")
def handle_disconnect():
    for pad_id, count in remove_member_all(request.sid):
        emit("presence_update", {"pad_id": pad_id, "active_users": count}, to=pad_id)
