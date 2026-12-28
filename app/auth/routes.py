from flask import Blueprint, jsonify, request, session
from app.auth.services import authenticate_user, get_current_user, login_required, register_user
from app.extensions import db
from app.models.pad import AuditEvent
from app.models.user import User
from app.security.rate_limit import rate_limit
from app.security.totp import (
    consume_backup_code,
    generate_backup_codes,
    generate_totp_secret,
    get_otpauth_uri,
    verify_totp,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.post("/register")
@rate_limit(limit=20, window_seconds=60)
def register():
    data = request.get_json(silent=True) or {}
    user, err = register_user(
        data.get("username", ""),
        data.get("email", ""),
        data.get("password", ""),
    )
    if err:
        return jsonify({"error": err}), 400

    session.permanent = True
    session["user_id"] = user.id
    return jsonify({"user": user.to_dict()}), 201


@auth_bp.post("/login")
@rate_limit(limit=30, window_seconds=60)
def login():
    data = request.get_json(silent=True) or {}
    identifier = data.get("username") or data.get("email") or ""
    password = data.get("password") or ""
    totp_code = data.get("totp_code")

    user = authenticate_user(identifier, password)
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    if user.totp_enabled:
        if not totp_code:
            return jsonify({"error": "2FA code required", "requires_2fa": True}), 401
        code_str = str(totp_code)
        if not verify_totp(user.totp_secret or "", code_str):
            matched, updated_json = consume_backup_code(user.totp_backup_codes, code_str)
            if not matched:
                return jsonify({"error": "Invalid 2FA or backup code", "requires_2fa": True}), 401
            user.totp_backup_codes = updated_json
            db.session.add(AuditEvent(user_id=user.id, event_type="2fa_backup_used"))
            db.session.commit()

    session.permanent = True
    session["user_id"] = user.id
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.post("/logout")
def logout():
    session.pop("user_id", None)
    return jsonify({"message": "Logged out"}), 200


@auth_bp.get("/me")
def me():
    user = get_current_user()
    if not user:
        return jsonify({"user": None}), 200
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.put("/settings")
@login_required
def update_settings():
    user = get_current_user()
    data = request.get_json(silent=True) or {}

    theme = data.get("theme")
    if theme is not None:
        if theme not in ("dark", "light"):
            return jsonify({"error": "Theme must be 'dark' or 'light'"}), 400
        user.theme = theme

    new_password = data.get("new_password")
    if new_password is not None:
        current_password = data.get("current_password", "")
        if not user.check_password(current_password):
            return jsonify({"error": "Current password is incorrect"}), 400
        if len(new_password) < 8:
            return jsonify({"error": "New password must be at least 8 characters"}), 400
        user.set_password(new_password)

    db.session.commit()
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.post("/2fa/setup")
@login_required
def setup_2fa():
    user = get_current_user()
    secret = generate_totp_secret()
    user.totp_secret = secret
    user.totp_enabled = False
    db.session.commit()
    return jsonify(
        {
            "secret": secret,
            "otpauth_uri": get_otpauth_uri(secret, user.username),
        }
    ), 200


@auth_bp.post("/2fa/enable")
@login_required
def enable_2fa():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    code = str(data.get("code") or "")
    if not user.totp_secret or not verify_totp(user.totp_secret, code):
        return jsonify({"error": "Invalid 2FA verification code"}), 400
    backup_codes, hashed_json = generate_backup_codes()
    user.totp_enabled = True
    user.totp_backup_codes = hashed_json
    db.session.add(AuditEvent(user_id=user.id, event_type="2fa_enabled"))
    db.session.commit()
    return jsonify({"user": user.to_dict(), "backup_codes": backup_codes}), 200


@auth_bp.post("/2fa/disable")
@login_required
def disable_2fa():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""
    code = str(data.get("code") or "")
    if not user.check_password(password):
        return jsonify({"error": "Incorrect password"}), 400
    if user.totp_enabled and not verify_totp(user.totp_secret or "", code):
        return jsonify({"error": "Invalid 2FA code"}), 400
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_backup_codes = None
    db.session.add(AuditEvent(user_id=user.id, event_type="2fa_disabled"))
    db.session.commit()
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.put("/keys")
@login_required
def save_ecdh_keys():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    pub = data.get("ecdh_public_key")
    priv_enc = data.get("ecdh_private_key_enc")
    priv_iv = data.get("ecdh_private_iv")
    salt = data.get("ecdh_salt")
    if not all([pub, priv_enc, priv_iv, salt]):
        return jsonify({"error": "All ECDH key fields are required"}), 400
    user.ecdh_public_key = pub
    user.ecdh_private_key_enc = priv_enc
    user.ecdh_private_iv = priv_iv
    user.ecdh_salt = salt
    db.session.commit()
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.get("/keys")
@login_required
def get_own_ecdh_keys():
    user = get_current_user()
    if not user.ecdh_public_key:
        return jsonify({"has_keys": False}), 200
    return jsonify(
        {
            "has_keys": True,
            "ecdh_public_key": user.ecdh_public_key,
            "ecdh_private_key_enc": user.ecdh_private_key_enc,
            "ecdh_private_iv": user.ecdh_private_iv,
            "ecdh_salt": user.ecdh_salt,
        }
    ), 200


@auth_bp.get("/public-key/<username>")
@login_required
def get_user_public_key(username: str):
    target = User.query.filter_by(username=username.strip()).first()
    if not target or not target.ecdh_public_key:
        return jsonify({"error": "User not found or has not configured ECDH keys"}), 404
    return jsonify({"username": target.username, "ecdh_public_key": target.ecdh_public_key}), 200
