import hmac
import secrets
from flask import current_app, jsonify, request, session


def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def verify_csrf_request():
    if not current_app.config.get("CSRF_ENABLED", True):
        return None
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    if not request.path.startswith("/api/"):
        return None

    expected = session.get("_csrf_token")
    provided = request.headers.get("X-CSRF-Token")
    if not expected or not provided or not hmac.compare_digest(expected, provided):
        return jsonify({"error": "Invalid or missing CSRF token"}), 403
    return None
