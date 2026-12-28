import re
import time
from app.security.totp import _totp_at


def test_totp_2fa_setup_login_and_disable(client):
    # Register & sign in
    reg = client.post(
        "/api/auth/register",
        json={"username": "totpuser", "email": "totp@example.com", "password": "strongpassword123"},
    )
    assert reg.status_code == 201

    # Setup 2FA
    setup = client.post("/api/auth/2fa/setup")
    assert setup.status_code == 200
    secret = setup.get_json()["secret"]
    assert "otpauth://totp/" in setup.get_json()["otpauth_uri"]

    # Invalid code fails to enable
    bad_en = client.post("/api/auth/2fa/enable", json={"code": "000000"})
    assert bad_en.status_code == 400

    # Valid TOTP code enables 2FA
    valid_code = _totp_at(secret, int(time.time() // 30))
    ok_en = client.post("/api/auth/2fa/enable", json={"code": valid_code})
    assert ok_en.status_code == 200
    assert ok_en.get_json()["user"]["totp_enabled"] is True

    # Logout & attempt login without 2FA code -> requires_2fa
    client.post("/api/auth/logout")
    need_2fa = client.post(
        "/api/auth/login", json={"username": "totpuser", "password": "strongpassword123"}
    )
    assert need_2fa.status_code == 401
    assert need_2fa.get_json()["requires_2fa"] is True

    # Login with valid 2FA code succeeds
    valid_code2 = _totp_at(secret, int(time.time() // 30))
    ok_login = client.post(
        "/api/auth/login",
        json={"username": "totpuser", "password": "strongpassword123", "totp_code": valid_code2},
    )
    assert ok_login.status_code == 200

    # Disable 2FA
    dis = client.post(
        "/api/auth/2fa/disable",
        json={"password": "strongpassword123", "code": valid_code2},
    )
    assert dis.status_code == 200
    assert dis.get_json()["user"]["totp_enabled"] is False


def test_csp_header_and_csrf_protection(app, client):
    page = client.get("/")
    assert page.status_code == 200
    assert "Content-Security-Policy" in page.headers
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]

    match = re.search(rb'<meta name="csrf-token" content="([^"]+)"', page.data)
    assert match is not None
    csrf_token = match.group(1).decode("ascii")

    # Temporarily enable CSRF enforcement
    app.config["CSRF_ENABLED"] = True
    try:
        # Missing token -> 403
        blocked = client.post("/api/auth/logout")
        assert blocked.status_code == 403

        # Valid X-CSRF-Token -> 200
        allowed = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
        assert allowed.status_code == 200
    finally:
        app.config["CSRF_ENABLED"] = False
