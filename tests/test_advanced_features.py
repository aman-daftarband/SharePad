import time
from app.security.totp import _totp_at
from tests.conftest import make_encrypted_payload


def test_2fa_backup_codes_one_time_use(client):
    client.post(
        "/api/auth/register",
        json={"username": "backupuser", "email": "backup@example.com", "password": "strongpassword123"},
    )
    setup = client.post("/api/auth/2fa/setup")
    secret = setup.get_json()["secret"]
    code = _totp_at(secret, int(time.time() // 30))

    en = client.post("/api/auth/2fa/enable", json={"code": code})
    assert en.status_code == 200
    backup_codes = en.get_json()["backup_codes"]
    assert len(backup_codes) == 8

    client.post("/api/auth/logout")

    # First login with backup code succeeds
    ok = client.post(
        "/api/auth/login",
        json={"username": "backupuser", "password": "strongpassword123", "totp_code": backup_codes[0]},
    )
    assert ok.status_code == 200

    # Same backup code cannot be reused
    client.post("/api/auth/logout")
    reused = client.post(
        "/api/auth/login",
        json={"username": "backupuser", "password": "strongpassword123", "totp_code": backup_codes[0]},
    )
    assert reused.status_code == 401


def test_encrypted_tags_argon2id_and_attachments(client):
    client.post(
        "/api/auth/register",
        json={"username": "attuser", "email": "att@example.com", "password": "strongpassword123"},
    )
    payload = make_encrypted_payload()
    tags = make_encrypted_payload(b"work,python")
    payload["tags_ciphertext"] = tags["ciphertext"]
    payload["tags_iv"] = tags["iv"]
    payload["kdf_algo"] = "argon2id"
    payload["kdf_iterations"] = 3
    payload["has_password"] = True

    res = client.post("/api/pads", json=payload)
    assert res.status_code == 201
    pad = res.get_json()["pad"]
    pad_id = pad["pad_id"]
    assert pad["kdf_algo"] == "argon2id"
    assert pad["tags_ciphertext"] == tags["ciphertext"]

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    assert dash.get_json()["recent"][0]["tags_ciphertext"] == tags["ciphertext"]

    # Upload encrypted attachment
    att_blob = make_encrypted_payload(b"encrypted-png-bytes")
    fname = make_encrypted_payload(b"secret.png")
    up = client.post(
        f"/api/pads/{pad_id}/attachments",
        json={
            "ciphertext": att_blob["ciphertext"],
            "iv": att_blob["iv"],
            "filename_ciphertext": fname["ciphertext"],
            "filename_iv": fname["iv"],
            "mime_type": "image/png",
            "size_bytes": 1234,
        },
    )
    assert up.status_code == 201
    att_id = up.get_json()["attachment"]["attachment_id"]

    lst = client.get(f"/api/pads/{pad_id}/attachments")
    assert lst.status_code == 200
    assert len(lst.get_json()["attachments"]) == 1

    dele = client.delete(f"/api/pads/{pad_id}/attachments/{att_id}")
    assert dele.status_code == 200
    assert len(client.get(f"/api/pads/{pad_id}/attachments").get_json()["attachments"]) == 0


def test_ecdh_account_to_account_sharing(client):
    # Alice registers and saves ECDH keys
    client.post(
        "/api/auth/register",
        json={"username": "alice_ecdh", "email": "alice_ecdh@example.com", "password": "strongpassword123"},
    )
    client.put(
        "/api/auth/keys",
        json={
            "ecdh_public_key": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
            "ecdh_private_key_enc": "enc_priv_alice",
            "ecdh_private_iv": "iv_alice",
            "ecdh_salt": "salt_alice",
        },
    )
    res = client.post("/api/pads", json=make_encrypted_payload())
    pad_id = res.get_json()["pad"]["pad_id"]
    client.post("/api/auth/logout")

    # Bob registers and saves ECDH keys
    client.post(
        "/api/auth/register",
        json={"username": "bob_ecdh", "email": "bob_ecdh@example.com", "password": "strongpassword123"},
    )
    client.put(
        "/api/auth/keys",
        json={
            "ecdh_public_key": '{"kty":"EC","crv":"P-256","x":"bobx","y":"boby"}',
            "ecdh_private_key_enc": "enc_priv_bob",
            "ecdh_private_iv": "iv_bob",
            "ecdh_salt": "salt_bob",
        },
    )
    client.post("/api/auth/logout")

    # Alice logs back in, fetches Bob's public key, and shares pad
    client.post("/api/auth/login", json={"username": "alice_ecdh", "password": "strongpassword123"})
    pk = client.get("/api/auth/public-key/bob_ecdh")
    assert pk.status_code == 200
    assert "bobx" in pk.get_json()["ecdh_public_key"]

    sh = client.post(
        f"/api/pads/{pad_id}/share-user",
        json={
            "username": "bob_ecdh",
            "permission": "edit",
            "wrapped_key_ciphertext": "wrapped_ct",
            "wrapped_key_iv": "wrapped_iv",
            "sender_public_key": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
        },
    )
    assert sh.status_code == 201
    client.post("/api/auth/logout")

    # Bob logs in, sees pad in shared_with_me, fetches wrapped key, and reads pad
    client.post("/api/auth/login", json={"username": "bob_ecdh", "password": "strongpassword123"})
    dash = client.get("/api/dashboard").get_json()
    assert len(dash["shared_with_me"]) == 1
    assert dash["shared_with_me"][0]["pad_id"] == pad_id

    wk = client.get(f"/api/pads/{pad_id}/wrapped-key")
    assert wk.status_code == 200
    assert wk.get_json()["user_share"]["wrapped_key_ciphertext"] == "wrapped_ct"

    pad_get = client.get(f"/api/pads/{pad_id}")
    assert pad_get.status_code == 200
    assert pad_get.get_json()["role"] == "edit"


def test_pwa_service_worker_and_manifest(client):
    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert b"CACHE_NAME" in sw.data

    manifest = client.get("/static/manifest.json")
    assert manifest.status_code == 200
    assert b"SharePad" in manifest.data
