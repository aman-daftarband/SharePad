from datetime import timedelta
from app.extensions import db
from app.models.pad import Pad
from app.models.user import utcnow
from tests.conftest import make_encrypted_payload


def test_create_retrieve_update_delete_pad(client):
    payload = make_encrypted_payload()
    res = client.post("/api/pads", json=payload)
    assert res.status_code == 201
    pad_id = res.get_json()["pad"]["pad_id"]

    # Server stores ciphertext, not plaintext, and returns it intact
    get_res = client.get(f"/api/pads/{pad_id}")
    assert get_res.status_code == 200
    data = get_res.get_json()["pad"]
    assert data["ciphertext"] == payload["ciphertext"]
    assert data["iv"] == payload["iv"]
    assert data["version"] == 1

    # Update with fresh IV
    payload2 = make_encrypted_payload(b"updated-encrypted-blob")
    assert payload2["iv"] != payload["iv"]
    payload2["expected_version"] = 1
    payload2["save_version"] = True
    upd = client.put(f"/api/pads/{pad_id}", json=payload2)
    assert upd.status_code == 200
    assert upd.get_json()["pad"]["version"] == 2

    # Stale version causes 409 conflict
    payload3 = make_encrypted_payload()
    payload3["expected_version"] = 1
    conflict = client.put(f"/api/pads/{pad_id}", json=payload3)
    assert conflict.status_code == 409

    # Version history has 2 encrypted revisions
    vers = client.get(f"/api/pads/{pad_id}/versions")
    assert vers.status_code == 200
    assert len(vers.get_json()["versions"]) == 2

    # Duplicate pad
    dup = client.post(f"/api/pads/{pad_id}/duplicate")
    assert dup.status_code == 201
    assert dup.get_json()["pad"]["pad_id"] != pad_id

    # Delete pad
    dele = client.delete(f"/api/pads/{pad_id}")
    assert dele.status_code == 200
    assert client.get(f"/api/pads/{pad_id}").status_code == 404


def test_reject_invalid_crypto_metadata(client):
    # Invalid IV length (must be 12 bytes)
    bad = make_encrypted_payload()
    bad["iv"] = "YWJj"  # 3 bytes
    res = client.post("/api/pads", json=bad)
    assert res.status_code == 400

    # Too-short ciphertext (must include >= 16-byte GCM tag)
    bad2 = make_encrypted_payload()
    bad2["ciphertext"] = "YWJj"
    res2 = client.post("/api/pads", json=bad2)
    assert res2.status_code == 400


def test_expired_pad_and_self_destruct(app, client):
    payload = make_encrypted_payload()
    res = client.post("/api/pads", json=payload)
    pad_id = res.get_json()["pad"]["pad_id"]

    with app.app_context():
        pad = Pad.query.filter_by(pad_id=pad_id).first()
        pad.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()

    exp = client.get(f"/api/pads/{pad_id}")
    assert exp.status_code == 410

    # Self-destruct pad: deleted after first read
    sd_payload = make_encrypted_payload()
    sd_payload["self_destruct"] = True
    sd_res = client.post("/api/pads", json=sd_payload)
    sd_id = sd_res.get_json()["pad"]["pad_id"]

    first_read = client.get(f"/api/pads/{sd_id}")
    assert first_read.status_code == 200
    assert first_read.get_json()["self_destructed"] is True

    second_read = client.get(f"/api/pads/{sd_id}")
    assert second_read.status_code == 404
