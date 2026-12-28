from tests.conftest import make_encrypted_payload


def test_owner_permissions_sharing_and_revocation(app, client):
    # Register owner
    client.post(
        "/api/auth/register",
        json={"username": "owner1", "email": "owner1@example.com", "password": "password123"},
    )
    res = client.post("/api/pads", json=make_encrypted_payload())
    assert res.status_code == 201
    pad_id = res.get_json()["pad"]["pad_id"]

    # Favorite & dashboard
    fav = client.post(f"/api/pads/{pad_id}/favorite")
    assert fav.status_code == 201
    assert fav.get_json()["is_favorite"] is True

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    assert len(dash.get_json()["recent"]) == 1
    assert len(dash.get_json()["favorites"]) == 1

    # Create read-only share link
    share_res = client.post(f"/api/pads/{pad_id}/share", json={"permission": "read"})
    assert share_res.status_code == 201
    share = share_res.get_json()["share"]
    share_token = share["share_token"]
    share_id = share["id"]

    # Logout to act as anonymous guest
    client.post("/api/auth/logout")

    # Direct access without share token is denied for owned pad
    assert client.get(f"/api/pads/{pad_id}").status_code == 403

    # Read with share token succeeds
    guest_read = client.get(f"/api/pads/{pad_id}?share={share_token}")
    assert guest_read.status_code == 200
    assert guest_read.get_json()["role"] == "read"

    # Write with read-only share token is denied
    guest_write = client.put(f"/api/pads/{pad_id}?share={share_token}", json=make_encrypted_payload())
    assert guest_write.status_code == 403

    # Owner logs back in and revokes share link
    client.post("/api/auth/login", json={"username": "owner1", "password": "password123"})
    rev = client.delete(f"/api/pads/{pad_id}/share/{share_id}")
    assert rev.status_code == 200

    # Guest access with revoked token is now denied
    client.post("/api/auth/logout")
    assert client.get(f"/api/pads/{pad_id}?share={share_token}").status_code == 403


def test_socketio_collaboration(app, client, socketio_client):
    res = client.post("/api/pads", json=make_encrypted_payload())
    pad_id = res.get_json()["pad"]["pad_id"]

    socketio_client.emit("join_pad", {"pad_id": pad_id})
    received = socketio_client.get_received()
    assert any(evt["name"] == "presence_update" for evt in received)

    # Emit encrypted update
    upd = make_encrypted_payload(b"realtime-ciphertext")
    upd["pad_id"] = pad_id
    upd["version"] = 2
    socketio_client.emit("pad_update", upd)
    # No error emitted
    errors = [e for e in socketio_client.get_received() if e["name"] == "pad_error"]
    assert errors == []


def test_crdt_encrypted_sync_and_permissions(app, client):
    from app.extensions import socketio

    res = client.post("/api/pads", json=make_encrypted_payload())
    pad_id = res.get_json()["pad"]["pad_id"]

    # Create a read-only share token
    share_res = client.post(f"/api/pads/{pad_id}/share", json={"permission": "read"})
    read_token = share_res.get_json()["share"]["share_token"]

    c1 = socketio.test_client(app)
    c2 = socketio.test_client(app)

    c1.emit("join_pad", {"pad_id": pad_id})
    c2.emit("join_pad", {"pad_id": pad_id})
    c1.get_received()
    c2.get_received()

    # c1 emits encrypted CRDT delta
    delta = make_encrypted_payload(b"yjs-encrypted-delta")
    c1.emit("crdt_update", {"pad_id": pad_id, "ciphertext": delta["ciphertext"], "iv": delta["iv"]})

    # c2 receives crdt_remote_update, c1 does not
    c1_events = c1.get_received()
    c2_events = c2.get_received()
    assert not any(e["name"] == "crdt_remote_update" for e in c1_events)
    remote = [e for e in c2_events if e["name"] == "crdt_remote_update"]
    assert len(remote) == 1
    assert remote[0]["args"][0]["ciphertext"] == delta["ciphertext"]
    assert remote[0]["args"][0]["iv"] == delta["iv"]

    # Invalid IV is rejected
    c1.emit("crdt_update", {"pad_id": pad_id, "ciphertext": delta["ciphertext"], "iv": "short"})
    assert any(e["name"] == "pad_error" for e in c1.get_received())

    # Read-only collaborator cannot emit crdt_update
    c3 = socketio.test_client(app)
    c3.emit("join_pad", {"pad_id": pad_id, "share_token": read_token})
    c3.get_received()
    c3.emit(
        "crdt_update",
        {
            "pad_id": pad_id,
            "share_token": read_token,
            "ciphertext": delta["ciphertext"],
            "iv": delta["iv"],
        },
    )
    assert any(e["name"] == "pad_error" for e in c3.get_received())
