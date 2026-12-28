def test_register_login_logout_and_settings(client):
    res = client.post(
        "/api/auth/register",
        json={"username": "alice", "email": "alice@example.com", "password": "strongpassword123"},
    )
    assert res.status_code == 201
    assert res.get_json()["user"]["username"] == "alice"

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json()["user"]["email"] == "alice@example.com"

    upd = client.put("/api/auth/settings", json={"theme": "light"})
    assert upd.status_code == 200
    assert upd.get_json()["user"]["theme"] == "light"

    out = client.post("/api/auth/logout")
    assert out.status_code == 200
    assert client.get("/api/auth/me").get_json()["user"] is None

    bad_login = client.post(
        "/api/auth/login", json={"username": "alice", "password": "wrongpassword"}
    )
    assert bad_login.status_code == 401

    good_login = client.post(
        "/api/auth/login", json={"username": "alice", "password": "strongpassword123"}
    )
    assert good_login.status_code == 200
    assert good_login.get_json()["user"]["username"] == "alice"
