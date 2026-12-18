import os

from fastapi.testclient import TestClient

from adgate.app import create_app


def _app(tmp_path, password="test-pass-1"):
    os.environ.pop("ADGATE_ADMIN_PASSWORD", None)
    app = create_app(tmp_path, admin_password=password)
    proxy = app.state.store.section("proxy")
    proxy["socks_enabled"] = False
    proxy["http_enabled"] = False
    app.state.store.save_section("proxy", proxy)
    return app


def test_login_portal_and_secret_update(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "AdGate" in page.text
        assert client.post("/api/login", json={"username": "admin", "password": "nope"}).status_code == 401
        token = client.post("/api/login", json={"username": "admin", "password": "test-pass-1"}).json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        saved = client.put(
            "/api/settings/frp",
            headers=headers,
            json={"server_addr": "203.0.113.10", "token": "frps-token", "enabled": False},
        )
        assert saved.status_code == 200
        assert saved.json()["settings"]["frp"]["token"] == ""
        assert saved.json()["settings"]["frp"]["token_set"] is True
        kept = client.put("/api/settings/frp", headers=headers, json={"token": ""})
        assert kept.status_code == 200
        assert app.state.store.section("frp")["token"] == "frps-token"
        blocked = client.put(
            "/api/settings/frp",
            headers=headers,
            json={"enabled": True, "server_addr": "", "token": ""},
        )
        assert blocked.status_code == 400
        assert app.state.store.section("frp")["enabled"] is False

        access = client.put(
            "/api/settings/access",
            headers=headers,
            json={
                "user_enabled": True,
                "user_mode": "blacklist",
                "users": "disabled.user",
                "target_enabled": True,
                "target_mode": "blacklist",
                "targets": "10.0.0.0/8",
            },
        )
        assert access.status_code == 200
        assert access.json()["settings"]["access"]["user_enabled"] is True

        assert client.get("/api/public/info").status_code == 404
        assert client.get("/download/adgate.ovpn").status_code == 404
        assert client.get("/download/adgate.ovpn", headers=headers).status_code == 200
        assert client.put("/api/settings/portal", headers=headers, json={"enabled": True}).status_code == 200
        info = client.get("/api/public/info")
        assert info.status_code == 200
        assert info.json()["endpoints"]["direct"] == []
        download = client.get("/download/adgate-client.py")
        assert download.status_code == 200
        assert "AD 密码" in download.text
        vpn_download = client.get("/download/adgate.ovpn")
        assert vpn_download.status_code == 200
        assert "auth-user-pass" in vpn_download.text
        assert "remote testserver 1194" in vpn_download.text
        closed = client.put("/api/settings/portal", headers=headers, json={"enabled": False})
        assert closed.status_code == 200
        assert client.get("/api/public/info").status_code == 404
        assert client.get("/download/adgate-client.py").status_code == 404
        assert client.get("/download/adgate-client.py", headers=headers).status_code == 200

        created = client.post("/api/local-users", headers=headers, json={"username": "lab", "password": "lab-pass-1"})
        assert created.status_code == 200
        assert created.json()["users"][0]["username"] == "lab"
        assert "lab-pass-1" not in created.text


def test_first_boot_generates_unique_private_credentials(tmp_path, monkeypatch):
    monkeypatch.delenv("ADGATE_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("ADGATE_ADMIN_USER", raising=False)
    app = create_app(tmp_path)
    password = app.state.initial_admin_password
    secret = tmp_path / "initial_admin_password.txt"
    assert len(password) >= 24 and app.state.store.verify_admin("admin", password)
    assert secret.stat().st_mode & 0o777 == 0o600
    assert secret.read_text() == f"username=admin\npassword={password}\n"
    assert create_app(tmp_path / "other").state.initial_admin_password != password
    secret.unlink()
    again = create_app(tmp_path)
    assert again.state.initial_admin_password is None and not secret.exists()
    assert again.state.store.verify_admin("admin", password)


def test_explicit_password_does_not_create_plaintext_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ADGATE_ADMIN_PASSWORD", "test-fixture-only")
    app = create_app(tmp_path)
    assert app.state.store.verify_admin("admin", "test-fixture-only")
    assert not (tmp_path / "initial_admin_password.txt").exists()
