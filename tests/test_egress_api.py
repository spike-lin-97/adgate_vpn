from fastapi.testclient import TestClient
from adgate.app import create_app
from adgate.web import routes


def test_egress_permissions(tmp_path, monkeypatch):
    app = create_app(tmp_path, admin_password="test-pass-1")
    client = TestClient(app)
    assert client.get("/api/egress").status_code == 401
    assert client.put("/api/egress", json={"interface":"wan0"}).status_code == 401
    token = app.state.store.create_token("admin")
    headers = {"Authorization": "Bearer " + token}
    monkeypatch.setattr(routes, "_egress_command", lambda body: body)
    assert client.put("/api/egress", headers=headers, json={"interface":"wan0"}).json() == {"interface":"wan0"}
    assert client.put("/api/egress", headers=headers, json={"interface":"a"*16}).status_code == 400
