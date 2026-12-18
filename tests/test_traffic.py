import time
from types import SimpleNamespace
from adgate.store import Store
from adgate.sessions import SessionBook
from adgate.traffic import Traffic, account, day
from adgate.app import create_app
from fastapi.testclient import TestClient


def test_live_and_closed(tmp_path):
    store = Store(tmp_path/"db")
    sessions = SessionBook(store)
    path = tmp_path/"status.log"
    traffic = Traffic(store, sessions, SimpleNamespace(status_path=path))
    ts = int(time.time())
    sid = sessions.open("alice","http","local","server")
    sessions.add(sid,"up",12)
    store.start_external_log(dict(id="vpn:alice:10.0.0.1:5", username="alice", proto="openvpn",
                                  client="10.0.0.1", target="tun", started_at=ts))
    path.write_text(f"CLIENT_LIST,alice,10.0.0.1:5,10.77.0.2,,120,45,time,{ts},alice\nEND\n")
    traffic.sample()
    traffic.sample()
    assert traffic.snapshot["rates"] == [0,0]
    assert traffic.snapshot["daily"][0]["up"] == 132
    sessions.add(sid,"down",13)
    sessions.close(sid)
    store.finish_external_log("vpn:alice:10.0.0.1:5",140,50)
    traffic.sample()
    assert traffic.snapshot["daily"][0]["down"] == 63
    assert traffic.snapshot["daily"][0]["up"] == 152
    assert not traffic.snapshot["active"]
    assert Store(tmp_path/"db")._conn.execute("SELECT sum(up) FROM traffic_daily").fetchone()[0]==152


def test_cross_day(tmp_path):
    store = Store(tmp_path/"db")
    db = store._conn
    midnight = 86400*20000-8*3600
    account(db,"session","test",100,300,midnight-1)
    account(db,"session","test",110,500,midnight,final=True)
    assert [tuple(r) for r in db.execute("SELECT up,down FROM traffic_daily ORDER BY day")]==[(100,300),(10,200)]


def test_admin_only(tmp_path):
    client = TestClient(create_app(tmp_path, admin_password="test-pass-1"))
    assert client.get("/api/traffic").status_code == 401
