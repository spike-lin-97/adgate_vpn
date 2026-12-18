from adgate.vpn_runtime import match_route, latest_push
import pytest


def test_route_match():
    config = 'push "redirect-gateway def1 bypass-dhcp"\npush "route 10.80.0.0 255.255.240.0 net_gateway"'
    assert match_route(config, "10.80.8.44") == {"vpn":False, "rule":"10.80.0.0/20"}
    assert match_route(config, "10.80.16.0")["vpn"]
    assert match_route('push "route 10.80.0.0 255.255.240.0"', "10.80.8.44")["vpn"]
    assert not match_route("", "1.1.1.1")["vpn"]
    with pytest.raises(ValueError):
        match_route(config, "::1")


def test_push_batches():
    base = "2026-12-14 10:00:00 peer SENT CONTROL [user]: 'PUSH_REPLY,"
    part = base + "route 10.80.0.0 255.255.240.0 net_gateway,push-continuation 2' (status=1)"
    end = base + "ifconfig 10.77.0.2 255.255.255.0,push-continuation 1' (status=1)"
    assert latest_push([part]) is None
    assert latest_push([part,end])["count"] == 1
    assert latest_push([part,end.replace("status=1","status=0")]) is None
    assert latest_push([part,end.replace("peer","peer2")]) is None
