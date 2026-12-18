from adgate.endpoints import build_endpoints


def test_frp_switch_controls_public_cards_without_losing_saved_host():
    frp = dict(enabled=False, public_host="192.0.2.7", expose_socks=True,
               expose_http=True, remote_socks_port=16080, remote_http_port=18088)
    proxy = dict(socks_enabled=True, http_enabled=True, socks_port=1080, http_port=8088)
    settings = dict(frp=frp, proxy=proxy)

    for running in (False, True):
        result = build_endpoints(settings, "192.0.2.10", running)
        assert result["public"] == []
        assert [item["port"] for item in result["direct"]] == [1080, 8088]

    frp["enabled"] = True
    for running in (False, True):
        public = build_endpoints(settings, "192.0.2.10", running)["public"]
        assert [item["id"] for item in public] == ["socks-frp", "http-frp"]
        assert all(item["ready"] is running and item["host"] == "192.0.2.7" for item in public)

    frp["expose_http"] = False
    assert [item["id"] for item in build_endpoints(settings, "", True)["public"]] == ["socks-frp"]


def test_socks5h_endpoint_is_separate_and_uses_socks5_authentication():
    settings = {
        "frp": dict(enabled=False),
        "proxy": dict(
            socks_enabled=True, socks_port=1080,
            socks5h_enabled=True, socks5h_port=1081,
            http_enabled=False,
        ),
    }
    items = build_endpoints(settings, "192.0.2.10", False)["direct"]
    item = next(item for item in items if item["id"] == "socks5h")
    assert item["proxy"] == "socks5h://192.0.2.10:1081"
    assert "--upstream socks5 " in item["command"]
