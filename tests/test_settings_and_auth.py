import copy

import pytest

from adgate.auth import LdapAuthenticator, direct_identity, parse_ldap_target, sam_account
from adgate.access import AccessPolicy, target_matches
from adgate.frp import render_toml
from adgate.store import DEFAULTS, Store, mask_settings
from adgate.validate import SettingsError, clean_access, clean_frp, clean_proxy, clean_vpn
from adgate.vpn import VpnManager


def test_ldap_target_and_identity():
    assert parse_ldap_target("ldaps://dc.example.com:636") == ("dc.example.com", 636, True)
    assert parse_ldap_target("ldap://dc.example.com") == ("dc.example.com", None, False)
    assert parse_ldap_target("[2001:db8::1]:389") == ("2001:db8::1", 389, False)
    assert sam_account(r"CORP\alice") == "alice"
    assert direct_identity("alice", {"domain": "corp.example.com"}) == "alice@corp.example.com"
    assert direct_identity("alice@corp.example.com", {"domain": "other.example.com"}) == "alice@corp.example.com"
    assert direct_identity(r"CORP\alice", {"domain": "corp.example.com"}) == r"CORP\alice"
    assert direct_identity("alice", {"bind_dn": "CN=svc,DC=corp", "base_dn": "DC=corp"}) is None
    assert direct_identity("   ", {"domain": "corp.example.com"}) is None
    with pytest.raises(ValueError):
        parse_ldap_target("https://dc.example.com")


def test_frp_toml_escapes_token_and_mask():
    settings = copy.deepcopy(DEFAULTS)
    settings["frp"]["server_addr"] = "203.0.113.10"
    settings["frp"]["token"] = 'a"b\\c'
    settings["frp"]["expose_admin"] = False
    text = render_toml(settings)
    assert 'serverAddr = "203.0.113.10"' in text
    assert 'auth.token = "a\\"b\\\\c"' in text
    assert 'name = "adgate-socks"' in text
    assert "adgate-admin" not in text
    masked = render_toml(settings, mask_token=True)
    assert "********" in masked
    assert 'a\\"b' not in masked


def test_frp_can_expose_the_dedicated_socks5h_listener():
    settings = copy.deepcopy(DEFAULTS)
    settings["frp"].update(server_addr="203.0.113.10", token="secret", expose_socks5h=True)
    settings["proxy"]["socks5h_enabled"] = True
    text = render_toml(settings)
    assert 'name = "adgate-socks5h"' in text
    assert "localPort = 1081" in text
    assert "remotePort = 16081" in text


def test_empty_secret_is_kept_and_duplicate_port_rejected():
    current = dict(DEFAULTS["frp"])
    current["token"] = "keep-me"
    current["server_addr"] = "203.0.113.10"
    updated = clean_frp({"enabled": True, "token": ""}, current)
    assert updated["token"] == "keep-me"
    with pytest.raises(SettingsError):
        clean_frp({"enabled": True, "server_addr": "203.0.113.10"}, dict(DEFAULTS["frp"]))
    with pytest.raises(SettingsError):
        clean_proxy({"http_port": 1080}, dict(DEFAULTS["proxy"]))
    auto_dns = clean_proxy(
        {"socks5h_enabled": True, "socks5h_dns_upstreams": ""},
        dict(DEFAULTS["proxy"]),
    )
    assert auto_dns["socks5h_dns_upstreams"] == ""


def test_settings_round_trip_masks_secrets(tmp_path):
    store = Store(tmp_path / "adgate.db")
    frp = store.section("frp")
    frp["token"] = "frps-token"
    store.save_section("frp", frp)
    masked = mask_settings(store.all_settings())
    assert masked["frp"]["token"] == ""
    assert masked["frp"]["token_set"] is True
    assert store.section("frp")["token"] == "frps-token"
    vpn = store.section("vpn")
    vpn["domestic_routes"] = "1.0.1.0/24\n1.0.2.0/23"
    store.save_section("vpn", vpn)
    masked = mask_settings(store.all_settings())
    assert masked["vpn"]["domestic_routes"] == ""
    assert masked["vpn"]["domestic_routes_count"] == 2


def test_ldap_open_accepts_none_return_from_ldap3():
    class FakeServer:
        ssl = False

    class FakeConnection:
        closed = True

        def open(self):
            self.closed = False
            return None

        def bind(self):
            return True

    assert LdapAuthenticator()._open_and_bind(FakeConnection(), FakeServer(), {}) is True


def test_vpn_settings_and_client_profile(tmp_path):
    with pytest.raises(SettingsError):
        clean_vpn({"network": "10.77.0.1/24"}, dict(DEFAULTS["vpn"]))
    store = Store(tmp_path / "adgate.db")
    manager = VpnManager(store, tmp_path)
    manager.apply()
    profile = manager.client_profile("vpn.example.com")
    assert "remote vpn.example.com 1194" in profile
    assert "auth-user-pass" in profile
    assert "auth-nocache" not in profile
    assert "setenv CLIENT_CERT 0" in profile
    assert "<ca>" in profile
    assert "<tls-crypt>" in profile
    config = manager.config_path.read_text()
    assert "client-connect" in config
    assert "client-disconnect" in config
    assert "tun-mtu 1400" in config
    assert "replay-window 2048 30" in profile
    split = clean_vpn(
        {"full_tunnel": False, "routes": "10.80.8.0/24\n10.80.9.0/24"},
        dict(DEFAULTS["vpn"]),
    )
    store.save_section("vpn", split)
    manager.apply()
    config = manager.config_path.read_text()
    assert "redirect-gateway" not in config
    assert 'push "route 10.80.8.0 255.255.255.0"' in config
    assert 'push "route 10.80.9.0 255.255.255.0"' in config
    overseas = clean_vpn(
        {
            "routing_mode": "overseas",
            "domestic_routes": "1.0.1.0/24",
            "local_bypass_routes": "8.8.8.8/32\n203.0.113.0/24",
            "domestic_route_prefix": 16,
        },
        dict(DEFAULTS["vpn"]),
    )
    store.save_section("vpn", overseas)
    manager.apply()
    config = manager.config_path.read_text()
    assert "redirect-gateway def1" in config
    assert 'push "route 1.0.0.0 255.255.0.0 net_gateway"' in config
    assert 'push "route 8.8.8.8 255.255.255.255 net_gateway"' in config
    assert 'push "route 203.0.113.0 255.255.255.0 net_gateway"' in config
    overseas["dns"] = "10.80.9.9"
    store.save_section("vpn", overseas)
    manager.apply()
    config = manager.config_path.read_text()
    assert 'push "dhcp-option DNS 10.77.0.1"' in config
    assert 'push "route 10.80.9.9 255.255.255.255"' not in config
    with pytest.raises(SettingsError):
        clean_vpn({"domestic_route_prefix": 8}, dict(DEFAULTS["vpn"]))
    with pytest.raises(SettingsError):
        clean_vpn({"routes": "10.80.8.1/24"}, dict(DEFAULTS["vpn"]))
    with pytest.raises(SettingsError):
        clean_vpn({"local_bypass_routes": "8.8.8.8/33"}, dict(DEFAULTS["vpn"]))
    with pytest.raises(SettingsError):
        clean_vpn({"local_bypass_routes": "2001:db8::/32"}, dict(DEFAULTS["vpn"]))


def test_access_policy_defaults_and_rules(tmp_path):
    store = Store(tmp_path / "adgate.db")
    policy = AccessPolicy(store)
    assert policy.user_allowed("CORP\\alice") is True
    assert policy.target_allowed("alice", "example.com", 443) is True

    access = store.section("access")
    access.update({"user_enabled": True, "user_mode": "blacklist", "users": "alice\n# note"})
    store.save_section("access", access)
    assert policy.user_allowed("CORP\\Alice") is False
    assert policy.user_allowed("bob@example.com") is True

    access.update({"target_enabled": True, "target_mode": "whitelist", "targets": "10.0.0.0/8\n.example.com:443"})
    store.save_section("access", access)
    assert policy.target_allowed("bob", "api.example.com", 443) is True
    assert policy.target_allowed("bob", "api.example.com", 80) is False
    assert policy.target_allowed("bob", "10.2.3.4", 22) is True
    assert target_matches("*.example.org", "www.example.org", 443) is True
    assert policy.vpn_networks() == ["10.0.0.0/8"]

    with pytest.raises(SettingsError):
        clean_access({"user_enabled": True, "users": ""}, dict(DEFAULTS["access"]))


def test_external_session_log_lifecycle(tmp_path):
    store = Store(tmp_path / "adgate.db")
    row = {
        "id": "vpn:alice:203.0.113.8:50000",
        "username": "alice",
        "proto": "openvpn",
        "client": "203.0.113.8",
        "target": "10.77.0.2",
        "started_at": 100,
    }
    store.start_external_log(row)
    active = store.recent_logs(1)[0]
    assert active["status"] == "active"
    assert store.finish_external_log(row["id"], 123, 456) is True
    closed = store.recent_logs(1)[0]
    assert closed["status"] == "closed"
    assert closed["bytes_up"] == 123
    assert closed["bytes_down"] == 456
