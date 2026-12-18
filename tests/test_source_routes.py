import pytest
from adgate.source_routes import conditional, common_routes
from adgate.store import DEFAULTS
from adgate.validate import clean_vpn, SettingsError
from adgate.vpn_runtime import match_route


def policy(**patch):
    data = dict(source_routes_enabled=True, source_local="10.80.9.0/24\n198.51.100.7",
                source_targets="10.80.8.0/24")
    return clean_vpn({**data, **patch}, DEFAULTS["vpn"])


@pytest.mark.parametrize("source,expected", [("10.80.9.91",False),("198.51.100.7",False),("203.0.113.1",True)])
def test_source_override(source, expected):
    cfg = policy()
    base = ['push "redirect-gateway def1"', 'push "route 10.80.0.0 255.255.240.0 net_gateway"',
            'push "route 10.80.8.44 255.255.255.255 net_gateway"']
    config = "\n".join(common_routes(base,cfg) + conditional(cfg,source))
    assert match_route(config,"10.80.8.44")["vpn"] is expected
    assert not match_route(config,"10.80.7.44")["vpn"]
    assert match_route(config,"1.1.1.1")["vpn"]
    cfg["source_routes_enabled"] = False
    assert common_routes(base,cfg) == base
    assert conditional(cfg,"") == []


@pytest.mark.parametrize("value",["", "10.80.8.5/24", "10.77.0.2", "0.0.0.0/0", "1.1.1.1", "::1"])
def test_bad_targets(value):
    with pytest.raises(SettingsError):
        policy(source_targets=value)
