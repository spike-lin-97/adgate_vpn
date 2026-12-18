from ipaddress import IPv4Network

from adgate.route_analysis import analyze, parse


def test_parse_and_collapse():
    assert parse("10.80.0.0/24\n10.80.0.0/25") == [IPv4Network("10.80.0.0/24")]
    assert parse("10.80.0.0/24\n10.80.2.0/24\n# comment\n") == [
        IPv4Network("10.80.0.0/24"),
        IPv4Network("10.80.2.0/24"),
    ]


def test_analyze_reports_pool_and_priority():
    cfg = {
        "routes": "",
        "local_bypass_routes": "10.80.8.0/24",
        "source_local": "10.80.9.0/24",
        "source_targets": "10.80.8.0/24",
        "network": "10.77.0.0/24",
        "source_routes_enabled": True,
    }
    result = analyze(cfg)
    kinds = {item["kind"] for item in result["findings"]}
    assert "priority" in kinds
    assert result["counts"] == {"routes": 0, "bypass": 1, "source_local": 1, "source_targets": 1}


def test_analyze_reports_pool_overlap():
    result = analyze({
        "routes": "",
        "local_bypass_routes": "",
        "source_local": "10.80.9.0/24",
        "source_targets": "10.77.0.0/25",
        "network": "10.77.0.0/24",
        "source_routes_enabled": True,
    })
    assert any(item["kind"] == "pool" and item["level"] == "error" for item in result["findings"])


def test_clean_config_has_no_findings():
    result = analyze({
        "routes": "10.80.0.0/20",
        "local_bypass_routes": "10.80.16.0/24",
        "source_local": "10.80.9.0/24",
        "source_targets": "10.80.110.0/24",
        "network": "10.77.0.0/24",
        "source_routes_enabled": True,
    })
    assert result["findings"] == []


def test_analyze_explains_effective_mode_and_dormant_fields():
    result = analyze({
        "routing_mode": "overseas",
        "routes": "10.80.0.0/20",
        "local_bypass_routes": "203.0.113.10/32",
        "source_local": "",
        "source_targets": "",
        "network": "10.77.0.0/24",
        "source_routes_enabled": False,
    })
    assert result["strategy"]["mode"] == "overseas"
    assert result["active_counts"] == {"routes": 0, "bypass": 1}
    assert any(item["kind"] == "inactive" for item in result["findings"])
