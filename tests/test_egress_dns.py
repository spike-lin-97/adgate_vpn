from scripts import egress


def test_dns_servers_reads_ipv4_from_networkmanager(monkeypatch):
    def fake_run(*args):
        assert args == ("nmcli", "-m", "multiline", "-g", "IP4.DNS", "device", "show", "wan0")
        return "IP4.DNS[1]:10.80.110.1\nIP4.DNS[2]:10.80.110.1\nIP4.DNS[3]:2001:db8::53\nIP4.DNS[4]:invalid\n"

    monkeypatch.setattr(egress, "run", fake_run)
    assert egress.dns_servers("wan0") == ["10.80.110.1"]


def test_exported_dns_is_link_specific_and_expires(tmp_path, monkeypatch):
    import os
    monkeypatch.setenv("ADGATE_DNS_DIR", str(tmp_path))
    path = tmp_path / "dns.json"
    assert egress.dns_servers("wan0") == []
    path.write_text('{"wan0":["192.0.2.53","192.0.2.54"],"lan0":["198.51.100.9"]}')
    assert egress.dns_servers("wan0") == ["192.0.2.53", "192.0.2.54"]
    assert egress.dns_servers("other") == []
    os.utime(path, (1, 1))
    assert egress.dns_servers("wan0") == []
