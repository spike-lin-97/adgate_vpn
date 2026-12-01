from __future__ import annotations

import ipaddress

from adgate.store import Store


def username_keys(username: str) -> set[str]:
    value = username.strip().lower()
    keys = {value}
    if "\\" in value:
        keys.add(value.rsplit("\\", 1)[1])
    if "@" in value:
        keys.add(value.split("@", 1)[0])
    return {item for item in keys if item}


def rule_lines(value: str) -> list[str]:
    return [line.strip().lower() for line in value.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def split_target_rule(rule: str) -> tuple[str, int | None]:
    if rule.startswith("[") and "]:" in rule:
        host, port = rule[1:].rsplit("]:", 1)
        return host, int(port) if port.isdigit() else None
    if rule.count(":") == 1:
        host, port = rule.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return rule, None


def target_matches(rule: str, host: str, port: int) -> bool:
    rule_host, rule_port = split_target_rule(rule)
    if rule_port is not None and rule_port != port:
        return False
    clean_host = host.strip().lower().rstrip(".")
    clean_rule = rule_host.strip().lower().rstrip(".")
    try:
        network = ipaddress.ip_network(clean_rule, strict=False)
        return ipaddress.ip_address(clean_host) in network
    except ValueError:
        pass
    if clean_rule.startswith("*."):
        suffix = clean_rule[1:]
        return clean_host.endswith(suffix) and clean_host != suffix[1:]
    if clean_rule.startswith("."):
        return clean_host == clean_rule[1:] or clean_host.endswith(clean_rule)
    return clean_host == clean_rule


class AccessPolicy:
    def __init__(self, store: Store):
        self.store = store

    def user_allowed(self, username: str) -> bool:
        cfg = self.store.section("access")
        if not cfg["user_enabled"]:
            return True
        listed = bool(username_keys(username) & set(rule_lines(cfg["users"])))
        return listed if cfg["user_mode"] == "whitelist" else not listed

    def target_allowed(self, _username: str, host: str, port: int) -> bool:
        cfg = self.store.section("access")
        if not cfg["target_enabled"]:
            return True
        listed = any(target_matches(rule, host, port) for rule in rule_lines(cfg["targets"]))
        return listed if cfg["target_mode"] == "whitelist" else not listed

    def vpn_networks(self) -> list[str]:
        cfg = self.store.section("access")
        if not cfg["target_enabled"]:
            return []
        networks = []
        for rule in rule_lines(cfg["targets"]):
            host, port = split_target_rule(rule)
            if port is not None:
                continue
            try:
                network = ipaddress.ip_network(host, strict=False)
            except ValueError:
                continue
            if network.version == 4:
                networks.append(str(network))
        return networks
