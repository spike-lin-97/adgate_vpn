"""Per-connection IPv4 routes, based on the peer observed by OpenVPN."""
from ipaddress import IPv4Address, IPv4Network, collapse_addresses


def networks(text):
    return list(collapse_addresses(IPv4Network(line.strip()) for line in text.splitlines()
                                   if line.strip() and not line.strip().startswith("#")))


def push(net, via_vpn):
    gateway = "" if via_vpn else " net_gateway"
    return f'push "route {net.network_address} {net.netmask}{gateway}"'


def conditional(cfg, source):
    if not cfg.get("source_routes_enabled"):
        return []
    peer = IPv4Address(source)
    via_vpn = not any(peer in network for network in networks(cfg["source_local"]))
    return [push(net, via_vpn) for net in networks(cfg["source_targets"])]


def common_routes(lines, cfg):
    """Carve out all conditional destinations so clients never get competing routes."""
    if not cfg.get("source_routes_enabled"):
        return lines
    targets = networks(cfg["source_targets"])
    result = []
    for line in lines:
        if not line.startswith('push "route '):
            result.append(line)
            continue
        fields = line.rstrip('"').split()
        remaining = [IPv4Network(fields[2] + "/" + fields[3])]
        for target in targets:
            next_routes = []
            for route in remaining:
                if not route.overlaps(target):
                    next_routes.append(route)
                elif not route.subnet_of(target):
                    next_routes.extend(route.address_exclude(target))
            remaining = next_routes
            if not remaining:
                break
        result.extend(push(route, fields[-1] != "net_gateway") for route in remaining)
    return result
