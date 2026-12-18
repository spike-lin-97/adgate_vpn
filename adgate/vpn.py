from __future__ import annotations

import ipaddress
import hashlib
from adgate.source_routes import common_routes
import grp
import tempfile
from adgate.vpn_runtime import runtime_status
import os
import pwd
import shutil
import subprocess
from pathlib import Path

from adgate.store import Store
from adgate.access import AccessPolicy


def _run(*args: str) -> None:
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def _network_parts(value: str) -> tuple[str, str]:
    network = ipaddress.ip_network(value, strict=True)
    return str(network.network_address), str(network.netmask)


def aggregate_routes(values: str, minimum_prefix: int) -> list[ipaddress.IPv4Network]:
    """Round small allocations up to a practical client route size and merge them."""
    networks = []
    for value in values.splitlines():
        route = ipaddress.ip_network(value.strip(), strict=True)
        if route.version != 4:
            continue
        if route.prefixlen > minimum_prefix:
            route = route.supernet(new_prefix=minimum_prefix)
        networks.append(route)
    return list(ipaddress.collapse_addresses(networks))


class VpnManager:
    def __init__(self, store: Store, data_dir: Path):
        self.store = store
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "openvpn"
        self.config_path = self.path / "server.conf"
        self.status_path = self.path / "status.log"
        self.pid_path = self.path / "openvpn.pid"
        self.log_path = self.path / "openvpn.log"
        self.last_error = ""

    def apply(self) -> None:
        self.last_error = ""
        try:
            self.path.mkdir(parents=True, exist_ok=True)
            os.chmod(self.path, 0o700)
            self._ensure_pki()
            self._write_scripts()
            self._write_access_rules()
            config = self.render_server()
            if os.getenv("ADGATE_MANAGED_VPN") and not self.store.section("vpn")["enabled"]:
                config = "# adgate-disabled\n" + config
            with tempfile.NamedTemporaryFile(mode="w", dir=self.path, delete=False) as tmp:
                tmp.write(config)
            os.replace(tmp.name, self.config_path)
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "stderr", b"")
            if isinstance(detail, bytes):
                detail = detail.decode("utf-8", "replace").strip()
            self.last_error = str(detail or exc)

    def _ensure_pki(self) -> None:
        ca_key = self.path / "ca.key"
        ca_cert = self.path / "ca.crt"
        server_key = self.path / "server.key"
        server_cert = self.path / "server.crt"
        tls_key = self.path / "tls-crypt.key"
        if not ca_key.exists() or not ca_cert.exists():
            _run(
                "openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650", "-nodes",
                "-keyout", str(ca_key), "-out", str(ca_cert), "-subj", "/CN=AdGate VPN CA",
            )
        if not server_key.exists() or not server_cert.exists():
            csr = self.path / "server.csr"
            ext = self.path / "server.ext"
            _run(
                "openssl", "req", "-newkey", "rsa:3072", "-nodes", "-keyout", str(server_key),
                "-out", str(csr), "-subj", "/CN=AdGate VPN Server",
            )
            ext.write_text(
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:adgate-vpn\n",
                encoding="ascii",
            )
            _run(
                "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(server_cert), "-days", "1825", "-sha256", "-extfile", str(ext),
            )
            csr.unlink(missing_ok=True)
            ext.unlink(missing_ok=True)
        if not tls_key.exists():
            _run("openvpn", "--genkey", "secret", str(tls_key))
        for secret in (ca_key, server_key, tls_key):
            os.chmod(secret, 0o600)

    def _write_scripts(self) -> None:
        project = Path(__file__).resolve().parent.parent
        python = project / ".venv" / "bin" / "python"
        script = self.path / "auth.sh"
        script.write_text(
            "#!/bin/sh\n"
            f"cd {shlex_quote(str(project))}\n"
            f"exec {shlex_quote(str(python))} -m adgate.openvpn_auth "
            f"--data-dir {shlex_quote(str(self.data_dir))} \"$1\"\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o700)
        event_script = self.path / "event.sh"
        event_script.write_text(
            "#!/bin/sh\n"
            f"cd {shlex_quote(str(project))}\n"
            f"exec {shlex_quote(str(python))} -m adgate.openvpn_event "
            f"--data-dir {shlex_quote(str(self.data_dir))} \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(event_script, 0o700)

    def _write_access_rules(self) -> None:
        cfg = self.store.section("access")
        rules = self.path / "access.rules"
        lines = [f"enabled={'1' if cfg['target_enabled'] else '0'}", f"mode={cfg['target_mode']}"]
        lines.extend(f"network={network}" for network in AccessPolicy(self.store).vpn_networks())
        rules.write_text("\n".join(lines) + "\n", encoding="ascii")
        os.chmod(rules, 0o600)

    def render_server(self) -> str:
        cfg = self.store.section("vpn")
        network, netmask = _network_parts(cfg["network"])
        owner = pwd.getpwuid(self.data_dir.stat().st_uid)
        group = grp.getgrgid(owner.pw_gid)
        lines = [
            f"port {int(cfg['port'])}",
            "proto tcp-server" if cfg["protocol"] == "tcp" else "proto udp",
            "dev tun",
            "topology subnet",
            f"server {network} {netmask}",
            f"ca {self.path / 'ca.crt'}",
            f"cert {self.path / 'server.crt'}",
            f"key {self.path / 'server.key'}",
            "dh none",
            f"tls-crypt {self.path / 'tls-crypt.key'}",
            "verify-client-cert none",
            "username-as-common-name",
            f'auth-user-pass-verify "{self.path / "auth.sh"}" via-file',
            f'client-connect "{self.path / "event.sh"} connect"',
            f'client-disconnect "{self.path / "event.sh"} disconnect"',
            "script-security 3",
            "tls-version-min 1.2",
            "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
            "keepalive 10 60",
            "tun-mtu 1400",
            "mssfix 1360",
            "replay-window 2048 30",
            "persist-key",
            "persist-tun",
            "duplicate-cn",
            f"user {owner.pw_name}",
            f"group {group.gr_name}",
            f"status {self.status_path} 2",
            "status-version 2",
            f"writepid {self.pid_path}",
            f"log-append {self.log_path}",
            "verb 3",
        ]
        mode = cfg.get("routing_mode") or ("full" if cfg.get("full_tunnel") else "company")
        if mode in {"full", "overseas"}:
            lines.append('push "redirect-gateway def1 bypass-dhcp"')
        if mode == "company":
            for value in str(cfg.get("routes") or "").splitlines():
                route = ipaddress.ip_network(value.strip(), strict=True)
                lines.append(f'push "route {route.network_address} {route.netmask}"')
        elif mode == "overseas":
            prefix = int(cfg.get("domestic_route_prefix", 16))
            for route in aggregate_routes(str(cfg.get("domestic_routes") or ""), prefix):
                lines.append(f'push "route {route.network_address} {route.netmask} net_gateway"')
            # These specific routes are appended after the broad domestic routes so
            # an administrator can force an individual overseas IP/network local.
            for value in str(cfg.get("local_bypass_routes") or "").splitlines():
                value = value.strip()
                if not value or value.startswith("#"):
                    continue
                route = ipaddress.ip_network(value, strict=True)
                lines.append(f'push "route {route.network_address} {route.netmask} net_gateway"')
        if cfg.get("smart_dns", True):
            dns_gateway = ipaddress.ip_network(cfg["network"], strict=True).network_address + 1
            lines.append(f'push "dhcp-option DNS {dns_gateway}"')
        elif cfg.get("dns"):
            try:
                dns_ip = ipaddress.ip_address(str(cfg["dns"]))
            except ValueError:
                dns_ip = None
            if dns_ip is not None and dns_ip.version == 4:
                # The DNS server is reached through the VPN, not the client's
                # local gateway. Without this host route Windows may report
                # ERR_NAME_NOT_RESOLVED even though the tunnel is connected.
                lines.append(f'push "route {dns_ip} 255.255.255.255"')
            lines.append(f'push "dhcp-option DNS {cfg["dns"]}"')
        if cfg.get("source_routes_enabled"):
            lines = common_routes(lines, cfg)
            # Trigger a managed reload even when the common routes are identical.
            policy = cfg["source_local"] + "|" + cfg["source_targets"]
            lines.append("# source-policy " + hashlib.sha256(policy.encode()).hexdigest())
        return "\n".join(lines) + "\n"

    def client_profile(self, host: str, port: int | None = None) -> str:
        cfg = self.store.section("vpn")
        proto = "tcp-client" if cfg["protocol"] == "tcp" else "udp"
        ca = (self.path / "ca.crt").read_text(encoding="ascii").strip()
        tls = (self.path / "tls-crypt.key").read_text(encoding="ascii").strip()
        return (
            "client\n"
            "dev tun\n"
            f"proto {proto}\n"
            f"remote {host} {int(port or cfg['port'])}\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "persist-key\n"
            "persist-tun\n"
            "remote-cert-tls server\n"
            "auth-user-pass\n"
            "setenv CLIENT_CERT 0\n"
            "tun-mtu 1400\n"
            "mssfix 1360\n"
            "replay-window 2048 30\n"
            "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"
            "verb 3\n"
            "<ca>\n" + ca + "\n</ca>\n"
            "<tls-crypt>\n" + tls + "\n</tls-crypt>\n"
        )

    def status(self) -> dict:
        cfg = self.store.section("vpn")
        runtime = runtime_status(self.path)
        pid = self._pid() if runtime.get("applied", True) and not runtime.get("disabled") else None
        effective_routes = aggregate_routes(
            str(cfg.get("domestic_routes") or ""), int(cfg.get("domestic_route_prefix", 16))
        )
        return {
            "enabled": bool(cfg["enabled"]),
            **runtime,
            "running": pid is not None,
            "pid": pid,
            "installed": Path("/etc/systemd/system/adgate-openvpn.service").exists(),
            "configured": self.config_path.exists(),
            "port": int(cfg["port"]),
            "protocol": cfg["protocol"],
            "network": cfg["network"],
            "domestic_effective_count": len(effective_routes),
            "clients": self._clients() if pid else [],
            "last_error": self.last_error,
            "config_path": str(self.config_path),
            "log_tail": self._log_tail(),
        }

    def _pid(self) -> int | None:
        try:
            pid = int(self.pid_path.read_text().strip())
            os.kill(pid, 0)
            return pid
        except (OSError, ValueError):
            return None

    def _clients(self) -> list[dict]:
        try:
            lines = self.status_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        clients = []
        for line in lines:
            if not line.startswith("CLIENT_LIST,"):
                continue
            parts = line.split(",")
            if len(parts) >= 8:
                clients.append({
                    "username": parts[1], "remote": parts[2], "vpn_ip": parts[3],
                    "bytes_in": int(parts[5] or 0), "bytes_out": int(parts[6] or 0), "connected": parts[7],
                })
        return clients

    def _log_tail(self) -> list[str]:
        try:
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-80:]
        except OSError:
            return []
        translations = (
            ("Initialization Sequence Completed", "服务启动完成"),
            ("Username/Password authentication succeeded", "用户名和密码认证成功"),
            ("Peer Connection Initiated", "客户端连接已建立"),
            ("Data Channel: cipher", "数据通道加密"),
            ("Inactivity timeout (--ping-restart), restarting", "客户端长时间无响应，正在重新连接"),
            ("AUTH_FAILED", "认证失败"),
            ("TLS Error", "TLS 加密连接错误"),
            ("client-instance exiting", "客户端已断开"),
            ("process exiting", "服务进程正在退出"),
            ("IP packet with unknown IP version=0 seen", "收到一个无法识别的网络包"),
        )
        output = []
        for line in lines:
            if "SENT CONTROL" in line and "PUSH_REPLY" in line:
                continue
            for source, target in translations:
                if source in line:
                    line = line.replace(source, target)
                    break
            output.append(line)
        return output[-40:]


def shlex_quote(value: str) -> str:
    import shlex

    return shlex.quote(value)
