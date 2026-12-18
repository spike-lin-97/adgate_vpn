#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
DATA_DIR="${ADGATE_DATA_DIR:-$ROOT/data}"
PYTHON="$ROOT/.venv/bin/python"
OPENVPN_BIN="$(command -v openvpn || true)"
SERVICE_USER="${ADGATE_SERVICE_USER:-${SUDO_USER:-$(stat -c '%U' "$ROOT")}}"
SERVICE_GROUP="${ADGATE_SERVICE_GROUP:-$(id -gn "$SERVICE_USER")}"
MAIN_UNIT="/etc/systemd/system/adgate.service"
VPN_UNIT="/etc/systemd/system/adgate-openvpn.service"
DOMESTIC_UNIT="/etc/systemd/system/adgate-domestic-update.service"
DOMESTIC_TIMER="/etc/systemd/system/adgate-domestic-update.timer"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 sudo sh scripts/install_service.sh" >&2
  exit 1
fi
if [ ! -x "$PYTHON" ]; then
  echo "找不到 $PYTHON，请先创建虚拟环境并安装依赖。" >&2
  exit 1
fi
if [ -z "$OPENVPN_BIN" ]; then
  echo "找不到 openvpn，请先安装 OpenVPN。" >&2
  exit 1
fi

NETWORK="$(ROOT="$ROOT" DATA_DIR="$DATA_DIR" "$PYTHON" - <<'PY'
import os
from pathlib import Path
import sys
sys.path.insert(0, os.environ["ROOT"])
from adgate.store import Store
print(Store(Path(os.environ["DATA_DIR"]) / "adgate.db").section("vpn")["network"])
PY
)"

install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$DATA_DIR"
chmod 0755 "$ROOT/scripts/openvpn-firewall.sh"

# Generate the initial database, VPN PKI and server configuration before
# systemd starts the OpenVPN dependency on a fresh installation.
ROOT="$ROOT" DATA_DIR="$DATA_DIR" "$PYTHON" - <<'PY'
import os
from pathlib import Path
import sys
sys.path.insert(0, os.environ["ROOT"])
from adgate.store import Store
from adgate.vpn import VpnManager

data = Path(os.environ["DATA_DIR"])
manager = VpnManager(Store(data / "adgate.db"), data)
manager.apply()
if manager.last_error:
    raise SystemExit(manager.last_error)
PY
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$DATA_DIR"

cat > "$VPN_UNIT" <<EOF
[Unit]
Description=AdGate OpenVPN service
After=network-online.target
Wants=network-online.target
PartOf=adgate.service

[Service]
Type=simple
WorkingDirectory=$ROOT
ExecStartPre=$ROOT/scripts/openvpn-firewall.sh up $NETWORK tun0 $DATA_DIR/openvpn/access.rules
ExecStart=$OPENVPN_BIN --config $DATA_DIR/openvpn/server.conf
ExecStopPost=$ROOT/scripts/openvpn-firewall.sh down $NETWORK tun0 $DATA_DIR/openvpn/access.rules
Restart=on-failure
RestartSec=3
EOF

cat > "$MAIN_UNIT" <<EOF
[Unit]
Description=AdGate Web, proxy, tunnel and VPN stack
Requires=adgate-openvpn.service
After=network-online.target adgate-openvpn.service
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_GROUP
WorkingDirectory=$ROOT
Environment=ADGATE_DATA_DIR=$DATA_DIR
ExecStart=$PYTHON -m adgate
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

cat > "$DOMESTIC_UNIT" <<EOF
[Unit]
Description=Update AdGate domestic IPv4 routes
After=network-online.target adgate.service

[Service]
Type=oneshot
User=root
WorkingDirectory=$ROOT
ExecStart=/bin/sh -c 'runuser -u $SERVICE_USER -- $PYTHON -m adgate.domestic --data-dir $DATA_DIR && systemctl restart adgate-openvpn.service'
EOF

cat > "$DOMESTIC_TIMER" <<EOF
[Unit]
Description=Weekly AdGate domestic IPv4 route update

[Timer]
OnCalendar=Sun 04:10
Persistent=true
RandomizedDelaySec=30m
Unit=adgate-domestic-update.service

[Install]
WantedBy=timers.target
EOF

# Remove the temporary per-user service to avoid duplicate listeners.
if [ -n "${SUDO_USER:-}" ]; then
  USER_ID="$(id -u "$SUDO_USER")"
  sudo -u "$SUDO_USER" XDG_RUNTIME_DIR="/run/user/$USER_ID" \
    systemctl --user disable --now adgate.service >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl disable adgate-openvpn.service >/dev/null 2>&1 || true
systemctl enable --now adgate.service
systemctl enable --now adgate-domestic-update.timer
systemctl restart adgate.service
systemctl --no-pager --full status adgate.service adgate-openvpn.service

echo
echo "以后统一使用："
echo "  sudo systemctl restart adgate"
echo "  sudo systemctl status adgate"
