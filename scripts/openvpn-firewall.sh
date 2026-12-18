#!/bin/sh
set -eu

ACTION="${1:-}"
VPN_NETWORK="${2:-10.77.0.0/24}"
VPN_DEVICE="${3:-tun0}"
ACCESS_RULES="${4:-$(dirname "$0")/../data/openvpn/access.rules}"
OUT_DEVICE="$(ip route show default | awk 'NR == 1 {print $5}')"
CHAIN="ADGATE_VPN_ACL"
DNS_PROXY_PORT="1053"
VPN_DNS="$(printf '%s\n' "$VPN_NETWORK" | awk -F'[./]' '{print $1 "." $2 "." $3 ".1"}')"

clear_acl() {
  while iptables -C FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j "$CHAIN" >/dev/null 2>&1; do
    iptables -D FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j "$CHAIN"
  done
  iptables -F "$CHAIN" >/dev/null 2>&1 || true
  iptables -X "$CHAIN" >/dev/null 2>&1 || true
}

apply_acl() {
  [ -f "$ACCESS_RULES" ] || return 0
  ENABLED="$(sed -n 's/^enabled=//p' "$ACCESS_RULES" | head -1)"
  [ "$ENABLED" = "1" ] || return 0
  MODE="$(sed -n 's/^mode=//p' "$ACCESS_RULES" | head -1)"
  iptables -N "$CHAIN"
  while IFS= read -r NETWORK; do
    [ -n "$NETWORK" ] || continue
    if [ "$MODE" = "whitelist" ]; then
      iptables -A "$CHAIN" -d "$NETWORK" -j RETURN
    else
      iptables -A "$CHAIN" -d "$NETWORK" -j REJECT
    fi
  done <<EOF
$(sed -n 's/^network=//p' "$ACCESS_RULES")
EOF
  if [ "$MODE" = "whitelist" ]; then
    iptables -A "$CHAIN" -j REJECT
  else
    iptables -A "$CHAIN" -j RETURN
  fi
  iptables -I FORWARD 1 -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j "$CHAIN"
}

if [ -z "$OUT_DEVICE" ]; then
  echo "找不到默认出口网卡" >&2
  exit 1
fi

case "$ACTION" in
  up)
    clear_acl
    [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || sysctl -w net.ipv4.ip_forward=1 >/dev/null
    iptables -t nat -C POSTROUTING -s "$VPN_NETWORK" -o "$OUT_DEVICE" -j MASQUERADE >/dev/null 2>&1 || \
      iptables -t nat -A POSTROUTING -s "$VPN_NETWORK" -o "$OUT_DEVICE" -j MASQUERADE
    iptables -C FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j ACCEPT >/dev/null 2>&1 || \
      iptables -A FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j ACCEPT
    iptables -C FORWARD -i "$OUT_DEVICE" -o "$VPN_DEVICE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 || \
      iptables -A FORWARD -i "$OUT_DEVICE" -o "$VPN_DEVICE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    iptables -t nat -C PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT" >/dev/null 2>&1 || \
      iptables -t nat -A PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT"
    iptables -t nat -C PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT" >/dev/null 2>&1 || \
      iptables -t nat -A PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT"
    apply_acl
    ;;
  down)
    clear_acl
    while iptables -t nat -C PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT" >/dev/null 2>&1; do
      iptables -t nat -D PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT"
    done
    while iptables -t nat -C PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT" >/dev/null 2>&1; do
      iptables -t nat -D PREROUTING -i "$VPN_DEVICE" -d "$VPN_DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PROXY_PORT"
    done
    while iptables -t nat -C POSTROUTING -s "$VPN_NETWORK" -o "$OUT_DEVICE" -j MASQUERADE >/dev/null 2>&1; do
      iptables -t nat -D POSTROUTING -s "$VPN_NETWORK" -o "$OUT_DEVICE" -j MASQUERADE
    done
    while iptables -C FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j ACCEPT >/dev/null 2>&1; do
      iptables -D FORWARD -i "$VPN_DEVICE" -o "$OUT_DEVICE" -j ACCEPT
    done
    while iptables -C FORWARD -i "$OUT_DEVICE" -o "$VPN_DEVICE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1; do
      iptables -D FORWARD -i "$OUT_DEVICE" -o "$VPN_DEVICE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    done
    ;;
  *)
    echo "用法: $0 up|down [VPN网段] [TUN设备]" >&2
    exit 2
    ;;
esac
