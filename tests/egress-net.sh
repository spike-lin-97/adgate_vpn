#!/bin/sh
# Run only in an isolated Docker container with --network none --cap-add NET_ADMIN.
set -eu
[ ! -e /sys/class/net/eth0 ] && [ ! -e /sys/class/net/lan0 ] || exit 1
mkdir -p /state /control
export ADGATE_LAN=10.80.9.0/24
for dev in lan0 wan0 br-123456789abc; do ip link add "$dev" type dummy; ip link set "$dev" up; done
ip addr add 10.80.9.10/24 dev lan0
ip addr add 10.80.110.11/24 dev wan0
ip addr add 172.30.250.1/24 dev br-123456789abc
ip route add default via 10.80.9.1 dev lan0 metric 100
ip route add default via 10.80.110.1 dev wan0 metric 101
echo '{"interface":"wan0"}' >/state/config.json
python - <<'PY'
from scripts.egress import handle,run,CONFIG
for name,expected in [('wan0','wan0'), ('lan0','lan0'),('','lan0'),('wan0','wan0')]:
    result=handle(dict(interface=name))
    print(result)
    assert result.get('active')==expected
    assert handle({})['interface']==name
try: handle(dict(interface='lo'))
except ValueError: pass
else: raise AssertionError()
run('ip','route','flush','table','30137')
run('ip','rule','del','pref','30137')
run('iptables','-t','mangle','-F','PREROUTING')
assert handle({})['active']=='wan0'
assert handle({})['active']=='wan0'
assert run('iptables','-t','mangle','-S','PREROUTING').count('adgate-egress')==1
PY
