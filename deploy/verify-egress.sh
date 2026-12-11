#!/bin/sh
# Run inside an isolated Linux network and mount namespace as root.
set -eu
rules=${1:?path to egress.nft}

ip link add tthm-release type bridge
ip addr add 172.30.177.1/28 dev tthm-release
ip link set tthm-release up
ip link set lo up
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != 1 ]; then
    sysctl -qw net.ipv4.ip_forward=1
fi

node() {
    ip netns add "$1"
    ip link add "v-$1" type veth peer name eth0 netns "$1"
    ip -n "$1" link set eth0 up
    ip -n "$1" link set lo up
    ip -n "$1" addr add "$2" dev eth0
    ip link set "v-$1" up
}
peer() {
    node "$1" "172.30.177.$2/28"
    ip link set "v-$1" master tthm-release
    ip -n "$1" route add default via 172.30.177.1
}
peer public 2
peer web 3
peer gateway 4
peer operator 5
node upstream 192.0.2.2/24
ip addr add 192.0.2.1/24 dev v-upstream
ip -n upstream addr add 192.0.2.3/24 dev eth0
ip -n upstream addr add 10.42.0.2/32 dev eth0
ip -n upstream route add 172.30.177.0/28 via 192.0.2.1
ip -n upstream route add 203.0.113.1/32 via 192.0.2.1
ip route add 10.42.0.2/32 via 192.0.2.2
ip -n public addr add fd00:177::2/64 dev eth0 nodad
ip -n web addr add fd00:177::3/64 dev eth0 nodad

in_node() {
    namespace=$1
    shift
    if [ "$namespace" = host ]; then "$@"; else ip netns exec "$namespace" "$@"; fi
}
listen() {
    namespace=$1
    shift
    in_node "$namespace" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_STREAM)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(16)
while True:
    connection, _ = s.accept()
    connection.close()
' "$@" &
    pids="$pids $!"
}
pids=
trap 'kill $pids 2>/dev/null || true' EXIT
listen upstream 192.0.2.2 5432
listen upstream 192.0.2.2 53
listen upstream 192.0.2.3 443
listen public 172.30.177.2 8000
listen public fd00:177::2 8000
listen web 172.30.177.3 8000
listen gateway 172.30.177.4 443
listen operator 172.30.177.5 8000
listen host 172.30.177.1 8000

probe() {
    namespace=$1
    shift
    in_node "$namespace" python3 -c '
import socket, sys
source = (sys.argv[3], 0) if len(sys.argv) > 3 else None
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.8, source_address=source):
    pass
' "$@"
}
denied() {
    if probe "$@" 2>/dev/null; then
        printf 'Unexpectedly allowed: %s\n' "$*" >&2
        exit 1
    fi
}

sleep 0.3
probe web 192.0.2.2 53
probe web 172.30.177.2 8000
probe web fd00:177::2 8000
probe web 172.30.177.1 8000
sed -e 's/@DATABASE@/192.0.2.2/g' -e 's/@IDENTITY@/192.0.2.3/g' \
    -e 's#@OPERATORS@#10.42.0.0/24#g' "$rules" | nft -f -
nft -f - <<'NFT'
table ip fixture_nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 203.0.113.1 tcp dport 443 dnat to 172.30.177.4:443
    }
}
NFT

probe public 172.30.177.3 8000
probe gateway 172.30.177.5 8000
probe web 192.0.2.2 5432
probe gateway 192.0.2.3 443
probe upstream 203.0.113.1 443 10.42.0.2
denied upstream 203.0.113.1 443 192.0.2.2
denied public 192.0.2.2 5432
denied web 192.0.2.2 53
denied web 192.0.2.3 443
denied web 172.30.177.2 8000
denied web 172.30.177.1 8000
denied web fd00:177::2 8000
denied upstream 172.30.177.3 8000
printf '%s\n' 'Approved proxy, database and identity traffic passed. Other tested paths were denied.'
