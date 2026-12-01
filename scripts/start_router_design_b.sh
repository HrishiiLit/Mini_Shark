#!/usr/bin/env bash
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$ROOT_DIR"

IFACE="${1:-ens33}"
SERVER_IP="${2:-192.168.130.128}"
CLIENT_IPS="${3:-192.168.130.129}"
WAN_IFACE="${WAN_IFACE:-ens37}"

mkdir -p logs
pkill -f 'arp_spoof.py' 2>/dev/null || true
pkill -f 'router_sensor.py' 2>/dev/null || true
sleep 1.2

# Ensure L3 forwarding is enabled and ICMP redirects are disabled
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null
sysctl -w "net.ipv4.conf.${IFACE}.send_redirects=0" >/dev/null
iptables -P FORWARD ACCEPT 2>/dev/null || true
if ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw route allow in on "$IFACE" out on "$IFACE" >/dev/null 2>&1 || true
    if ip link show "$WAN_IFACE" >/dev/null 2>&1; then
        ufw route allow in on "$IFACE" out on "$WAN_IFACE" >/dev/null 2>&1 || true
    fi
fi

# Enable NAT/MASQUERADE on WAN_IFACE so client internet traffic (8.8.8.8, browsers) routes via Router VM
if ip link show "$WAN_IFACE" >/dev/null 2>&1; then
    iptables -t nat -C POSTROUTING -s 192.168.130.0/24 -o "$WAN_IFACE" -j MASQUERADE 2>/dev/null || \
        iptables -t nat -A POSTROUTING -s 192.168.130.0/24 -o "$WAN_IFACE" -j MASQUERADE
fi

nohup python3 -u "$ROOT_DIR/arp_spoof.py" --iface "$IFACE" --server "$SERVER_IP" --clients "$CLIENT_IPS" </dev/null >logs/arp_spoof.log 2>&1 &
nohup python3 -u "$ROOT_DIR/router_sensor.py" --server "${SERVER_IP}:8001" --iface "$IFACE" --dedup --sensor-id router --name "Router-VM" </dev/null >logs/router_sensor.log 2>&1 &

sleep 2.5
echo "=== ARP Spoof Log ==="
cat logs/arp_spoof.log
echo "=== Router Sensor Log ==="
cat logs/router_sensor.log
