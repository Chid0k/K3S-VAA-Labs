#!/bin/sh
set -eu
D=/etc/wireguard-lab
mkdir -p $D /etc/wireguard
umask 077
[ -f $D/server.key ] || wg genkey > $D/server.key
[ -f $D/client.key ] || wg genkey > $D/client.key
SPUB=$(wg pubkey < $D/server.key)
CPUB=$(wg pubkey < $D/client.key)

cat > /etc/wireguard/wg0.conf <<CONF
[Interface]
PrivateKey = $(cat $D/server.key)
ListenPort = 51820
[Peer]
PublicKey = $CPUB
AllowedIPs = 10.99.99.2/32
CONF

# file import vào WireGuard for Windows
cat > $D/windows-client.conf <<CONF
[Interface]
PrivateKey = $(cat $D/client.key)
Address = 10.99.99.2/32

[Peer]
PublicKey = $SPUB
Endpoint = 127.0.0.1:51820
AllowedIPs = 172.30.50.0/24
PersistentKeepalive = 25
CONF

ip link add wg0 type wireguard
wg setconf wg0 /etc/wireguard/wg0.conf
ip addr add 10.99.99.1/24 dev wg0
ip link set wg0 up
# NAT: các node thấy lưu lượng đến từ IP của gateway (172.30.50.2)
iptables -t nat -A POSTROUTING -s 10.99.99.0/24 -o eth0 -j MASQUERADE
echo "vpn: san sang. File client: secrets/vpn/windows-client.conf"
exec sleep infinity
