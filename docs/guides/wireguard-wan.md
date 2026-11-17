# WAN over WireGuard (single NIC + VPS)

**Scenario:** the Raspberry Pi has a single Ethernet port connected to an existing
network (for example behind the ISP router). Devices that use Vixia as their gateway
reach the Internet **through a WireGuard tunnel to a VPS**, which provides the public IP.

```mermaid
flowchart LR
  C[LAN clients<br>gateway = Vixia] --> V[Vixia port1<br>LAN 192.168.1.2]
  V -- "WireGuard wgwan (default route)" --> S[VPS<br>public IP]
  V -. "underlay: endpoint route via ISP router" .-> R[ISP router 192.168.1.1] --> I((Internet))
  S --> I
```

## 1. Install with the `wg-wan` preset

```bash
sudo ./install.sh --preset wg-wan
```

The preset keeps `port1` with its current addressing as **LAN** (HTTPS, SSH, ping, DNS,
NTP allowed), creates zones `LAN` and `WAN`, a policy LAN→WAN with NAT, and a
*disabled* tunnel `wgwan` with role WAN, *default route* on and `port1` as underlay.

## 2. Prepare the VPS

On the VPS (Debian/Ubuntu):

```bash
apt-get install -y wireguard nftables
wg genkey | tee /etc/wireguard/vps.key | wg pubkey > /etc/wireguard/vps.pub
cat >/etc/wireguard/wg0.conf <<CONF
[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = $(cat /etc/wireguard/vps.key)
PostUp = sysctl -w net.ipv4.ip_forward=1; nft add table ip vxnat; nft add chain ip vxnat post '{ type nat hook postrouting priority 100; }'; nft add rule ip vxnat post oifname "eth0" masquerade
PostDown = nft delete table ip vxnat

[Peer]
# Vixia
PublicKey = <VIXIA-PUBLIC-KEY>
AllowedIPs = 10.200.0.2/32
CONF
systemctl enable --now wg-quick@wg0
```

(Replace `eth0` with the VPS public interface and open UDP 51820 in its provider firewall.)
