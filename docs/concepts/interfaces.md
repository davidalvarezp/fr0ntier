# Interfaces, ports & zones

## Port naming

During installation every physical NIC receives a stable fr0ntier name pinned to its MAC
address with a systemd `.link` file:

| Kind | Names |
|---|---|
| Ethernet (on-board first, then USB) | `port1`, `port2`, … |
| Wi-Fi | `wifi1`, … |

You can rename them (`wan1`, `lan1`…) — names are limited to 15 lowercase characters.
Renames take effect after a reboot. **Network → Interfaces → Detected network hardware**
lists unassigned NICs (e.g. a USB adapter plugged later) with an *Add as port* button.

## Interface types

| Type | Notes |
|---|---|
| Physical | Ethernet port |
| VLAN | 802.1Q sub-interface: parent + VLAN ID (1–4094) |
| Bridge | Software switch; members must have addressing *none* (Wi-Fi APs can be members) |
| Wi-Fi | Access point (hostapd, WPA2/WPA3) or client (wpa_supplicant) |
| WireGuard / OpenVPN / IPsec | Defined in **VPN**, then usable everywhere like any interface |

## Addressing

- IPv4: static (one or more CIDRs + optional gateway), DHCP client, or none.
- IPv6: disabled, SLAAC, DHCPv6 client, or static.
- **Metric** decides the preferred default route with several WANs.
- **Egress shaping** applies CAKE at the given rate to fix bufferbloat on the uplink.

## Roles

`wan`, `lan`, `dmz`, `mgmt`, `vpn` or `undefined`. Roles drive defaults (policy NAT
with "any" destination masquerades out of WAN interfaces), the dashboard faceplate and
the rule analyzer (it flags HTTPS/SSH open on WAN, DNS open on WAN…).

## Administrative access

Per interface you choose which services **of the firewall itself** are reachable:
`https` (web UI/API), `ssh`, `ping`, `dns`, `dhcp`, `ntp`, `prometheus`. Everything else
addressed to the firewall is dropped by the input chain. Combine with
**System → Settings → Administration → Trusted hosts** to restrict HTTPS/SSH to
management networks.

## Zones

A zone groups interfaces (e.g. `LAN` = `port2` + `vlan20` + `wifi1`). Policies may use
zones or interfaces. **Intra-zone traffic** can be allowed or denied per zone.

## Link health and failover

Enable **gateway monitoring** on a WAN interface to ping a target through that link.
fr0ntier records latency and loss, raises alerts and — with failover enabled — demotes the
default route of a dead link so traffic moves to the next WAN.
