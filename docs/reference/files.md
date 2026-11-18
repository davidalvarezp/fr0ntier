# Files, services & ports

## Files

| Path | Content |
|---|---|
| `/usr/local/bin/vixia` | the binary |
| `/etc/vixia/running.json` | running configuration |
| `/etc/vixia/candidate.json`, `journal.json`, `lock.json` | candidate, change journal, lock |
| `/etc/vixia/versions/` | committed versions + `index.json` |
| `/etc/vixia/factory.json` | configuration created by the installer (factory reset) |
| `/etc/vixia/users.json` | administrators (PBKDF2 hashes, TOTP secrets) and API token hashes |
| `/etc/vixia/tls/` | HTTPS certificate and key |
| `/etc/vixia/nftables.nft`, `fastpath.nft` | rendered firewall |
| `/etc/vixia/dnsmasq.conf`, `dns.json` | DHCP and DNS |
| `/etc/vixia/wireguard/`, `openvpn/`, `hostapd/`, `wpa/` | VPN and Wi-Fi |
| `/etc/systemd/network/*-vixia-*` | interfaces, VLANs, bridges, tunnels |
| `/etc/swanctl/conf.d/vixia.conf` | IPsec |
| `/etc/sysctl.d/90-vixia.conf`, `80-vixia-base.conf` | kernel settings |
| `/var/lib/vixia/tsdb/` | metric store (`*.vts`) |
| `/var/lib/vixia/logs/<stream>/` | logs (`YYYY-MM-DD.jsonl[.gz]`) |
| `/var/lib/vixia/dns/lists/` | downloaded blocklists |
| `/var/lib/vixia/dhcp/dnsmasq.leases` | DHCP leases |
| `/var/lib/vixia/pki/openvpn/<instance>/` | OpenVPN CA, certificates, CRL |
| `/var/lib/vixia/backups/` | `execute backup` archives, previous binary |
| `/var/lib/vixia/manifest.json`, `pending.json` | applied files, pending confirmation |
| `/var/lib/vixia/install-backup/` | files and service states saved by the installer |
| `/run/vixia/cli.sock` | local CLI socket (root only) |
| `/run/vixia-dns/dns.sock` | DNS control socket |
| `/var/log/vixia-install.log` | installer log |

## Services

| Unit | Role |
|---|---|
| `vixia-firewall.service` | loads the ruleset before networking (fail-safe fallback) |
| `vixia.service` | management daemon (`Type=notify`, watchdog) |
| `vixia-dns.service` | DNS server (user `vixia-dns`, sandboxed) |
| `vixia-dhcp.service` | dnsmasq DHCP/RA |
| `vixia-hostapd@<if>.service`, `vixia-wpa@<if>.service` | Wi-Fi AP / client |
| `vixia-openvpn@<instance>.service` | OpenVPN |
| `strongswan.service`, `systemd-networkd.service`, `chrony.service`, `ssh.service` | managed system services |

## Ports

| Port | Service | Opened when |
|---|---|---|
| TCP 8443 (configurable) | web UI / API | `https` access on the interface |
| TCP 22 (configurable) | SSH | `ssh` access |
| UDP/TCP 53 | DNS | `dns` access |
| UDP 67/547 | DHCP / DHCPv6 | `dhcp` access |
| UDP 123 | NTP | `ntp` access |
| TCP 9273 (configurable) | Prometheus exporter | `prometheus` access |
| UDP 51820… | WireGuard | tunnel enabled with listen port |
| UDP/TCP 1194… | OpenVPN | server instance enabled |
| UDP 500/4500 + ESP | IPsec | any IPsec tunnel enabled |
