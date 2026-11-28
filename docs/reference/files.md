# Files, services & ports

## Files

| Path | Content |
|---|---|
| `/usr/local/bin/fr0ntier` | the binary |
| `/etc/fr0ntier/running.json` | running configuration |
| `/etc/fr0ntier/candidate.json`, `journal.json`, `lock.json` | candidate, change journal, lock |
| `/etc/fr0ntier/versions/` | committed versions + `index.json` |
| `/etc/fr0ntier/factory.json` | configuration created by the installer (factory reset) |
| `/etc/fr0ntier/users.json` | administrators (PBKDF2 hashes, TOTP secrets) and API token hashes |
| `/etc/fr0ntier/tls/` | HTTPS certificate and key |
| `/etc/fr0ntier/nftables.nft`, `fastpath.nft` | rendered firewall |
| `/etc/fr0ntier/dnsmasq.conf`, `dns.json` | DHCP and DNS |
| `/etc/fr0ntier/wireguard/`, `openvpn/`, `hostapd/`, `wpa/` | VPN and Wi-Fi |
| `/etc/systemd/network/*-fr0ntier-*` | interfaces, VLANs, bridges, tunnels |
| `/etc/swanctl/conf.d/fr0ntier.conf` | IPsec |
| `/etc/fr0ntier/nginx/nginx.conf`, `htpasswd-<host>` | reverse proxy |
| `/etc/fr0ntier/acme/config`, `domains.txt` | Let's Encrypt client (dehydrated) |
| `/etc/sysctl.d/90-fr0ntier.conf`, `80-fr0ntier-base.conf` | kernel settings |
| `/var/lib/fr0ntier/tsdb/` | metric store (`*.vts`) |
| `/var/lib/fr0ntier/logs/<stream>/` | logs (`YYYY-MM-DD.jsonl[.gz]`) |
| `/var/lib/fr0ntier/dns/lists/` | downloaded blocklists |
| `/var/lib/fr0ntier/dhcp/dnsmasq.leases` | DHCP leases |
| `/var/lib/fr0ntier/pki/openvpn/<instance>/` | OpenVPN CA, server/personal/device certificates, CRL |
| `/var/lib/fr0ntier/vpn-users.json` | last login time and address of remote users |
| `/var/lib/fr0ntier/proxy/certs/<host>/` | certificate served for each proxy host |
| `/var/lib/fr0ntier/acme/` | ACME account, issued certificates, challenge webroot |
| `/var/lib/fr0ntier/backups/` | `execute backup` archives, previous binary |
| `/var/lib/fr0ntier/manifest.json`, `pending.json` | applied files, pending confirmation |
| `/var/lib/fr0ntier/install-backup/` | files and service states saved by the installer |
| `/run/fr0ntier/cli.sock` | local CLI socket (root only) |
| `/run/fr0ntier-dns/dns.sock` | DNS control socket |
| `/run/fr0ntier/openvpn/<instance>.mgmt` | OpenVPN management socket (user authentication, sessions) |
| `/run/fr0ntier/proxy-log.sock` | reverse proxy access log (nginx → daemon) |
| `/usr/lib/fr0ntier/acme-hook.sh` | installs issued certificates and reloads nginx |
| `/var/log/fr0ntier-install.log` | installer log |

## Services

| Unit | Role |
|---|---|
| `fr0ntier-firewall.service` | loads the ruleset before networking (fail-safe fallback) |
| `fr0ntier.service` | management daemon (`Type=notify`, watchdog) |
| `fr0ntier-dns.service` | DNS server (user `fr0ntier-dns`, sandboxed) |
| `fr0ntier-dhcp.service` | dnsmasq DHCP/RA |
| `fr0ntier-hostapd@<if>.service`, `fr0ntier-wpa@<if>.service` | Wi-Fi AP / client |
| `fr0ntier-openvpn@<instance>.service` | OpenVPN |
| `fr0ntier-proxy.service` | reverse proxy (nginx with fr0ntier's own configuration) |
| `fr0ntier-acme.service`, `fr0ntier-acme.timer` | Let's Encrypt certificates (dehydrated), daily renewal |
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
| TCP 80/443 (configurable) | reverse proxy | proxy enabled, on the selected interfaces |
