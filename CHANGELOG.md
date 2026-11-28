# Changelog

All notable changes to fr0ntier are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0-beta.1] - 2026-11-28

First public beta.

### Added
- License: AGPL-3.0 with additional terms under section 7 (author attribution `fr0ntier | By dap` linked to davidalvarezp.com, marking of modified versions, no trademark rights), shown in the web footer, login and About pages, CLI and console banners.
- Single static Go binary (`fr0ntier`) with `serve`, `dns`, `init`, `apply`, `cli`, `console`, `passwd`, `render` and `version` commands.
- Declarative JSON configuration with full semantic validation and a section registry shared by the API, web UI and CLI.
- Candidate / running configuration, structured diff, change journal, exclusive lock.
- Commit engine: render → native pre-checks (`nft -c`, `dnsmasq --test`) → atomic apply of changed subsystems only → optional commit-confirmed with persistent automatic rollback (survives daemon restarts and reboots).
- Configuration versions (default 10) with diff, load into candidate, rollback and download.
- nftables renderer: zones, ordered policies, address/FQDN/range objects and groups, services and groups, schedules, accept/deny/reject, logging (NFLOG or kernel log), policy NAT, SNAT, DNAT with auto-policy, per-interface administrative access, trusted hosts, SYN-flood protection, MSS clamping, flowtable fast path, fail-safe ruleset at boot.
- systemd-networkd renderer: MAC-pinned port names, static/DHCP/IPv6, VLAN, bridge, routes, WireGuard netdevs, XFRM interfaces for route-based IPsec, CAKE shaping.
- DHCP/RA with dnsmasq, reservations and lease view.
- fr0ntier DNS server: cache, local zone, DHCP host registration, local records, conditional forwarders, DoT/DoH upstreams with bootstrap, failover/parallel/round-robin, blocklists (hosts, domains, wildcard, Adblock), allow/deny lists with regex, CNAME cloaking detection, rebind protection, ACL, rate limiting, query log, statistics.
- VPN: WireGuard (key generation, road-warrior peers, client config + QR, WAN over WireGuard), OpenVPN (CA, tls-crypt, CRL, profile export, client mode), IPsec IKEv2 (strongSwan swanctl, PSK).
- Wi-Fi access point (hostapd) and client (wpa_supplicant).
- Monitoring: collectors (CPU, memory, thermal, Raspberry Pi throttling, filesystems, disk I/O, interfaces, Wi-Fi, conntrack, rule counters, gateways, VPN, DHCP, DNS, S.M.A.R.T.), multi-resolution TSDB, log store with compression and retention, NFLOG firewall log, conntrack flow log, sessions, top talkers, alert rules and notifiers.
- Exporters: Prometheus, InfluxDB v1/v2, Graphite, syslog (RFC 5424/3164, CEF, JSON; UDP/TCP/TLS), HTTP (JSON, NDJSON, Splunk HEC, Elasticsearch bulk, Loki), files.
- Policy lookup simulator and rule analyzer.
- REST API, sessions with CSRF protection, API tokens, roles, TOTP 2FA, lockout, audit log.
- Web UI (dark/light) with dashboard, CRUD for every section, commit review drawer, confirm banner, monitoring pages, metrics explorer and web terminal (VT emulator) running the FortiOS-style CLI and an optional system shell.
- Modular installer and uninstaller, systemd units, Raspberry Pi tuning, MkDocs documentation, CI and release workflows.
