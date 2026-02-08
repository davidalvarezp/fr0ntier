<p align="center">
  <img src="docs/assets/logo.svg" width="96" alt="Vixia logo">
</p>

<h1 align="center">VIXIA</h1>

<p align="center">
  <b>Lightweight next-generation firewall for ARM</b><br>
  Raspberry Pi · ARM boards · mini-PCs — web-managed, commit-based, observable.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0%20%2B%20attribution-00a000"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-0.1.0--beta.1-006600">
  <img alt="Arch" src="https://img.shields.io/badge/arch-arm64-00dd00">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.24%2B-00ADD8">
  <img alt="Debian 13" src="https://img.shields.io/badge/Debian-13%20trixie-A81D33">
</p>

---

*Vixía* means "lookout / sentinel" in Galician. Vixia turns a fresh **Debian 13**
installation on a **Raspberry Pi** (or any arm64 board) into a professional
firewall with a clean, FortiGate-like web interface, a **Palo Alto-style commit
model**, a FortiOS-style CLI and a **complete local monitoring stack** — all in a
single Go binary plus standard Linux components.

![Dashboard](docs/assets/screenshots/dashboard-dark.png)

## Highlights

| | |
|---|---|
| **Commit model** | Edit a *candidate*, review a structured diff + the exact system files that change, then commit. **Commit-confirmed** rolls back automatically if you lose access. Last **10 versions** kept; diff, load or roll back any of them. Optional exclusive lock. |
| **Firewall** | nftables, zones, ordered policies (interfaces/zones, address objects & groups, FQDN objects, services, schedules), accept/deny/reject, per-policy NAT, SNAT rules, port forwarding with auto-policy, flow offload (fast path), MSS clamping, SYN-flood protection, per-interface administrative access, trusted hosts. |
| **Policy tools** | **Policy lookup** (simulate a connection, see the evaluation trace) and a **rule analyzer** (shadowed, redundant, overly permissive rules, unused objects, risky exposure) shown before every commit. |
| **Networking** | Stable port names by MAC (`port1`, `port2`, `wifi1`…), VLANs, bridges, Wi-Fi AP or client, static/DHCP/IPv6, static routes, multi-WAN gateway monitoring with failover, CAKE egress shaping. |
| **DHCP & DNS** | dnsmasq DHCP/RA with reservations; **own DNS server** in Go: cache, local zone with DHCP names, local records (A/AAAA/CNAME/TXT/MX/PTR/SRV, wildcards), conditional forwarders, DNS-over-TLS / DNS-over-HTTPS upstreams, **Pi-hole style blocklists**, allow/deny lists with regex, CNAME-cloaking detection, rebind protection, rate limiting, query log and analytics. |
| **VPN** | **WireGuard** (road warriors with QR codes, site-to-site, or *WAN over WireGuard* to a VPS), **OpenVPN** (built-in CA, tls-crypt, CRL, inline `.ovpn` export), **IPsec** IKEv2 route-based tunnels (strongSwan + XFRM). |
| **Monitoring** | Embedded multi-resolution TSDB (raw → 1 min → 5 min → 1 h, configurable up to years on NVMe), interface/system/thermal/throttling/disk/S.M.A.R.T. metrics, sessions, top talkers, firewall log (NFLOG), flow log, DNS analytics, gateway health, alert rules with notifications (webhook, Slack, Discord, ntfy, Telegram, e-mail) and a metrics explorer. |
| **Export** | Prometheus endpoint, InfluxDB v1/v2, Graphite, syslog (RFC 5424/3164, **CEF**, JSON over UDP/TCP/TLS), HTTP (JSON, NDJSON, **Splunk HEC**, **Elasticsearch/OpenSearch**, **Grafana Loki**) and JSONL files for a NAS. |
| **Administration** | HTTPS web UI (dark/light), **web terminal** with FortiOS-style CLI (`config`/`edit`/`set`/`next`/`end`, `get`, `show`, `diagnose`, `execute`, TAB completion, `?` help) and optional system shell, REST API with tokens, roles (superadmin/admin/auditor), TOTP 2FA, brute-force lockout, audit log, backups, packet capture to pcap. |
