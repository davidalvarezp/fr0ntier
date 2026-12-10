<p align="center">
  <img src="docs/assets/logo.svg" width="96" alt="fr0ntier logo">
</p>

<h1 align="center">fr0ntier</h1>

<p align="center">
  <b>Lightweight next-generation firewall</b><br>
  From a Raspberry Pi to an x64 appliance | web-managed, commit-based, observable.
</p>

<p align="center">
  <a href="https://davidalvarezp.com/fr0ntier">Website</a> ·
  <a href="https://davidalvarezp.com/fr0ntier/docs">Documentation</a> ·
  <a href="https://github.com/davidalvarezp/fr0ntier/releases">Releases</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0%20%2B%20attribution-00a000"></a>
  <a href="https://github.com/davidalvarezp/fr0ntier/releases"><img alt="Version" src="https://img.shields.io/badge/version-1.0.2-006600"></a>
  <img alt="ARM edition" src="https://img.shields.io/badge/edition-ARM%20(arm64)-00dd00">
  <img alt="x64 edition" src="https://img.shields.io/badge/edition-x64%20(x86--64)-00dd00">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.24%2B-00ADD8">
  <img alt="Debian 13" src="https://img.shields.io/badge/Debian-13%20trixie-A81D33">
</p>

---

fr0ntier turns a fresh **Debian 13 minimal** installation [ on a **Raspberry Pi** or ARM board, a
**mini-PC**, a server or a **virtual machine** ] into a professional firewall with a clean, easy and 
powerfull web interface, a **commit model**, a WebUI CLI, **remote-access VPN
with users and two-factor authentication**, a **reverse proxy with automatic HTTPS** and a
**complete local monitoring stack**. All in a single Go binary plus standard Linux components.

![Dashboard](docs/assets/screenshots/dashboard-dark.png)

## Highlights

| | |
|---|---|
| **Commit model** | Edit a *candidate*, review a structured diff + the exact system files that change, then commit. **Commit-confirmed** rolls back automatically if you lose access. Last **10 versions** kept; diff, load or roll back any of them. Optional exclusive lock. |
| **Firewall** | nftables, zones, ordered policies (interfaces/zones, address objects & groups, FQDN objects, services, schedules, **VPN user groups**), accept/deny/reject, per-policy NAT, SNAT rules, port forwarding with auto-policy, flow offload (fast path), MSS clamping, SYN-flood protection, per-interface administrative access, trusted hosts. |
| **Policy tools** | **Policy lookup** (simulate a connection, see the evaluation trace) and a **rule analyzer** (shadowed, redundant, overly permissive rules, unused objects, risky exposure) shown before every commit. |
| **Users & 2FA** | **local users and groups** for remote access: PBKDF2 passwords, expiry, lockout, **authenticator apps (TOTP)** or **e-mail codes**, QR enrolment, access e-mails with the VPN profile, live **remote sessions** with disconnect and **identity-based policies**. |
| **VPN** | **OpenVPN** decided by fr0ntier through the management interface (personal certificate + password + 2FA, session tokens, built-in CA, tls-crypt, CRL), **WireGuard** (road warriors with QR codes, site-to-site, or *WAN over WireGuard* to a VPS) and **IPsec** IKEv2 route-based tunnels (strongSwan + XFRM). |
| **Reverse proxy** | Publish internal web apps by domain name with **nginx** and free **Let's Encrypt** certificates: load balancing, WebSockets, HTTP→HTTPS, HSTS, HTTP/2, source restrictions, basic auth, JSON access log. |
| **Networking** | Stable port names by MAC (`port1`, `port2`, `wifi1`…), VLANs, bridges, Wi-Fi AP or client, static/DHCP/IPv6, static routes, multi-WAN gateway monitoring with failover, CAKE egress shaping. |
| **DHCP & DNS** | dnsmasq DHCP/RA with reservations; **own DNS server** in Go: cache, local zone with DHCP names, local records, conditional forwarders, DNS-over-TLS / DNS-over-HTTPS upstreams, **Pi-hole style blocklists**, allow/deny lists with regex, CNAME-cloaking detection, rebind protection, rate limiting, query log and analytics. |
| **Monitoring** | Embedded multi-resolution TSDB (raw → 1 min → 5 min → 1 h, up to years on NVMe), interface/system/thermal/throttling/disk/S.M.A.R.T. metrics, sessions, top talkers, firewall log (NFLOG), flow log, DNS analytics, VPN and proxy logs, gateway health, alert rules with notifications (webhook, Slack, Discord, ntfy, Telegram, e-mail) and a metrics explorer. |
| **Export** | Prometheus endpoint, InfluxDB v1/v2, Graphite, syslog (RFC 5424/3164, **CEF**, JSON over UDP/TCP/TLS), HTTP (JSON, NDJSON, **Splunk HEC**, **Elasticsearch/OpenSearch**, **Grafana Loki**) and JSONL files for a NAS. |
| **Administration** | HTTPS web UI (dark/light), **web terminal** with usefull CLI (`config`/`edit`/`set`/`next`/`end`, `get`, `show`, `diagnose`, `execute`, TAB completion, `?` help) and optional system shell, REST API with tokens, roles (superadmin/admin/auditor), TOTP 2FA, brute-force lockout, audit log, backups, packet capture to pcap. |
| **Install & updates** | ISO, disk, qcow2 and Raspberry Pi **images**, or the script on Debian 13. **Verified releases** (SHA-256, optional Ed25519 signature), updates from the web interface with health check and **automatic rollback**, automatic Debian security updates. |

## Screenshots

| Firewall policy | Users & two-factor authentication |
|---|---|
| ![Policy](docs/assets/screenshots/policy-dark.png) | ![Users](docs/assets/screenshots/users-dark.png) |
| **Reverse proxy** | **Review & commit** |
| ![Reverse proxy](docs/assets/screenshots/proxy-dark.png) | ![Commit](docs/assets/screenshots/commit-dark.png) |
| **CLI console** | **Light theme** |
| ![CLI](docs/assets/screenshots/cli-dark.png) | ![Light](docs/assets/screenshots/interface-light.png) |

## Downloads

Every [release](https://github.com/davidalvarezp/fr0ntier/releases) is built by GitHub
Actions from this repository, with `checksums.txt` (SHA-256 of every file).

| File | For |
|---|---|
| `fr0ntier-vX.Y.Z-x64.iso` | **Installer** for PCs, mini-PCs and appliances (BIOS / UEFI, screen or serial console) |
| `fr0ntier-vX.Y.Z-x64.img.xz` | Ready-to-boot disk image (USB stick, SSD) |
| `fr0ntier-vX.Y.Z-x64.qcow2` | Virtual machines (Proxmox, KVM, libvirt) |
| `fr0ntier-vX.Y.Z-arm-rpi.img.xz` | Raspberry Pi 3, 4, 400 and CM4 (SD card, USB, NVMe) |
| `fr0ntier-vX.Y.Z-arm.tar.gz` / `-x64.tar.gz` | Bundles for the script installation on Debian 13 and for the built-in updater |

fr0ntier has **two editions built from the same source, with the same features**:
**ARM** (arm64 / aarch64: Raspberry Pi, ARM boards and servers) and **x64** (x86-64:
PCs, appliances, servers, VMs). The images and the installer pick the right one.

## Requirements

### ARM edition

| | Minimum | Recommended |
|---|---|---|
| Board | Raspberry Pi 3B / 3B+ (1 GB) | **Raspberry Pi 4 (4 GB) or Raspberry Pi 5 (4–8 GB)**, or any arm64 board supported by Debian |
| Storage | 8 GB microSD (A1) | 32 GB A2 microSD or, better, **NVMe / USB SSD** (Pi 5 + M.2 HAT) for long retention |
| Network | 1 Ethernet port (WAN over WireGuard, or Wi-Fi as second interface) | 2+ ports: on-board + USB 3 gigabit adapters (RTL8153 / AX88179) |
| OS | fr0ntier Raspberry Pi image (Pi 3 / 4), or Debian 13 *trixie* arm64 | Raspberry Pi OS Lite 64-bit (trixie) on the Pi 5 |

Raspberry Pi extras: SoC temperature, under-voltage / throttling alerts, SD-card wear
reduction and hardware watchdog are handled automatically. 32-bit images are not supported.

### x64 edition

| | Minimum | Recommended |
|---|---|---|
| Machine | Any 64-bit x86 CPU, 2 cores, 1 GB RAM | Mini-PC / appliance with 4 GB RAM and 2+ Intel NICs (i210 / i211 / i226) |
| Storage | 8 GB | 32 GB+ SSD / NVMe |
| Virtual machine | 1 vCPU, 1 GB RAM, 2 virtio NICs | 2 vCPU, 2 GB RAM, one NIC per network |
| OS | fr0ntier x64 image, or Debian 13 *trixie* amd64 (netinst, no desktop) | fr0ntier x64 image |

Performance depends heavily on the hardware, NICs and features enabled. Fast path
(flow offload) is enabled by default. Contributions of benchmark results are welcome.

## Install

**From an image** (recommended): write the ISO to a USB stick and boot it, or write the
disk / Raspberry Pi image directly, or import the qcow2 into Proxmox. At the first boot
fr0ntier detects the ports, creates the configuration and reboots once; the console
shows the address of the web interface. Disable Secure Boot on x64.

**With the script** on a Debian 13 minimal system (also the way for the Raspberry Pi 5,
other ARM boards and VPS):

```bash
apt-get install -y git
git clone https://github.com/davidalvarezp/fr0ntier.git
cd fr0ntier
sudo ./install.sh
```

The installer is modular (`scripts/install.d/`) and idempotent. It detects the edition,
installs the base packages, the `fr0ntier` binary (verified GitHub release, or built
from source with Go), names your ports, creates the first configuration from a
**preset**, migrates networking to systemd-networkd and prints the admin credentials.
After the reboot open:

```
https://<firewall-ip>:8443
```

Presets: `mgmt` (keep current addressing, safest), `router` (WAN + LAN with DHCP/DNS),
`wifi-lan` (Ethernet WAN + Wi-Fi access point), `wg-wan` (single Ethernet LAN + WireGuard
tunnel to a VPS as WAN). See the
[installation guide](https://davidalvarezp.com/fr0ntier/docs/getting-started/installation/)
for images, VMs, first-boot settings and offline installation.

**Updates**: **System → Updates** in the web interface (or `sudo fr0ntier update`) checks
GitHub, verifies the download and installs the new version with automatic rollback if it
does not come up healthy. Debian security updates are installed automatically.
Remove a script installation with `sudo ./uninstall.sh [--purge]`.

## Architecture

```mermaid
flowchart LR
  UI[Web UI / REST API / CLI] --> D[fr0ntier serve]
  D -->|candidate → commit| E[Commit engine]
  E --> R[Renderers]
  R --> NFT[nftables]
  R --> NET[systemd-networkd]
  R --> DHCP[dnsmasq DHCP]
  R --> DNSJ[dns.json]
  R --> VPN[WireGuard · OpenVPN · strongSwan]
  R --> WIFI[hostapd · wpa_supplicant]
  R --> PX[nginx reverse proxy · Let's Encrypt]
  D <-->|management interface| OV[OpenVPN users · 2FA]
  DNSJ --> DNS[fr0ntier dns]
  D --> M[Monitoring: collectors · TSDB · logs · alerts]
  M --> X[Exporters: Prometheus · Influx · syslog/CEF · Splunk · Elastic · Loki · NAS]
```

Everything is Go (standard library only, no cgo) and Bash; the ARM and x64 editions are
the same code compiled for two architectures. See the
[documentation](https://davidalvarezp.com/fr0ntier/docs/) for the full architecture,
configuration reference, CLI reference and step-by-step guides.

## Development

```bash
make dev          # dry-run daemon with a demo config on https://127.0.0.1:8443 (admin / Fr0ntierDemo!2026)
make test lint    # unit tests, go vet (both editions), JS and shell checks
make build-arm    # ARM edition: static arm64 binary (bin/fr0ntier-arm)
make build-x64    # x64 edition: static x86-64 binary (bin/fr0ntier-x64)
make release      # both release archives + checksums.txt in dist/
sudo make image-x64   # x64 ISO, IMG and qcow2 from the x64 bundle (docker; see docs/development/releasing.md)
make docs-serve   # documentation at http://127.0.0.1:8000
```

## License

fr0ntier is free software released under the **GNU Affero General Public License v3.0**
([LICENSE](LICENSE)) with additional terms permitted by its section 7 ([NOTICE](NOTICE)):

- **Attribution.** Every copy and every modified version must keep the author credit
  `fr0ntier | By dap`, with "dap" linking to [davidalvarezp.com](https://davidalvarezp.com),
  in the footer of the web interface, on the login and About pages, and in the CLI and
  console banners. You may add your own credit next to it, but not remove it.
- **Modified versions** must be marked as modified and must not pose as the official fr0ntier.
- **Name and logo.** No trademark rights are granted for "fr0ntier" beyond saying a work is
  "based on fr0ntier"; distributed forks should use their own name and logo.

If you modify fr0ntier and offer it to users over a network, you must make your modified
source code available to them (AGPL §13).

## Author

**[dap](https://davidalvarezp.com)** | [davidalvarezp.com](https://davidalvarezp.com) | [github.com/davidalvarezp](https://github.com/davidalvarezp) | Contact:  [mail@davidalvarezp.com](mailto:mail@davidalvarezp.com)

Project website: [davidalvarezp.com/fr0ntier](https://davidalvarezp.com/fr0ntier) ·
Documentation: [davidalvarezp.com/fr0ntier/docs](https://davidalvarezp.com/fr0ntier/docs)
