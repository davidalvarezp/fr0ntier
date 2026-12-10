# Changelog

All notable changes to fr0ntier are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.2] - 2026-12-10

Installation images, built-in updates and security hardening for use as the main
firewall.

### Added
- **Installation images**, built by GitHub Actions for every release: an x64 **installer ISO** (BIOS and UEFI, screen or serial console, asks for the disk, hostname, passwords, an SSH key and the initial setup), an x64 **disk image** (`.img.xz`) and a **qcow2** for Proxmox / KVM, and a **Raspberry Pi 3 / 4 / 400 / CM4** image. Each contains Debian 13 and fr0ntier; the script installation on Debian 13 is kept.
- **First boot setup** of the images: grows the root filesystem, creates SSH host keys and random initial passwords (shown on the console), detects the ports, picks the *router* (2+ ports) or *mgmt* preset, and reboots once. Optional settings file (`fr0ntier-setup.txt` on the Raspberry Pi boot partition) for preset, hostname, time zone, LAN address, passwords and SSH key.
- **Updates** (System → Updates, `fr0ntier update`, CLI `execute update`, rescue menu, REST API): checks the GitHub releases daily (channels *stable* / *beta*), shows the release notes, downloads and verifies the bundle, and installs it in its own unit with a rollback copy, a health check and **automatic rollback** if the new version does not come up. Manual rollback with `fr0ntier update rollback`. A badge in the top bar shows available updates.
- **Verified downloads**: `checksums.txt` covers every release file; the updater and the installer check the SHA-256 of what they download. Optional Ed25519 release signing (`checksums.txt.sig`): once a release key is configured, unsigned or foreign releases are refused.
- Self-contained **release bundles**: the binary together with the installer of the same version, also usable for offline installation (`tar -xzf … && sudo ./install.sh`).
- Configuration `system.update` (`auto_check`, `channel`); configuration schema 3 (older configurations are upgraded automatically).
- Documentation: image installation, updates, releasing and hardening.

### Security
- New installations only allow administration (HTTPS / SSH) from private networks and from the address the installer was run from; the images also close administration on the WAN port (ping only).
- Automatic **Debian security updates** (`unattended-upgrades`, security archive only, never an automatic reboot; the Updates page shows when a reboot is needed).
- Stricter SSH: 4 authentication attempts, 30 s login grace time, idle sessions closed, no agent or environment forwarding.
- Kernel: `dmesg` and kernel pointers restricted to root, hardened BPF JIT, ptrace limited to child processes.
- Initial credentials on the console are removed when the web password is changed.

### Changed
- Wording without third-party product names in the interface and documentation.
- The documentation is published on release tags too, and the social preview image moved to `docs/assets`.

### Fixed
- Shell scripts lost their executable bit in the repository (`./install.sh: Permission denied`); CI now checks it.
- Web terminal: the system shell starts in the home directory of the user running fr0ntier (falling back to `/`) instead of always `/root`, so it also works when not running as root. The release workflow's tests no longer fail on non-root runners.

## [1.0.1] - 2026-11-29

First stable release. The project is renamed from *Vixia* to **fr0ntier**, a
lightweight next-generation firewall shipped in two editions built from the same
source: **ARM** (arm64, Raspberry Pi and ARM boards) and **x64** (x86-64 PCs,
appliances and virtual machines).

Website: https://davidalvarezp.com/fr0ntier · Documentation: https://davidalvarezp.com/fr0ntier/docs ·
Source: https://github.com/davidalvarezp/fr0ntier

### Added
- **Users & groups** (User & Authentication): local remote-access users with full name, e-mail, PBKDF2 password, expiry date, groups and optional fixed VPN address; user groups; authentication settings (password length, lockout, authenticator issuer, e-mail code length/validity).
- **Two-factor authentication** for VPN users: authenticator apps (TOTP, RFC 6238, single-use codes, QR enrolment) or one-time codes by e-mail.
- **OpenVPN user authentication** decided by the daemon over the management interface (`management-client-auth`): personal certificate + password, password only, or device certificates; static and dynamic (CRV1) challenges; session tokens (`auth-gen-token external-auth`) so codes are not asked on every reconnection; lockout; account and group checks on every renegotiation; personal certificates issued and revoked automatically.
- **Remote sessions** page and CLI (`get vpn sessions`, `execute vpn disconnect`, `get user status`, `execute user unlock`): user, groups, addresses, 2FA method, client, traffic, disconnect.
- **Identity-based firewall policies**: restrict a policy to connected members of user groups (nftables sets maintained at runtime); policy lookup by VPN user; analyzer aware of groups.
- **Access e-mail** for users: instructions, authenticator QR code and optional `.ovpn` profile.
- **E-mail server** (SMTP with STARTTLS/TLS, PLAIN/LOGIN) with test button; e-mail notifiers can use it.
- **Reverse proxy** (nginx): proxy hosts by domain name, load balancing, WebSockets, upstream TLS, Let's Encrypt (dehydrated, HTTP-01), uploaded or self-signed certificates, HTTP→HTTPS redirect, HSTS, HTTP/2, source restrictions, basic authentication, custom headers and directives, certificate status and renewal, JSON access log in the `proxy` stream.
- **x64 edition** fully supported (previously development only), alongside the ARM edition: release archives `fr0ntier-vX.Y.Z-arm.tar.gz` and `fr0ntier-vX.Y.Z-x64.tar.gz` (binary, LICENSE, NOTICE, README, CHANGELOG), selected automatically by the installer; virtual machine detection and guidance; edition shown by `fr0ntier version`, `get system status`, the dashboard and the About page.
- `tools/docgen` and `make docs-ref` regenerate the configuration, API and CLI reference pages.
- `make release-notes`; the release workflow publishes a download table for both editions and the CHANGELOG section as release notes.
- Make targets `build-arm` and `build-x64` (replace `build-arm64` / `build-amd64`).

### Changed
- New name, logo, tagline ("Lightweight next-generation firewall") and links; author attribution `fr0ntier | By dap` (web) and `By dap (davidalvarezp.com)` (text interfaces).
- Sidebar menus work as an accordion (one group open at a time) and open as a fly-out when the sidebar is collapsed.
- Configuration schema 2: existing configurations are upgraded automatically (OpenVPN servers keep certificate authentication).
- About page with website, documentation and source links.

### Fixed
- Web terminal: in the system shell (and in prompts inside commands) every second keystroke was lost because two readers competed for the input.
- Duplicate cipher in OpenVPN `data-ciphers`.
- Page headers keep their action buttons on the right with long descriptions.

## [0.1.0-beta.1] - 2026-11-28

First public beta (as *Vixia*).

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
- Web UI (dark/light) with dashboard, CRUD for every section, commit review drawer, confirm banner, monitoring pages, metrics explorer and web terminal (VT emulator) running the appliance-style CLI and an optional system shell.
- Modular installer and uninstaller, systemd units, Raspberry Pi tuning, MkDocs documentation, CI and release workflows.
