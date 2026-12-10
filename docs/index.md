---
hide:
  - navigation
  - toc
---

<div class="hero" markdown>
![fr0ntier](assets/logo.svg)

# fr0ntier

**Lightweight next-generation firewall**
{ .lead }

From a Raspberry Pi to an x64 appliance · **ARM** and **x64** editions
</div>

fr0ntier turns a clean **Debian 13** minimal system - a Raspberry Pi or ARM board, a
mini-PC, a server or a virtual machine - into a professional firewall managed
from a fast, minimal web interface, with a **commit/rollback model**, a
**appliance-style CLI** and a **complete local monitoring stack**.

![fr0ntier dashboard](assets/screenshots/dashboard-dark.png)

<div class="grid cards" markdown>

-   :material-rocket-launch: **[Install in minutes](getting-started/installation.md)**

    `git clone`, `sudo ./install.sh`, reboot, open `https://<ip>:8443`.

-   :material-source-commit: **[Commit model](concepts/commit-model.md)**

    Candidate configuration, structured diff, commit-confirmed with automatic
    rollback and the last 10 versions one click away.

-   :material-shield-check: **[Firewall & objects](concepts/policies.md)**

    Zones, ordered policies, address/FQDN/service objects, schedules, NAT,
    port forwarding, policy lookup and rule analyzer.

-   :material-dns: **[DHCP & own DNS server](features/dhcp-dns.md)**

    Local names, DoT/DoH, conditional forwarding and Pi-hole style blocking.

-   :material-vpn: **[WireGuard · OpenVPN · IPsec](features/vpn.md)**

    Road warriors with QR codes, site-to-site, or Internet through a VPS tunnel.

-   :material-account-lock: **[Users & two-factor authentication](features/users.md)**

    Remote users and groups with OpenVPN, authenticator apps or e-mail
    codes, live sessions and identity-based policies.

-   :material-web: **[Reverse proxy](features/reverse-proxy.md)**

    Publish internal web apps under your domain names with automatic Let's Encrypt HTTPS.

-   :material-chart-timeline-variant: **[Monitoring & export](features/monitoring.md)**

    Metrics for years on NVMe, logs, alerts and native export to Prometheus,
    InfluxDB, syslog/CEF, Splunk, Elastic, Loki or a NAS.

</div>

## Design principles

- **Light enough for a Raspberry Pi, at home on x86.** One static Go binary
  (standard library only, no cgo) plus Debian base packages, shipped as an **ARM**
  (arm64) and an **x64** (x86-64) edition from the same source with the same features.
  The management daemon idles at roughly 20 MB of RSS; the DNS server adds memory in
  proportion to the blocklists you load.
- **Linux native.** nftables, systemd-networkd, dnsmasq, nginx, WireGuard, OpenVPN,
  strongSwan, hostapd and chrony do the heavy lifting; fr0ntier renders their
  configuration from a single declarative model.
- **Safe changes.** Nothing touches the system until you commit, every commit is
  validated with the native tools first, and a lost connection rolls back by itself.
- **Observable.** Everything is measured locally and can be shipped anywhere.

## License and author

fr0ntier is free software under the [GNU AGPL v3 with attribution terms](about/license.md),
written by **dap** — [davidalvarezp.com](https://davidalvarezp.com).

Website: [davidalvarezp.com/fr0ntier](https://davidalvarezp.com/fr0ntier) ·
Source: [github.com/davidalvarezp/fr0ntier](https://github.com/davidalvarezp/fr0ntier) ·
Documentation: [davidalvarezp.com/fr0ntier/docs](https://davidalvarezp.com/fr0ntier/docs)
