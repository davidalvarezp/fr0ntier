---
hide:
  - navigation
---

<div class="hero" markdown>
![Vixia](assets/logo.svg)

# VIXIA

**Lightweight next-generation firewall for ARM**
{ .lead }
</div>

*Vixía* is Galician for "lookout". Vixia turns a clean **Debian 13 arm64** system —
a Raspberry Pi, any arm64 board or mini-PC — into a professional firewall managed
from a fast, minimal web interface, with a **commit/rollback model**, a
**FortiOS-style CLI** and a **complete local monitoring stack**.

![Vixia dashboard](assets/screenshots/dashboard-dark.png)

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

-   :material-chart-timeline-variant: **[Monitoring & export](features/monitoring.md)**

    Metrics for years on NVMe, logs, alerts and native export to Prometheus,
    InfluxDB, syslog/CEF, Splunk, Elastic, Loki or a NAS.

</div>
