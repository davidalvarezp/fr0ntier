# Architecture

```mermaid
flowchart TB
  subgraph Admin
    UI[Web UI]:::a
    API[REST API]:::a
    CLI[CLI: web terminal · vixia cli · SSH]:::a
  end
  subgraph Daemon["vixia serve (root)"]
    ST[Config store<br>candidate · running · versions]
    EN[Commit engine<br>validate · render · pre-check · apply · confirm]
    MON[Monitoring<br>collectors · TSDB · logs · alerts · exporters]
    AUTH[Auth<br>users · TOTP · tokens · audit]
  end
  UI --> API --> ST
  CLI --> ST
  ST --> EN
  EN --> NFT[nftables]
  EN --> NWD[systemd-networkd]
  EN --> DHCP[dnsmasq DHCP/RA]
  EN --> DNS["vixia dns (vixia-dns user)"]
  EN --> VPN[WireGuard · OpenVPN · strongSwan]
  EN --> WIFI[hostapd · wpa_supplicant]
  EN --> SYS[sysctl · chrony · sshd]
  MON --> EXP[Prometheus · InfluxDB · Graphite · syslog/CEF · HTTP · files]
  classDef a fill:#063,stroke:#0d0,color:#fff
```

## One binary, several roles

| Command | Runs as | Purpose |
|---|---|---|
| `vixia serve` | root, `vixia.service` | API + web UI (HTTPS 8443), commit engine, monitoring, CLI socket |
| `vixia dns` | `vixia-dns`, `vixia-dns.service` | DNS resolver/filter on port 53 (only `CAP_NET_BIND_SERVICE`) |
| `vixia init` / `apply` | root, installer | first configuration, write files before the first boot |
| `vixia cli` / `console` / `passwd` | root, shell | local CLI over `/run/vixia/cli.sock`, rescue menu, password reset |

The binary is built with the Go standard library only (`CGO_ENABLED=0`) — no
third-party code, small attack surface, trivial cross-compilation.
