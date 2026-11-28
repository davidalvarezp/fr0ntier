# Code layout

```text
cmd/fr0ntier/            main.go (subcommands), daemon.go (serve, CLI socket, factory reset)
internal/config/      model, defaults & presets, validation, section registry, store, diff
internal/render/      nftables, networkd, dnsmasq, DNS, Wi-Fi, WireGuard, OpenVPN + PKI, IPsec, system
internal/engine/      commit engine: preview, apply, commit-confirmed, rollback, FQDN sets
internal/analyze/     policy lookup simulator and rule analyzer
internal/dns/         DNS server: wire format, upstreams (UDP/TCP/DoT/DoH), cache, filter, stats
internal/monitor/     collectors, TSDB, log store, NFLOG/kmsg, sessions & talkers, gateways, alerts, exporters
internal/auth/        users, PBKDF2, TOTP, sessions, tokens
internal/api/         HTTPS server, REST handlers, WebSocket terminal and live events
internal/cli/         line editor, FortiOS-style command interpreter
internal/ws, pty, qr, hw, sysx, paths, version   small support packages
internal/web/static/  web UI (ES modules, CSS, SVG) embedded with go:embed
scripts/              installer library and modules
packaging/            systemd units, fail-safe ruleset, sysctl, motd
docs/                 this documentation (MkDocs Material)
```

Principles: renderers are pure; only the engine writes system files; every component
supports the dry-run root; the UI talks only to the public API.
