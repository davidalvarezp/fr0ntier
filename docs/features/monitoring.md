# Monitoring & export

Monitoring is a first-class part of Vixia: everything is collected and stored on the
firewall itself, and everything can be exported natively.

## What is collected

| Area | Metrics |
|---|---|
| System | CPU total and per core, load, frequency, memory, swap, processes, uptime, daemon memory |
| Raspberry Pi | SoC temperature per zone, **throttling and under-voltage flags** (now / since boot) |
| Storage | usage per filesystem, read/write throughput per disk, **S.M.A.R.T.** (temperature, wear, power-on hours, media errors) for NVMe/SATA |
| Interfaces | rx/tx bits per second, packets, errors, drops, link state, speed, Wi-Fi signal and AP clients |
| Firewall | packets/bytes per policy, NAT rule, implicit deny, SYN-flood drops; conntrack usage |
| Gateways | up/down, latency, packet loss per monitored WAN |
| VPN | WireGuard peer state, handshake age and throughput; OpenVPN clients; IPsec SAs |
| Services | DHCP leases; DNS queries, blocked, cached, cache hit %, upstream latency/health |

The full list is in the [metrics reference](../reference/metrics.md).

## Local storage

The embedded time-series store keeps each series at four resolutions:

| Tier | Default | Configurable |
|---|---|---|
| raw (collection interval, 10 s) | 24 hours | `raw_hours` |
| 1-minute average | 7 days | `minute_days` |
| 5-minute average | 30 days | `fivemin_days` |
| 1-hour average | 365 days | `hour_days` |

Charts automatically use the finest tier covering the selected range. With an NVMe
drive you can keep, for example, 7 days raw and 5 years hourly.
