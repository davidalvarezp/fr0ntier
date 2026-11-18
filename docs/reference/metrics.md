# Metrics reference

Metrics are collected every `monitoring.interval_sec` (default 10 s). Gauges are stored
in the local TSDB and exported; counters (`*_total`) are exported only (Prometheus,
InfluxDB, Graphite) — their per-second rates are stored as separate gauges.
Interface rates use **bits per second**.

The `rule` label of firewall counters uses the rule comment:

| Rule label | Meaning |
|---|---|
| `pol:<id>` | firewall policy *id* |
| `dnat:<id>` | port forward *id* (auto policy / prerouting) |
| `snat:<id>` | source NAT rule |
| `zone:<name>` | intra-zone accept |
| `in:default`, `fwd:default` | implicit deny (input / forward) |
| `in:access:<svc>`, `in:synflood`, `in:wireguard:<if>`… | input chain rules |

| Metric | Type | Labels |
|---|---|---|
| `vixia_conntrack_entries` | gauge | — |
| `vixia_conntrack_max` | gauge | — |
| `vixia_conntrack_used_percent` | gauge | — |
| `vixia_context_switches_per_second` | gauge (rate) | — |
| `vixia_context_switches_total` | counter | — |
| `vixia_cpu_core_usage_percent` | gauge | core |
| `vixia_cpu_frequency_mhz` | gauge | — |
| `vixia_cpu_usage_percent` | gauge | — |
| `vixia_dhcp_leases_active` | gauge | — |
| `vixia_disk_media_errors` | gauge | device |
| `vixia_disk_power_on_hours` | gauge | device |
| `vixia_disk_read_bytes_per_second` | gauge (rate) | device |
| `vixia_disk_read_bytes_total` | counter | device |
| `vixia_disk_size_bytes` | gauge | mount |
| `vixia_disk_smart_passed` | gauge | device |
| `vixia_disk_temperature_celsius` | gauge | device |
| `vixia_disk_used_bytes` | gauge | mount |
| `vixia_disk_used_percent` | gauge | — |
| `vixia_disk_wear_percent` | gauge | device |
| `vixia_disk_write_bytes_per_second` | gauge (rate) | device |
| `vixia_disk_written_bytes_total` | counter | device |
| `vixia_disk_written_tb` | gauge | device |
| `vixia_dns_blocked_per_second` | gauge (rate) | — |
| `vixia_dns_blocked_percent_24h` | gauge | — |
| `vixia_dns_blocked_total` | counter | — |
| `vixia_dns_blocklist_domains` | gauge | — |
| `vixia_dns_cache_entries` | gauge | — |
| `vixia_dns_cache_hit_percent` | gauge | — |
| `vixia_dns_cached_per_second` | gauge (rate) | — |
| `vixia_dns_cached_total` | counter | — |
| `vixia_dns_failed_total` | counter | — |
| `vixia_dns_queries_per_second` | gauge (rate) | — |
| `vixia_dns_queries_total` | counter | — |
| `vixia_dns_upstream_latency_ms` | gauge | upstream |
| `vixia_dns_upstream_up` | gauge | upstream |
| `vixia_gateway_loss_percent` | gauge | iface |
| `vixia_gateway_rtt_ms` | gauge | iface |
| `vixia_gateway_up` | gauge | iface, target |
| `vixia_goroutines` | gauge | — |
| `vixia_iface_speed_mbps` | gauge | — |
| `vixia_iface_up` | gauge | iface |
| `vixia_ipsec_up` | gauge | tunnel, peer |
| `vixia_memory_available_bytes` | gauge | — |
| `vixia_memory_cached_bytes` | gauge | — |
| `vixia_memory_total_bytes` | gauge | — |
| `vixia_memory_used_bytes` | gauge | — |
| `vixia_memory_used_percent` | gauge | — |
| `vixia_nat_packets_total` | counter | rule |
| `vixia_openvpn_clients` | gauge | — |
| `vixia_process_memory_bytes` | gauge | — |
| `vixia_processes_running` | gauge | — |
| `vixia_rule_bps` | gauge (rate) | rule |
| `vixia_rule_bytes_total` | counter | rule |
| `vixia_rule_packets_per_second` | gauge (rate) | rule |
| `vixia_rule_packets_total` | counter | rule |
| `vixia_swap_used_bytes` | gauge | — |
| `vixia_temperature_celsius` | gauge | zone |
| `vixia_temperature_max_celsius` | gauge | — |
| `vixia_throttled_now` | gauge | — |
| `vixia_throttled_since_boot` | gauge | — |
| `vixia_undervoltage_now` | gauge | — |
| `vixia_uptime_seconds` | gauge | — |
| `vixia_wg_peer_handshake_age_seconds` | gauge | tunnel, peer |
| `vixia_wg_peer_rx_bps` | gauge (rate) | tunnel, peer |
| `vixia_wg_peer_rx_bytes_total` | counter | tunnel, peer |
| `vixia_wg_peer_tx_bps` | gauge (rate) | tunnel, peer |
| `vixia_wg_peer_tx_bytes_total` | counter | tunnel, peer |
| `vixia_wg_peer_up` | gauge | tunnel, peer |
| `vixia_wifi_clients` | gauge | — |
| `vixia_wifi_signal_dbm` | gauge | iface |

`vixia_build_info{version}` is added to the Prometheus output.
