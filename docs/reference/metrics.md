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
| `fr0ntier_conntrack_entries` | gauge | — |
| `fr0ntier_conntrack_max` | gauge | — |
| `fr0ntier_conntrack_used_percent` | gauge | — |
| `fr0ntier_context_switches_per_second` | gauge (rate) | — |
| `fr0ntier_context_switches_total` | counter | — |
| `fr0ntier_cpu_core_usage_percent` | gauge | core |
| `fr0ntier_cpu_frequency_mhz` | gauge | — |
| `fr0ntier_cpu_usage_percent` | gauge | — |
| `fr0ntier_dhcp_leases_active` | gauge | — |
| `fr0ntier_disk_media_errors` | gauge | device |
| `fr0ntier_disk_power_on_hours` | gauge | device |
| `fr0ntier_disk_read_bytes_per_second` | gauge (rate) | device |
| `fr0ntier_disk_read_bytes_total` | counter | device |
| `fr0ntier_disk_size_bytes` | gauge | mount |
| `fr0ntier_disk_smart_passed` | gauge | device |
| `fr0ntier_disk_temperature_celsius` | gauge | device |
| `fr0ntier_disk_used_bytes` | gauge | mount |
| `fr0ntier_disk_used_percent` | gauge | — |
| `fr0ntier_disk_wear_percent` | gauge | device |
| `fr0ntier_disk_write_bytes_per_second` | gauge (rate) | device |
| `fr0ntier_disk_written_bytes_total` | counter | device |
| `fr0ntier_disk_written_tb` | gauge | device |
| `fr0ntier_dns_blocked_per_second` | gauge (rate) | — |
| `fr0ntier_dns_blocked_percent_24h` | gauge | — |
| `fr0ntier_dns_blocked_total` | counter | — |
| `fr0ntier_dns_blocklist_domains` | gauge | — |
| `fr0ntier_dns_cache_entries` | gauge | — |
| `fr0ntier_dns_cache_hit_percent` | gauge | — |
| `fr0ntier_dns_cached_per_second` | gauge (rate) | — |
| `fr0ntier_dns_cached_total` | counter | — |
| `fr0ntier_dns_failed_total` | counter | — |
| `fr0ntier_dns_queries_per_second` | gauge (rate) | — |
| `fr0ntier_dns_queries_total` | counter | — |
| `fr0ntier_dns_upstream_latency_ms` | gauge | upstream |
| `fr0ntier_dns_upstream_up` | gauge | upstream |
| `fr0ntier_gateway_loss_percent` | gauge | iface |
| `fr0ntier_gateway_rtt_ms` | gauge | iface |
| `fr0ntier_gateway_up` | gauge | iface, target |
| `fr0ntier_goroutines` | gauge | — |
| `fr0ntier_iface_speed_mbps` | gauge | — |
| `fr0ntier_iface_up` | gauge | iface |
| `fr0ntier_ipsec_up` | gauge | tunnel, peer |
| `fr0ntier_memory_available_bytes` | gauge | — |
| `fr0ntier_memory_cached_bytes` | gauge | — |
| `fr0ntier_memory_total_bytes` | gauge | — |
| `fr0ntier_memory_used_bytes` | gauge | — |
| `fr0ntier_memory_used_percent` | gauge | — |
| `fr0ntier_nat_packets_total` | counter | rule |
| `fr0ntier_openvpn_clients` | gauge | — |
| `fr0ntier_process_memory_bytes` | gauge | — |
| `fr0ntier_processes_running` | gauge | — |
| `fr0ntier_rule_bps` | gauge (rate) | rule |
| `fr0ntier_rule_bytes_total` | counter | rule |
| `fr0ntier_rule_packets_per_second` | gauge (rate) | rule |
| `fr0ntier_rule_packets_total` | counter | rule |
| `fr0ntier_swap_used_bytes` | gauge | — |
| `fr0ntier_temperature_celsius` | gauge | zone |
| `fr0ntier_temperature_max_celsius` | gauge | — |
| `fr0ntier_throttled_now` | gauge | — |
| `fr0ntier_throttled_since_boot` | gauge | — |
| `fr0ntier_undervoltage_now` | gauge | — |
| `fr0ntier_uptime_seconds` | gauge | — |
| `fr0ntier_wg_peer_handshake_age_seconds` | gauge | tunnel, peer |
| `fr0ntier_wg_peer_rx_bps` | gauge (rate) | tunnel, peer |
| `fr0ntier_wg_peer_rx_bytes_total` | counter | tunnel, peer |
| `fr0ntier_wg_peer_tx_bps` | gauge (rate) | tunnel, peer |
| `fr0ntier_wg_peer_tx_bytes_total` | counter | tunnel, peer |
| `fr0ntier_wg_peer_up` | gauge | tunnel, peer |
| `fr0ntier_wifi_clients` | gauge | — |
| `fr0ntier_wifi_signal_dbm` | gauge | iface |

`fr0ntier_build_info{version}` is added to the Prometheus output.
