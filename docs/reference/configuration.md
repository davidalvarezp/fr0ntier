# Configuration schema

The configuration is a single JSON document. The running copy lives in
`/etc/fr0ntier/running.json`, the candidate in `/etc/fr0ntier/candidate.json` and versions in
`/etc/fr0ntier/versions/`. Edit it through the UI, CLI or API — never by hand — so that it is
validated and committed atomically. You can export, version-control and re-import it.

!!! tip
    `fr0ntier render --config my.json --out /tmp/preview` shows the system files a configuration would produce.

## Config

| Field | Type |
|---|---|
| `meta` | `Meta`  |
| `system` | `System`  |
| `interfaces` | `[]Interface`  |
| `zones` | `[]Zone`  |
| `addresses` | `[]Address`  |
| `address_groups` | `[]AddressGroup`  |
| `services` | `[]Service`  |
| `service_groups` | `[]ServiceGroup`  |
| `schedules` | `[]Schedule`  |
| `policies` | `[]Policy`  |
| `nat` | `NAT`  |
| `routes` | `[]Route`  |
| `dhcp` | `DHCP`  |
| `dns` | `DNS`  |
| `wireguard` | `[]WGTunnel`  |
| `openvpn` | `[]OpenVPN`  |
| `ipsec` | `[]IPsec`  |
| `firewall` | `Firewall`  |
| `monitoring` | `Monitoring`  |

## Meta

| Field | Type |
|---|---|
| `schema` | `int`  |

## System

| Field | Type |
|---|---|
| `hostname` | `string`  |
| `domain` | `string`  |
| `timezone` | `string`  |
| `ntp_servers` | `[]string`  |
| `ssh_port` | `int`  |
| `login_banner` | `string`  |
| `admin` | `AdminSettings`  |
| `commit` | `CommitSettings`  |

## AdminSettings

| Field | Type |
|---|---|
| `https_port` | `int`  |
| `trusted_hosts` | `[]string`  |
| `session_timeout_min` | `int`  |
| `lockout_attempts` | `int`  |
| `lockout_minutes` | `int`  |

## CommitSettings

| Field | Type |
|---|---|
| `confirm_by_default` | `bool`  |
| `confirm_timeout_min` | `int`  |
| `max_versions` | `int`  |

## Interface

| Field | Type |
|---|---|
| `name` | `string`  |
| `type` | `string`  |
| `alias` | `string`  |
| `description` | `string`  |
| `enabled` | `bool`  |
| `role` | `string` — wan, lan, dmz, mgmt, undefined |
| `mac` | `string` — physical/wifi: stable naming match |
| `parent` | `string`  |
| `vlan_id` | `int`  |
| `members` | `[]string`  |
| `mode` | `string` — static, dhcp, none |
| `addresses` | `[]string`  |
| `gateway` | `string`  |
| `ipv6_mode` | `string` — none, static, slaac, dhcpv6 |
| `gateway6` | `string`  |
| `mtu` | `int`  |
| `metric` | `int`  |
| `allow_access` | `[]string` — https ssh ping dns dhcp ntp prometheus |
| `egress_shaping_mbit` | `int`  |
| `wifi` | `WiFi`  |
| `monitor` | `GatewayMonitor`  |

## WiFi

| Field | Type |
|---|---|
| `mode` | `string` — ap, client |
| `ssid` | `string`  |
| `psk` | `string`  |
| `security` | `string` — wpa2, wpa3, wpa2-wpa3 |
| `country` | `string`  |
| `band` | `string` — 2.4, 5 |
| `channel` | `int`  |
| `hidden` | `bool`  |

## GatewayMonitor

| Field | Type |
|---|---|
| `enabled` | `bool`  |
| `target` | `string`  |
| `interval_sec` | `int`  |
| `fail_count` | `int`  |
| `failover` | `bool`  |

## Zone

| Field | Type |
|---|---|
| `name` | `string`  |
| `interfaces` | `[]string`  |
| `intrazone` | `string` — allow, deny |
| `description` | `string`  |

## Route

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `destination` | `string`  |
| `gateway` | `string`  |
| `interface` | `string`  |
| `metric` | `int`  |
| `type` | `string` — unicast, blackhole, unreachable |
| `description` | `string`  |

## Address

| Field | Type |
|---|---|
| `name` | `string`  |
| `type` | `string` — subnet, range, fqdn |
| `value` | `string`  |
| `description` | `string`  |

## AddressGroup

| Field | Type |
|---|---|
| `name` | `string`  |
| `members` | `[]string`  |
| `description` | `string`  |

## Service

| Field | Type |
|---|---|
| `name` | `string`  |
| `protocol` | `string` — tcp, udp, tcp/udp, icmp, icmpv6, ip |
| `ports` | `string` — "80,443,8000-8100" |
| `icmp_type` | `string`  |
| `proto_number` | `int`  |
| `description` | `string`  |

## ServiceGroup

| Field | Type |
|---|---|
| `name` | `string`  |
| `members` | `[]string`  |
| `description` | `string`  |

## Schedule

| Field | Type |
|---|---|
| `name` | `string`  |
| `days` | `[]string` — mon..sun |
| `start` | `string`  |
| `end` | `string`  |
| `description` | `string`  |

## Policy

| Field | Type |
|---|---|
| `id` | `int`  |
| `name` | `string`  |
| `enabled` | `bool`  |
| `src_intf` | `[]string`  |
| `dst_intf` | `[]string`  |
| `src_addr` | `[]string`  |
| `dst_addr` | `[]string`  |
| `service` | `[]string`  |
| `schedule` | `string`  |
| `action` | `string` — accept, deny, reject |
| `log` | `bool`  |
| `nat` | `bool`  |
| `comment` | `string`  |

## NAT

| Field | Type |
|---|---|
| `snat` | `[]SNATRule`  |
| `dnat` | `[]DNATRule`  |

## SNATRule

| Field | Type |
|---|---|
| `id` | `int`  |
| `enabled` | `bool`  |
| `out_intf` | `[]string`  |
| `src_addr` | `[]string`  |
| `dst_addr` | `[]string`  |
| `translation` | `string` — masquerade, snat, none |
| `to_address` | `string`  |
| `comment` | `string`  |

## DNATRule

| Field | Type |
|---|---|
| `id` | `int`  |
| `name` | `string`  |
| `enabled` | `bool`  |
| `in_intf` | `[]string`  |
| `protocol` | `string` — tcp, udp, tcp/udp |
| `ext_address` | `string`  |
| `ext_port` | `string`  |
| `int_address` | `string`  |
| `int_port` | `string`  |
| `src_addr` | `[]string`  |
| `auto_policy` | `bool`  |
| `log` | `bool`  |
| `comment` | `string`  |

## DHCP

| Field | Type |
|---|---|
| `servers` | `[]DHCPServer`  |
| `static_leases` | `[]StaticLease`  |

## DHCPServer

| Field | Type |
|---|---|
| `interface` | `string`  |
| `enabled` | `bool`  |
| `range_start` | `string`  |
| `range_end` | `string`  |
| `lease_time` | `string`  |
| `gateway` | `string`  |
| `dns_servers` | `[]string`  |
| `domain` | `string`  |
| `ntp_servers` | `[]string`  |
| `ipv6_ra` | `bool`  |
| `options` | `[]string`  |

## StaticLease

| Field | Type |
|---|---|
| `name` | `string`  |
| `mac` | `string`  |
| `ip` | `string`  |
| `interface` | `string`  |

## DNS

| Field | Type |
|---|---|
| `enabled` | `bool`  |
| `upstreams` | `[]string`  |
| `bootstrap` | `[]string`  |
| `strategy` | `string` — failover, parallel, round-robin |
| `cache_size` | `int`  |
| `min_ttl` | `int`  |
| `max_ttl` | `int`  |
| `register_dhcp` | `bool`  |
| `rebind_protection` | `bool`  |
| `rate_limit_qps` | `int`  |
| `query_log` | `bool`  |
| `query_log_days` | `int`  |
| `anonymize_clients` | `bool`  |
| `records` | `[]DNSRecord`  |
| `forwarders` | `[]DNSForward`  |
| `blocking` | `DNSBlocking`  |
| `bypass_clients` | `[]string`  |

## DNSRecord

| Field | Type |
|---|---|
| `id` | `int`  |
| `name` | `string`  |
| `type` | `string` — A AAAA CNAME TXT MX PTR SRV |
| `value` | `string`  |
| `ttl` | `int`  |

## DNSForward

| Field | Type |
|---|---|
| `name` | `string` — domain |
| `servers` | `[]string`  |

## DNSBlocking

| Field | Type |
|---|---|
| `enabled` | `bool`  |
| `mode` | `string` — null, nxdomain, refused |
| `update_hours` | `int`  |
| `lists` | `[]Blocklist`  |
| `allow` | `[]string`  |
| `deny` | `[]string`  |

## Blocklist

| Field | Type |
|---|---|
| `name` | `string`  |
| `url` | `string`  |
| `enabled` | `bool`  |

## WGTunnel

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `description` | `string`  |
| `private_key` | `string`  |
| `listen_port` | `int`  |
| `addresses` | `[]string`  |
| `mtu` | `int`  |
| `role` | `string`  |
| `default_route` | `bool`  |
| `metric` | `int`  |
| `underlay` | `string`  |
| `allow_access` | `[]string`  |
| `public_host` | `string`  |
| `client_dns` | `[]string`  |
| `peers` | `[]WGPeer`  |

## WGPeer

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `public_key` | `string`  |
| `private_key` | `string` — optional, kept only for client config export |
| `preshared_key` | `string`  |
| `endpoint` | `string`  |
| `allowed_ips` | `[]string`  |
| `keepalive` | `int`  |
| `route_allowed_ips` | `bool`  |

## OpenVPN

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `mode` | `string` — server, client |
| `description` | `string`  |
| `proto` | `string`  |
| `port` | `int`  |
| `network` | `string`  |
| `push_routes` | `[]string`  |
| `push_dns` | `bool`  |
| `redirect_gateway` | `bool`  |
| `cipher` | `string`  |
| `public_host` | `string`  |
| `max_clients` | `int`  |
| `role` | `string`  |
| `clients` | `[]OpenVPNClient`  |
| `client_config` | `string`  |

## OpenVPNClient

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |

## IPsec

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `description` | `string`  |
| `if_id` | `int`  |
| `local_address` | `string`  |
| `remote_address` | `string`  |
| `local_id` | `string`  |
| `remote_id` | `string`  |
| `psk` | `string`  |
| `ike_proposals` | `string`  |
| `esp_proposals` | `string`  |
| `local_subnets` | `[]string`  |
| `remote_subnets` | `[]string`  |
| `start_action` | `string` — start, trap, none |
| `dpd_delay` | `int`  |
| `role` | `string`  |

## Firewall

| Field | Type |
|---|---|
| `log_default_deny` | `bool`  |
| `log_backend` | `string` — nflog, kmsg |
| `log_rate` | `int` — log entries/s per rule |
| `fastpath` | `bool`  |
| `mss_clamp` | `bool`  |
| `conntrack_max` | `int`  |
| `synflood_protect` | `bool`  |
| `synflood_rate` | `int`  |
| `strict_rpf` | `bool`  |
| `ipv6_forwarding` | `bool`  |
| `icmp_rate` | `int`  |

## Monitoring

| Field | Type |
|---|---|
| `interval_sec` | `int`  |
| `raw_hours` | `int`  |
| `minute_days` | `int`  |
| `fivemin_days` | `int`  |
| `hour_days` | `int`  |
| `log_days` | `int`  |
| `log_max_mb` | `int`  |
| `flow_log` | `bool`  |
| `smart` | `bool`  |
| `sessions` | `bool`  |
| `alerts` | `[]Alert`  |
| `notifiers` | `[]Notifier`  |
| `exporters` | `[]Exporter`  |

## Alert

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `metric` | `string`  |
| `labels` | `string` — "iface=wan1" or "" for any |
| `operator` | `string`  |
| `threshold` | `float64`  |
| `for_sec` | `int`  |
| `severity` | `string` — info, warning, critical |
| `notify` | `[]string`  |

## Notifier

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `type` | `string` — webhook, slack, discord, telegram, ntfy, email |
| `url` | `string`  |
| `token` | `string`  |
| `chat_id` | `string`  |
| `smtp_host` | `string`  |
| `smtp_port` | `int`  |
| `username` | `string`  |
| `password` | `string`  |
| `from` | `string`  |
| `to` | `string`  |

## Exporter

| Field | Type |
|---|---|
| `name` | `string`  |
| `enabled` | `bool`  |
| `type` | `string` — prometheus, influxdb, graphite, syslog, http, file |
| `streams` | `[]string` — metrics, firewall, dns, audit, alert, flow, system |
| `address` | `string`  |
| `url` | `string`  |
| `protocol` | `string` — udp, tcp, tls |
| `format` | `string`  |
| `token` | `string`  |
| `username` | `string`  |
| `password` | `string`  |
| `org` | `string`  |
| `bucket` | `string`  |
| `database` | `string`  |
| `prefix` | `string`  |
| `path` | `string`  |
| `interval_sec` | `int`  |
| `allow_from` | `[]string`  |
| `tls_insecure` | `bool`  |
| `header` | `string`  |
| `keep_days` | `int`  |

## Example (preset `router`)

??? example "running.json"

    ```json
    {
      "meta": {
        "schema": 1
      },
      "system": {
        "hostname": "fr0ntier",
        "domain": "lan",
        "timezone": "UTC",
        "ntp_servers": [
          "0.debian.pool.ntp.org",
          "1.debian.pool.ntp.org",
          "2.debian.pool.ntp.org"
        ],
        "ssh_port": 22,
        "login_banner": "",
        "admin": {
          "https_port": 8443,
          "trusted_hosts": [],
          "session_timeout_min": 30,
          "lockout_attempts": 5,
          "lockout_minutes": 10
        },
        "commit": {
          "confirm_by_default": true,
          "confirm_timeout_min": 5,
          "max_versions": 10
        }
      },
      "interfaces": [
        {
          "name": "port1",
          "type": "physical",
          "alias": "",
          "description": "",
          "enabled": true,
          "role": "wan",
          "mac": "dc:a6:32:00:00:01",
          "parent": "",
          "vlan_id": 0,
          "members": [],
          "mode": "dhcp",
          "addresses": [],
          "gateway": "",
          "ipv6_mode": "none",
          "gateway6": "",
          "mtu": 0,
          "metric": 0,
          "allow_access": [
            "https",
            "ssh",
            "ping"
          ],
          "egress_shaping_mbit": 0,
          "wifi": {
            "mode": "",
            "ssid": "",
            "psk": "",
            "security": "",
            "country": "",
            "band": "",
            "channel": 0,
            "hidden": false
          },
          "monitor": {
            "enabled": true,
            "target": "9.9.9.9",
            "interval_sec": 5,
            "fail_count": 3,
            "failover": false
          }
        },
        {
          "name": "port2",
          "type": "physical",
          "alias": "",
          "description": "",
          "enabled": true,
          "role": "lan",
          "mac": "00:e0:4c:00:00:02",
          "parent": "",
          "vlan_id": 0,
          "members": [],
          "mode": "static",
          "addresses": [
            "192.168.10.1/24"
          ],
          "gateway": "",
          "ipv6_mode": "none",
          "gateway6": "",
          "mtu": 0,
          "metric": 0,
          "allow_access": [
            "https",
            "ssh",
            "ping",
            "dns",
            "dhcp",
            "ntp"
          ],
          "egress_shaping_mbit": 0,
          "wifi": {
            "mode": "",
            "ssid": "",
            "psk": "",
            "security": "",
            "country": "",
            "band": "",
            "channel": 0,
            "hidden": false
          },
          "monitor": {
            "enabled": false,
            "target": "",
            "interval_sec": 5,
            "fail_count": 3,
            "failover": false
          }
        }
      ],
      "zones": [
        {
          "name": "WAN",
          "interfaces": [
            "port1"
          ],
          "intrazone": "deny",
          "description": ""
        },
        {
          "name": "LAN",
          "interfaces": [
            "port2"
          ],
          "intrazone": "allow",
          "description": ""
        }
      ],
      "addresses": [],
      "address_groups": [],
      "services": [
        {
          "name": "ALL",
          "protocol": "ip",
          "ports": "",
          "icmp_type": "",
          "proto_number": 0,
          "description": "All traffic"
        },
        {
          "name": "ALL_TCP",
          "protocol": "tcp",
          "ports": "1-65535",
          "icmp_type": "",
          "proto_number": 0,
          "description": "All TCP ports"
        },
        {
          "name": "ALL_UDP",
          "protocol": "udp",
          "ports": "1-65535",
          "icmp_type": "",
          "proto_number": 0,
          "description": "All UDP ports"
        },
        {
          "name": "\u2026",
          "protocol": "",
          "ports": "",
          "icmp_type": "",
          "proto_number": 0,
          "description": "30+ predefined services"
        }
      ],
      "service_groups": [
        {
          "name": "WEB",
          "members": [
            "HTTP",
            "HTTPS",
            "QUIC"
          ],
          "description": "Web browsing"
        }
      ],
      "schedules": [
        {
          "name": "workhours",
          "days": [
            "mon",
            "tue",
            "wed",
            "thu",
            "fri"
          ],
          "start": "08:00",
          "end": "18:00",
          "description": "Office hours"
        }
      ],
      "policies": [
        {
          "id": 1,
          "name": "LAN-to-Internet",
          "enabled": true,
          "src_intf": [
            "LAN"
          ],
          "dst_intf": [
            "WAN"
          ],
          "src_addr": [
            "all"
          ],
          "dst_addr": [
            "all"
          ],
          "service": [
            "ALL"
          ],
          "schedule": "always",
          "action": "accept",
          "log": true,
          "nat": true,
          "comment": ""
        }
      ],
      "nat": {
        "snat": [],
        "dnat": []
      },
      "routes": [],
      "dhcp": {
        "servers": [
          {
            "interface": "port2",
            "enabled": true,
            "range_start": "192.168.10.100",
            "range_end": "192.168.10.200",
            "lease_time": "12h",
            "gateway": "192.168.10.1",
            "dns_servers": [
              "192.168.10.1"
            ],
            "domain": "lan",
            "ntp_servers": [
              "192.168.10.1"
            ],
            "ipv6_ra": false,
            "options": []
          }
        ],
        "static_leases": []
      },
      "dns": {
        "enabled": true,
        "upstreams": [
          "tls://9.9.9.9#dns.quad9.net",
          "tls://1.1.1.1#cloudflare-dns.com"
        ],
        "bootstrap": [
          "9.9.9.9",
          "1.1.1.1"
        ],
        "strategy": "failover",
        "cache_size": 10000,
        "min_ttl": 0,
        "max_ttl": 86400,
        "register_dhcp": true,
        "rebind_protection": true,
        "rate_limit_qps": 0,
        "query_log": true,
        "query_log_days": 7,
        "anonymize_clients": false,
        "records": [],
        "forwarders": [],
        "blocking": {
          "enabled": true,
          "mode": "null",
          "update_hours": 24,
          "lists": [
            {
              "name": "stevenblack-unified",
              "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
              "enabled": true
            },
            {
              "name": "hagezi-multi",
              "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/multi.txt",
              "enabled": false
            }
          ],
          "allow": [],
          "deny": []
        },
        "bypass_clients": []
      },
      "wireguard": [],
      "openvpn": [],
      "ipsec": [],
      "firewall": {
        "log_default_deny": true,
        "log_backend": "nflog",
        "log_rate": 20,
        "fastpath": true,
        "mss_clamp": true,
        "conntrack_max": 0,
        "synflood_protect": true,
        "synflood_rate": 100,
        "strict_rpf": false,
        "ipv6_forwarding": true,
        "icmp_rate": 20
      },
      "monitoring": {
        "interval_sec": 10,
        "raw_hours": 24,
        "minute_days": 7,
        "fivemin_days": 30,
        "hour_days": 365,
        "log_days": 30,
        "log_max_mb": 2048,
        "flow_log": false,
        "smart": true,
        "sessions": true,
        "alerts": [
          {
            "name": "cpu-high",
            "enabled": true,
            "metric": "fr0ntier_cpu_usage_percent",
            "labels": "",
            "operator": ">",
            "threshold": 90,
            "for_sec": 300,
            "severity": "warning",
            "notify": []
          },
          {
            "name": "memory-high",
            "enabled": true,
            "metric": "fr0ntier_memory_used_percent",
            "labels": "",
            "operator": ">",
            "threshold": 90,
            "for_sec": 300,
            "severity": "warning",
            "notify": []
          },
          {
            "name": "temperature-high",
            "enabled": true,
            "metric": "fr0ntier_temperature_celsius",
            "labels": "",
            "operator": ">",
            "threshold": 80,
            "for_sec": 60,
            "severity": "critical",
            "notify": []
          },
          {
            "name": "throttled",
            "enabled": true,
            "metric": "fr0ntier_throttled_now",
            "labels": "",
            "operator": ">",
            "threshold": 0,
            "for_sec": 30,
            "severity": "critical",
            "notify": []
          },
          {
            "name": "disk-full",
            "enabled": true,
            "metric": "fr0ntier_disk_used_percent",
            "labels": "",
            "operator": ">",
            "threshold": 90,
            "for_sec": 300,
            "severity": "warning",
            "notify": []
          },
          {
            "name": "conntrack-full",
            "enabled": true,
            "metric": "fr0ntier_conntrack_used_percent",
            "labels": "",
            "operator": ">",
            "threshold": 90,
            "for_sec": 120,
            "severity": "critical",
            "notify": []
          },
          {
            "name": "gateway-down",
            "enabled": true,
            "metric": "fr0ntier_gateway_up",
            "labels": "",
            "operator": "<",
            "threshold": 1,
            "for_sec": 30,
            "severity": "critical",
            "notify": []
          },
          {
            "name": "gateway-loss",
            "enabled": true,
            "metric": "fr0ntier_gateway_loss_percent",
            "labels": "",
            "operator": ">",
            "threshold": 20,
            "for_sec": 120,
            "severity": "warning",
            "notify": []
          }
        ],
        "notifiers": [],
        "exporters": [
          {
            "name": "prometheus",
            "enabled": false,
            "type": "prometheus",
            "streams": [
              "metrics"
            ],
            "address": ":9273",
            "url": "",
            "protocol": "",
            "format": "",
            "token": "",
            "username": "",
            "password": "",
            "org": "",
            "bucket": "",
            "database": "",
            "prefix": "",
            "path": "",
            "interval_sec": 0,
            "allow_from": [],
            "tls_insecure": false,
            "header": "",
            "keep_days": 0
          }
        ]
      }
    }
    ```
