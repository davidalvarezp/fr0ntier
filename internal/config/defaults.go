// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// PredefinedServices mirrors the predefined service catalogue of commercial firewalls.
func PredefinedServices() []Service {
	s := func(n, p, ports, d string) Service {
		return Service{Name: n, Protocol: p, Ports: ports, Description: d}
	}
	return []Service{
		{Name: "ALL", Protocol: "ip", Description: "All traffic"},
		s("ALL_TCP", "tcp", "1-65535", "All TCP ports"),
		s("ALL_UDP", "udp", "1-65535", "All UDP ports"),
		{Name: "PING", Protocol: "icmp", ICMPType: "echo-request", Description: "ICMP echo"},
		{Name: "PING6", Protocol: "icmpv6", ICMPType: "echo-request", Description: "ICMPv6 echo"},
		s("HTTP", "tcp", "80", "Hypertext Transfer Protocol"),
		s("HTTPS", "tcp", "443", "HTTP over TLS"),
		s("QUIC", "udp", "443", "HTTP/3 (QUIC)"),
		s("DNS", "tcp/udp", "53", "Domain Name System"),
		s("DOT", "tcp", "853", "DNS over TLS"),
		s("NTP", "udp", "123", "Network Time Protocol"),
		s("SSH", "tcp", "22", "Secure Shell"),
		s("TELNET", "tcp", "23", "Telnet"),
		s("FTP", "tcp", "21", "File Transfer Protocol"),
		s("SMTP", "tcp", "25", "Mail transfer"),
		s("SMTPS", "tcp", "465,587", "Mail submission"),
		s("IMAPS", "tcp", "993", "IMAP over TLS"),
		s("POP3S", "tcp", "995", "POP3 over TLS"),
		s("SMB", "tcp", "445", "Windows file sharing"),
		s("RDP", "tcp/udp", "3389", "Remote Desktop"),
		s("VNC", "tcp", "5900", "VNC"),
		s("SNMP", "udp", "161-162", "SNMP"),
		s("SYSLOG", "udp", "514", "Syslog"),
		s("LDAP", "tcp", "389", "LDAP"),
		s("LDAPS", "tcp", "636", "LDAP over TLS"),
		s("MYSQL", "tcp", "3306", "MySQL / MariaDB"),
		s("POSTGRES", "tcp", "5432", "PostgreSQL"),
		s("WIREGUARD", "udp", "51820", "WireGuard"),
		s("OPENVPN", "udp", "1194", "OpenVPN"),
		s("IKE", "udp", "500,4500", "IPsec IKE / NAT-T"),
		s("DHCP", "udp", "67-68", "DHCP"),
		s("MQTT", "tcp", "1883,8883", "MQTT"),
		s("PROMETHEUS", "tcp", "9273", "Vixia Prometheus exporter"),
	}
}

// Default returns a minimal, secure configuration with no interfaces.
func Default() *Config {
	c := &Config{
		Meta: Meta{Schema: SchemaVersion},
		System: System{
			Hostname:   "vixia",
			Domain:     "lan",
			Timezone:   "UTC",
			NTPServers: []string{"0.debian.pool.ntp.org", "1.debian.pool.ntp.org", "2.debian.pool.ntp.org"},
			SSHPort:    22,
			Admin: AdminSettings{
				HTTPSPort:         8443,
				TrustedHosts:      []string{},
				SessionTimeoutMin: 30,
				LockoutAttempts:   5,
				LockoutMinutes:    10,
			},
			Commit: CommitSettings{ConfirmByDefault: true, ConfirmTimeoutMin: 5, MaxVersions: 10},
		},
		Interfaces:    []Interface{},
		Zones:         []Zone{},
		Addresses:     []Address{},
		AddressGroups: []AddressGroup{},
		Services:      PredefinedServices(),
		ServiceGroups: []ServiceGroup{{Name: "WEB", Members: []string{"HTTP", "HTTPS", "QUIC"}, Description: "Web browsing"}},
		Schedules: []Schedule{
			{Name: "workhours", Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "08:00", End: "18:00", Description: "Office hours"},
		},
		Policies: []Policy{},
		NAT:      NAT{SNAT: []SNATRule{}, DNAT: []DNATRule{}},
		Routes:   []Route{},
		DHCP:     DHCP{Servers: []DHCPServer{}, StaticLeases: []StaticLease{}},
		DNS: DNS{
			Enabled:          true,
			Upstreams:        []string{"tls://9.9.9.9#dns.quad9.net", "tls://1.1.1.1#cloudflare-dns.com"},
			Bootstrap:        []string{"9.9.9.9", "1.1.1.1"},
			Strategy:         "failover",
			CacheSize:        10000,
			MinTTL:           0,
			MaxTTL:           86400,
			RegisterDHCP:     true,
			RebindProtection: true,
			QueryLog:         true,
			QueryLogDays:     7,
			Records:          []DNSRecord{},
			Forwarders:       []DNSForward{},
			BypassClients:    []string{},
			Blocking: DNSBlocking{
				Enabled:     true,
				Mode:        "null",
				UpdateHours: 24,
				Lists: []Blocklist{
					{Name: "stevenblack-unified", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Enabled: true},
					{Name: "hagezi-multi", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/multi.txt", Enabled: false},
				},
				Allow: []string{},
				Deny:  []string{},
			},
		},
		WireGuard: []WGTunnel{},
		OpenVPN:   []OpenVPN{},
		IPsec:     []IPsec{},
		Firewall: Firewall{
			LogDefaultDeny:  true,
			LogBackend:      "nflog",
			LogRate:         20,
			FastPath:        true,
			MSSClamp:        true,
			SynFloodProtect: true,
			SynFloodRate:    100,
			StrictRPF:       false,
			IPv6Forwarding:  true,
			ICMPRate:        20,
		},
		Monitoring: Monitoring{
			IntervalSec: 10,
			RawHours:    24,
			MinuteDays:  7,
			FiveMinDays: 30,
			HourDays:    365,
			LogDays:     30,
			LogMaxMB:    2048,
			FlowLog:     false,
			SMART:       true,
			Sessions:    true,
			Notifiers:   []Notifier{},
			Exporters: []Exporter{
				{Name: "prometheus", Enabled: false, Type: "prometheus", Streams: []string{"metrics"}, Address: ":9273", AllowFrom: []string{}},
			},
			Alerts: DefaultAlerts(),
		},
	}
	return c
}

func DefaultAlerts() []Alert {
	a := func(n, m, op string, th float64, f int, sev string) Alert {
		return Alert{Name: n, Enabled: true, Metric: m, Operator: op, Threshold: th, ForSec: f, Severity: sev, Notify: []string{}}
	}
	return []Alert{
		a("cpu-high", "vixia_cpu_usage_percent", ">", 90, 300, "warning"),
		a("memory-high", "vixia_memory_used_percent", ">", 90, 300, "warning"),
		a("temperature-high", "vixia_temperature_celsius", ">", 80, 60, "critical"),
		a("throttled", "vixia_throttled_now", ">", 0, 30, "critical"),
		a("disk-full", "vixia_disk_used_percent", ">", 90, 300, "warning"),
		a("conntrack-full", "vixia_conntrack_used_percent", ">", 90, 120, "critical"),
		a("gateway-down", "vixia_gateway_up", "<", 1, 30, "critical"),
		a("gateway-loss", "vixia_gateway_loss_percent", ">", 20, 120, "warning"),
	}
}

// NIC describes a detected network adapter passed to Init.
type NIC struct {
	Name string // vixia port name (port1, wifi1)
	MAC  string
	WiFi bool
}

// InitOptions describe the first-boot configuration produced by the installer.
type InitOptions struct {
	Hostname string
	Preset   string // mgmt, router, wifi-lan, wg-wan
	NICs     []NIC
	MgmtIf   string
	MgmtMode string // dhcp, static
	MgmtAddr string
	MgmtGW   string
	LANAddr  string // e.g. 192.168.10.1/24
	Timezone string
}
