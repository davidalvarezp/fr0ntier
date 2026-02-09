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
