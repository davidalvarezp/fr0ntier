// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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
		s("PROMETHEUS", "tcp", "9273", "fr0ntier Prometheus exporter"),
	}
}

// Default returns a minimal, secure configuration with no interfaces.
func Default() *Config {
	c := &Config{
		Meta: Meta{Schema: SchemaVersion},
		System: System{
			Hostname:   "fr0ntier",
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
			Update: DefaultUpdateSettings(),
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
		WireGuard:  []WGTunnel{},
		OpenVPN:    []OpenVPN{},
		IPsec:      []IPsec{},
		Users:      []User{},
		UserGroups: []UserGroup{},
		Auth:       DefaultAuth(),
		Email:      EmailServer{Port: 587, Security: "starttls"},
		Proxy:      ReverseProxy{Settings: DefaultProxySettings(), Hosts: []ProxyHost{}},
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

// DefaultProxySettings returns the default reverse proxy settings.
func DefaultProxySettings() ProxySettings {
	return ProxySettings{Interfaces: []string{}, HTTPPort: 80, HTTPSPort: 443}
}

// DefaultAuth returns the default remote-user authentication settings.
func DefaultAuth() AuthSettings {
	return AuthSettings{LockoutAttempts: 5, LockoutMinutes: 15, PasswordMinLength: 8, TOTPIssuer: "fr0ntier",
		EmailCodeLength: 6, EmailCodeTTLSec: 300}
}

// upgrade brings configurations written by older releases to the current
// schema. It is applied every time a configuration is parsed.
// DefaultUpdateSettings: check daily for stable releases, never install on its own.
func DefaultUpdateSettings() UpdateSettings {
	return UpdateSettings{AutoCheck: true, Channel: "stable"}
}

func upgrade(c *Config) {
	if c.Meta.Schema < 2 {
		// 1.0: users, groups, authentication settings, e-mail server and
		// OpenVPN user authentication. Existing servers keep certificate auth.
		if c.Auth == (AuthSettings{}) {
			c.Auth = DefaultAuth()
		}
		if c.Email.Port == 0 {
			c.Email.Port, c.Email.Security = 587, "starttls"
		}
		if c.Proxy.Settings.HTTPPort == 0 {
			c.Proxy.Settings = DefaultProxySettings()
		}
		for i := range c.OpenVPN {
			if c.OpenVPN[i].Auth == "" {
				c.OpenVPN[i].Auth = "certificate"
			}
			if c.OpenVPN[i].SessionHours == 0 {
				c.OpenVPN[i].SessionHours = 8
			}
		}
		c.Meta.Schema = 2
	}
	if c.Meta.Schema < 3 {
		// 1.0.2: built-in updater.
		if c.System.Update.Channel == "" {
			c.System.Update = DefaultUpdateSettings()
		}
		c.Meta.Schema = 3
	}
}

func DefaultAlerts() []Alert {
	a := func(n, m, op string, th float64, f int, sev string) Alert {
		return Alert{Name: n, Enabled: true, Metric: m, Operator: op, Threshold: th, ForSec: f, Severity: sev, Notify: []string{}}
	}
	return []Alert{
		a("cpu-high", "fr0ntier_cpu_usage_percent", ">", 90, 300, "warning"),
		a("memory-high", "fr0ntier_memory_used_percent", ">", 90, 300, "warning"),
		a("temperature-high", "fr0ntier_temperature_celsius", ">", 80, 60, "critical"),
		a("throttled", "fr0ntier_throttled_now", ">", 0, 30, "critical"),
		a("disk-full", "fr0ntier_disk_used_percent", ">", 90, 300, "warning"),
		a("conntrack-full", "fr0ntier_conntrack_used_percent", ">", 90, 120, "critical"),
		a("gateway-down", "fr0ntier_gateway_up", "<", 1, 30, "critical"),
		a("gateway-loss", "fr0ntier_gateway_loss_percent", ">", 20, 120, "warning"),
	}
}

// NIC describes a detected network adapter passed to Init.
type NIC struct {
	Name string // fr0ntier port name (port1, wifi1)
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
	// Trusted adds management sources to the private networks that are
	// always trusted (e.g. the public address the installer runs from).
	Trusted []string
	// NoWANAdmin: the WAN only answers ping (images: the admin is on the LAN).
	NoWANAdmin bool
}

// PrivateNetworks are trusted for HTTPS/SSH administration on a new
// installation: the web interface and SSH are never reachable from the
// Internet unless the administrator adds other sources.
func PrivateNetworks() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}
}

// Init builds an initial configuration. The management interface keeps
// HTTPS/SSH/ping access so the installer never locks the administrator out.
func Init(o InitOptions) (*Config, error) {
	c := Default()
	if o.Hostname != "" {
		c.System.Hostname = o.Hostname
	}
	if o.Timezone != "" {
		c.System.Timezone = o.Timezone
	}
	if o.LANAddr == "" {
		o.LANAddr = "192.168.10.1/24"
	}
	if o.MgmtMode == "" {
		o.MgmtMode = "dhcp"
	}
	for _, n := range o.NICs {
		it := Interface{Name: n.Name, Type: IfPhysical, MAC: strings.ToLower(n.MAC), Enabled: true, Role: "undefined", Mode: "none",
			Addresses: []string{}, AllowAccess: []string{}, Members: []string{}, IPv6Mode: "none",
			Monitor: GatewayMonitor{IntervalSec: 5, FailCount: 3}}
		if n.WiFi {
			it.Type = IfWiFi
			it.WiFi = WiFi{Mode: "ap", Security: "wpa2", Country: "ES", Band: "2.4", Channel: 6}
			it.Enabled = false
		}
		c.Interfaces = append(c.Interfaces, it)
	}
	find := func(name string) *Interface {
		for i := range c.Interfaces {
			if c.Interfaces[i].Name == name {
				return &c.Interfaces[i]
			}
		}
		return nil
	}
	firstOf := func(wifi bool, skip string) *Interface {
		for i := range c.Interfaces {
			if (c.Interfaces[i].Type == IfWiFi) == wifi && c.Interfaces[i].Name != skip {
				return &c.Interfaces[i]
			}
		}
		return nil
	}
	setMgmt := func(it *Interface, role string) {
		it.Role = role
		it.Enabled = true
		it.Mode = o.MgmtMode
		if o.MgmtMode == "static" {
			it.Addresses = []string{o.MgmtAddr}
			it.Gateway = o.MgmtGW
		}
		it.AllowAccess = []string{"https", "ssh", "ping"}
		if role == "wan" && o.NoWANAdmin {
			it.AllowAccess = []string{"ping"}
		}
	}
	lan := func(it *Interface) {
		it.Role = "lan"
		it.Enabled = true
		it.Mode = "static"
		it.Addresses = []string{o.LANAddr}
		it.AllowAccess = []string{"https", "ssh", "ping", "dns", "dhcp", "ntp"}
		start, end, gw, err := dhcpRange(o.LANAddr)
		if err == nil {
			c.DHCP.Servers = append(c.DHCP.Servers, DHCPServer{Interface: it.Name, Enabled: true, RangeStart: start, RangeEnd: end,
				LeaseTime: "12h", Gateway: gw, DNSServers: []string{gw}, Domain: c.System.Domain, NTPServers: []string{gw}, Options: []string{}})
		}
	}
	mgmt := find(o.MgmtIf)
	if mgmt == nil && len(c.Interfaces) > 0 {
		mgmt = firstOf(false, "")
	}
	switch o.Preset {
	case "router": // mgmt NIC = WAN (DHCP from upstream), second NIC = LAN
		if mgmt == nil {
			return nil, fmt.Errorf("preset router needs at least one ethernet port")
		}
		setMgmt(mgmt, "wan")
		mgmt.Monitor = GatewayMonitor{Enabled: true, Target: "9.9.9.9", IntervalSec: 5, FailCount: 3}
		l := firstOf(false, mgmt.Name)
		if l == nil {
			return nil, fmt.Errorf("preset router needs a second ethernet port")
		}
		lan(l)
		c.Zones = append(c.Zones, Zone{Name: "WAN", Interfaces: []string{mgmt.Name}, IntraZone: "deny"}, Zone{Name: "LAN", Interfaces: []string{l.Name}, IntraZone: "allow"})
		c.Policies = append(c.Policies, Policy{ID: 1, Name: "LAN-to-Internet", Enabled: true, SrcIntf: []string{"LAN"}, DstIntf: []string{"WAN"},
			SrcAddr: []string{"all"}, DstAddr: []string{"all"}, Service: []string{"ALL"}, Schedule: "always", Action: "accept", Log: true, NAT: true})
	case "wifi-lan": // ethernet = WAN, onboard Wi-Fi = LAN access point
		if mgmt == nil {
			return nil, fmt.Errorf("preset wifi-lan needs an ethernet port")
		}
		setMgmt(mgmt, "wan")
		mgmt.Monitor = GatewayMonitor{Enabled: true, Target: "9.9.9.9", IntervalSec: 5, FailCount: 3}
		w := firstOf(true, "")
		if w == nil {
			return nil, fmt.Errorf("preset wifi-lan needs a Wi-Fi adapter")
		}
		lan(w)
		w.WiFi.SSID = "fr0ntier"
		w.WiFi.PSK = "change-me-now"
		c.Zones = append(c.Zones, Zone{Name: "WAN", Interfaces: []string{mgmt.Name}, IntraZone: "deny"}, Zone{Name: "LAN", Interfaces: []string{w.Name}, IntraZone: "allow"})
		c.Policies = append(c.Policies, Policy{ID: 1, Name: "LAN-to-Internet", Enabled: true, SrcIntf: []string{"LAN"}, DstIntf: []string{"WAN"},
			SrcAddr: []string{"all"}, DstAddr: []string{"all"}, Service: []string{"ALL"}, Schedule: "always", Action: "accept", Log: true, NAT: true})
	case "wg-wan": // single NIC is LAN; WireGuard tunnel to a VPS becomes the WAN
		if mgmt == nil {
			return nil, fmt.Errorf("preset wg-wan needs an ethernet port")
		}
		setMgmt(mgmt, "lan")
		mgmt.AllowAccess = []string{"https", "ssh", "ping", "dns", "ntp"}
		c.WireGuard = append(c.WireGuard, WGTunnel{Name: "wgwan", Enabled: false, Description: "WAN tunnel to VPS (fill peer and enable)",
			ListenPort: 51820, Addresses: []string{"10.200.0.2/24"}, MTU: 1420, Role: "wan", DefaultRoute: true, Metric: 10,
			Underlay: mgmt.Name, AllowAccess: []string{"ping"}, ClientDNS: []string{},
			Peers: []WGPeer{{Name: "vps", Enabled: true, Endpoint: "vps.example.com:51820", AllowedIPs: []string{"0.0.0.0/0"}, Keepalive: 25}}})
		c.Zones = append(c.Zones, Zone{Name: "LAN", Interfaces: []string{mgmt.Name}, IntraZone: "allow"}, Zone{Name: "WAN", Interfaces: []string{"wgwan"}, IntraZone: "deny"})
		c.Policies = append(c.Policies, Policy{ID: 1, Name: "LAN-to-Internet-via-WG", Enabled: true, SrcIntf: []string{"LAN"}, DstIntf: []string{"WAN"},
			SrcAddr: []string{"all"}, DstAddr: []string{"all"}, Service: []string{"ALL"}, Schedule: "always", Action: "accept", Log: true, NAT: true})
	default: // "mgmt": keep current addressing, no forwarding yet
		if mgmt != nil {
			setMgmt(mgmt, "mgmt")
		}
	}
	seen := map[string]bool{}
	c.System.Admin.TrustedHosts = []string{}
	for _, t := range append(PrivateNetworks(), o.Trusted...) {
		if t = strings.TrimSpace(t); t != "" && !seen[t] {
			seen[t] = true
			c.System.Admin.TrustedHosts = append(c.System.Admin.TrustedHosts, t)
		}
	}
	return c, nil
}

// dhcpRange derives a pool (.100-.200 style) and the gateway from an interface CIDR.
func dhcpRange(cidr string) (start, end, gw string, err error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() {
		return "", "", "", fmt.Errorf("need IPv4 CIDR")
	}
	gw = p.Addr().String()
	base := p.Masked().Addr().As4()
	size := uint32(1) << (32 - p.Bits())
	if size < 8 {
		return "", "", "", fmt.Errorf("subnet too small")
	}
	b := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	lo, hi := b+size/2-size/4+1, b+size-2
	if size >= 256 {
		lo, hi = b+100, b+200
	}
	u := func(v uint32) string {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
	}
	return u(lo), u(hi), gw, nil
}
