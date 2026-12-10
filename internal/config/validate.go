// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// FieldError is a validation error bound to a JSON path.
type FieldError struct {
	Path string `json:"path"`
	Msg  string `json:"message"`
}

func (e FieldError) Error() string { return e.Path + ": " + e.Msg }

type Errors []FieldError

func (e Errors) Error() string {
	var s []string
	for _, x := range e {
		s = append(s, x.Error())
	}
	return strings.Join(s, "; ")
}

var (
	reIfName   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,14}$`)
	reObjName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:+-]{0,62}$`)
	reHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reDomain   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reMAC      = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	reHHMM     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	reLease    = regexp.MustCompile(`^([0-9]+[smhd]?|infinite)$`)
	reUserName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	reGroup    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,30}$`)
	reEmail    = regexp.MustCompile(`^[^\s@<>",;]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	reDate     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reFQDN     = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
)

var (
	validRoles   = set("wan", "lan", "dmz", "mgmt", "vpn", "undefined", "")
	validAccess  = set("https", "ssh", "ping", "dns", "dhcp", "ntp", "prometheus")
	validDays    = set("mon", "tue", "wed", "thu", "fri", "sat", "sun")
	validRRTypes = set("A", "AAAA", "CNAME", "TXT", "MX", "PTR", "SRV")
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range v {
		m[x] = true
	}
	return m
}

type validator struct {
	c    *Config
	errs Errors
}

func (v *validator) add(path, f string, a ...any) {
	v.errs = append(v.errs, FieldError{path, fmt.Sprintf(f, a...)})
}

// Validate performs full semantic validation. A nil result means the
// configuration can be committed.
func Validate(c *Config) Errors {
	v := &validator{c: c}
	v.system()
	v.interfaces()
	v.zones()
	v.objects()
	v.policies()
	v.nat()
	v.routes()
	v.dhcp()
	v.dns()
	v.vpn()
	v.users()
	v.proxy()
	v.firewall()
	v.monitoring()
	return v.errs
}

func (v *validator) system() {
	s := v.c.System
	if !reHostname.MatchString(s.Hostname) {
		v.add("system.hostname", "must be a valid lowercase hostname")
	}
	if s.Domain != "" && !reDomain.MatchString(s.Domain) {
		v.add("system.domain", "invalid domain")
	}
	if s.Admin.HTTPSPort < 1 || s.Admin.HTTPSPort > 65535 {
		v.add("system.admin.https_port", "must be 1-65535")
	}
	if s.SSHPort < 1 || s.SSHPort > 65535 {
		v.add("system.ssh_port", "must be 1-65535")
	}
	for i, h := range s.Admin.TrustedHosts {
		if _, err := ParseAddrValue(h); err != nil {
			v.add(fmt.Sprintf("system.admin.trusted_hosts[%d]", i), "%v", err)
		}
	}
	if s.Admin.SessionTimeoutMin < 1 || s.Admin.SessionTimeoutMin > 1440 {
		v.add("system.admin.session_timeout_min", "must be 1-1440")
	}
	if s.Commit.MaxVersions < 1 || s.Commit.MaxVersions > 50 {
		v.add("system.commit.max_versions", "must be 1-50")
	}
	if s.Commit.ConfirmTimeoutMin < 1 || s.Commit.ConfirmTimeoutMin > 120 {
		v.add("system.commit.confirm_timeout_min", "must be 1-120")
	}
	if s.Update.Channel != "stable" && s.Update.Channel != "beta" {
		v.add("system.update.channel", "must be stable or beta")
	}
}

func (v *validator) interfaces() {
	names := map[string]bool{}
	reserved := set("any", "lo", "all")
	for _, ii := range v.c.AllInterfaces() {
		if names[ii.Name] {
			v.add("interfaces", "duplicate interface name %q", ii.Name)
		}
		names[ii.Name] = true
		if reserved[ii.Name] || !reIfName.MatchString(ii.Name) {
			v.add("interfaces", "invalid interface name %q (lowercase, max 15 chars)", ii.Name)
		}
		if !validRoles[ii.Role] {
			v.add("interfaces."+ii.Name+".role", "invalid role %q", ii.Role)
		}
		for _, a := range ii.Access {
			if !validAccess[a] {
				v.add("interfaces."+ii.Name+".allow_access", "unknown access %q", a)
			}
		}
	}
	macs := map[string]string{}
	for idx, it := range v.c.Interfaces {
		p := fmt.Sprintf("interfaces[%d]", idx)
		switch it.Type {
		case IfPhysical, IfWiFi:
			if !reMAC.MatchString(it.MAC) {
				v.add(p+".mac", "physical interfaces need a lowercase MAC address")
			} else if o, ok := macs[it.MAC]; ok {
				v.add(p+".mac", "MAC already used by %s", o)
			}
			macs[it.MAC] = it.Name
		case IfVLAN:
			par := v.c.Interface(it.Parent)
			if par == nil || par.Type == IfVLAN {
				v.add(p+".parent", "parent must be an existing non-VLAN interface")
			}
			if it.VLANID < 1 || it.VLANID > 4094 {
				v.add(p+".vlan_id", "must be 1-4094")
			}
		case IfBridge:
			for _, m := range it.Members {
				mi := v.c.Interface(m)
				if mi == nil || m == it.Name || mi.Type == IfBridge {
					v.add(p+".members", "invalid bridge member %q", m)
				} else if mi.Mode != "none" && mi.Mode != "" {
					v.add(p+".members", "member %q must have mode none", m)
				}
			}
		default:
			v.add(p+".type", "unknown type %q", it.Type)
		}
		switch it.Mode {
		case "static":
			if len(it.Addresses) == 0 {
				v.add(p+".addresses", "static mode needs at least one address")
			}
		case "dhcp", "none", "":
		default:
			v.add(p+".mode", "must be static, dhcp or none")
		}
		var nets []netip.Prefix
		for j, a := range it.Addresses {
			pr, err := netip.ParsePrefix(a)
			if err != nil {
				v.add(fmt.Sprintf("%s.addresses[%d]", p, j), "expected CIDR like 192.168.1.1/24")
				continue
			}
			nets = append(nets, pr)
		}
		if it.Gateway != "" {
			gw, err := netip.ParseAddr(it.Gateway)
			if err != nil || !gw.Is4() {
				v.add(p+".gateway", "invalid IPv4 gateway")
			} else if it.Mode == "static" {
				ok := false
				for _, n := range nets {
					if n.Contains(gw) {
						ok = true
					}
				}
				if !ok {
					v.add(p+".gateway", "gateway is not inside any interface subnet")
				}
			}
		}
		if it.Gateway6 != "" {
			if a, err := netip.ParseAddr(it.Gateway6); err != nil || !a.Is6() {
				v.add(p+".gateway6", "invalid IPv6 gateway")
			}
		}
		if !set("", "none", "static", "slaac", "dhcpv6")[it.IPv6Mode] {
			v.add(p+".ipv6_mode", "must be none, static, slaac or dhcpv6")
		}
		if it.MTU != 0 && (it.MTU < 576 || it.MTU > 9216) {
			v.add(p+".mtu", "must be 576-9216")
		}
		if it.Type == IfWiFi && it.Enabled {
			w := it.WiFi
			if w.Mode != "ap" && w.Mode != "client" {
				v.add(p+".wifi.mode", "must be ap or client")
			}
			if l := len(w.SSID); l < 1 || l > 32 {
				v.add(p+".wifi.ssid", "SSID must be 1-32 characters")
			}
			if l := len(w.PSK); l < 8 || l > 63 {
				v.add(p+".wifi.psk", "passphrase must be 8-63 characters")
			}
			if w.Mode == "ap" && len(w.Country) != 2 {
				v.add(p+".wifi.country", "two-letter country code required")
			}
		}
		if it.Monitor.Enabled {
			if _, err := netip.ParseAddr(it.Monitor.Target); err != nil {
				v.add(p+".monitor.target", "monitor target must be an IP")
			}
		}
	}
}

func (v *validator) zones() {
	member := map[string]string{}
	for i, z := range v.c.Zones {
		p := fmt.Sprintf("zones[%d]", i)
		if !reObjName.MatchString(z.Name) || strings.EqualFold(z.Name, "any") {
			v.add(p+".name", "invalid zone name")
		}
		if v.c.Iface(z.Name) != nil {
			v.add(p+".name", "zone name collides with an interface")
		}
		for _, m := range z.Interfaces {
			if v.c.Iface(m) == nil {
				v.add(p+".interfaces", "unknown interface %q", m)
			}
			if o, ok := member[m]; ok {
				v.add(p+".interfaces", "%q already belongs to zone %s", m, o)
			}
			member[m] = z.Name
		}
		if !set("", "allow", "deny")[z.IntraZone] {
			v.add(p+".intrazone", "must be allow or deny")
		}
	}
	for i := range v.c.Zones {
		for j := i + 1; j < len(v.c.Zones); j++ {
			if v.c.Zones[i].Name == v.c.Zones[j].Name {
				v.add("zones", "duplicate zone %q", v.c.Zones[i].Name)
			}
		}
	}
}

func (v *validator) objects() {
	names := map[string]bool{"all": true}
	for i, a := range v.c.Addresses {
		p := fmt.Sprintf("addresses[%d]", i)
		if !reObjName.MatchString(a.Name) || names[a.Name] {
			v.add(p+".name", "invalid or duplicate name %q", a.Name)
		}
		names[a.Name] = true
		switch a.Type {
		case "subnet", "range":
			if _, err := ParseAddrValue(a.Value); err != nil {
				v.add(p+".value", "%v", err)
			}
		case "fqdn":
			if !reFQDN.MatchString(a.Value) || strings.HasPrefix(a.Value, "*") {
				v.add(p+".value", "invalid FQDN")
			}
		default:
			v.add(p+".type", "must be subnet, range or fqdn")
		}
	}
	for i, g := range v.c.AddressGroups {
		p := fmt.Sprintf("address_groups[%d]", i)
		if !reObjName.MatchString(g.Name) || names[g.Name] {
			v.add(p+".name", "invalid or duplicate name %q", g.Name)
		}
		names[g.Name] = true
		if len(g.Members) == 0 {
			v.add(p+".members", "group needs members")
		}
		if _, err := v.c.ResolveAddrs([]string{g.Name}); err != nil {
			v.add(p+".members", "%v", err)
		}
	}
	snames := map[string]bool{}
	for i, s := range v.c.Services {
		p := fmt.Sprintf("services[%d]", i)
		if !reObjName.MatchString(s.Name) || snames[s.Name] {
			v.add(p+".name", "invalid or duplicate name %q", s.Name)
		}
		snames[s.Name] = true
		switch s.Protocol {
		case "tcp", "udp", "tcp/udp":
			pr, err := ParsePorts(s.Ports)
			if err != nil {
				v.add(p+".ports", "%v", err)
			} else if len(pr) == 0 {
				v.add(p+".ports", "ports required")
			}
		case "icmp", "icmpv6":
		case "ip":
			if s.ProtoNumber < 0 || s.ProtoNumber > 255 {
				v.add(p+".proto_number", "must be 0-255")
			}
		default:
			v.add(p+".protocol", "must be tcp, udp, tcp/udp, icmp, icmpv6 or ip")
		}
	}
	for i, g := range v.c.ServiceGroups {
		p := fmt.Sprintf("service_groups[%d]", i)
		if !reObjName.MatchString(g.Name) || snames[g.Name] {
			v.add(p+".name", "invalid or duplicate name %q", g.Name)
		}
		snames[g.Name] = true
		if _, _, err := v.c.ResolveServices([]string{g.Name}); err != nil {
			v.add(p+".members", "%v", err)
		}
	}
	sch := map[string]bool{"always": true}
	for i, s := range v.c.Schedules {
		p := fmt.Sprintf("schedules[%d]", i)
		if !reObjName.MatchString(s.Name) || sch[s.Name] {
			v.add(p+".name", "invalid or duplicate name %q", s.Name)
		}
		sch[s.Name] = true
		for _, d := range s.Days {
			if !validDays[d] {
				v.add(p+".days", "invalid day %q", d)
			}
		}
		if !reHHMM.MatchString(s.Start) || !reHHMM.MatchString(s.End) {
			v.add(p, "start/end must be HH:MM")
		}
	}
}

func (v *validator) policies() {
	ids := map[int]bool{}
	for i, pol := range v.c.Policies {
		p := fmt.Sprintf("policies[%d]", i)
		if pol.ID <= 0 || ids[pol.ID] {
			v.add(p+".id", "id must be unique and > 0")
		}
		ids[pol.ID] = true
		if _, _, err := v.c.ResolveIntfs(pol.SrcIntf); err != nil {
			v.add(p+".src_intf", "%v", err)
		}
		if _, _, err := v.c.ResolveIntfs(pol.DstIntf); err != nil {
			v.add(p+".dst_intf", "%v", err)
		}
		if _, err := v.c.ResolveAddrs(pol.SrcAddr); err != nil {
			v.add(p+".src_addr", "%v", err)
		}
		if _, err := v.c.ResolveAddrs(pol.DstAddr); err != nil {
			v.add(p+".dst_addr", "%v", err)
		}
		if _, _, err := v.c.ResolveServices(pol.Service); err != nil {
			v.add(p+".service", "%v", err)
		}
		if pol.Schedule != "" && pol.Schedule != "always" && v.c.Schedule(pol.Schedule) == nil {
			v.add(p+".schedule", "unknown schedule %q", pol.Schedule)
		}
		if !set("accept", "deny", "reject")[pol.Action] {
			v.add(p+".action", "must be accept, deny or reject")
		}
		if pol.NAT && pol.Action != "accept" {
			v.add(p+".nat", "NAT only applies to accept policies")
		}
		for _, g := range pol.Groups {
			if v.c.UserGroup(g) == nil {
				v.add(p+".groups", "unknown user group %q", g)
			}
		}
	}
}

func (v *validator) nat() {
	ids := map[int]bool{}
	for i, r := range v.c.NAT.SNAT {
		p := fmt.Sprintf("nat.snat[%d]", i)
		if r.ID <= 0 || ids[r.ID] {
			v.add(p+".id", "id must be unique and > 0")
		}
		ids[r.ID] = true
		if _, _, err := v.c.ResolveIntfs(r.OutIntf); err != nil {
			v.add(p+".out_intf", "%v", err)
		}
		if _, err := v.c.ResolveAddrs(r.SrcAddr); err != nil {
			v.add(p+".src_addr", "%v", err)
		}
		if _, err := v.c.ResolveAddrs(r.DstAddr); err != nil {
			v.add(p+".dst_addr", "%v", err)
		}
		switch r.Translation {
		case "masquerade", "none":
		case "snat":
			if a, err := netip.ParseAddr(r.ToAddress); err != nil || !a.Is4() {
				v.add(p+".to_address", "SNAT needs an IPv4 address")
			}
		default:
			v.add(p+".translation", "must be masquerade, snat or none")
		}
	}
	ids = map[int]bool{}
	for i, r := range v.c.NAT.DNAT {
		p := fmt.Sprintf("nat.dnat[%d]", i)
		if r.ID <= 0 || ids[r.ID] {
			v.add(p+".id", "id must be unique and > 0")
		}
		ids[r.ID] = true
		if _, _, err := v.c.ResolveIntfs(r.InIntf); err != nil {
			v.add(p+".in_intf", "%v", err)
		}
		if !set("tcp", "udp", "tcp/udp")[r.Protocol] {
			v.add(p+".protocol", "must be tcp, udp or tcp/udp")
		}
		ext, err := ParsePorts(r.ExtPort)
		if err != nil || len(ext) != 1 {
			v.add(p+".ext_port", "single port or range required")
		}
		if r.IntPort != "" {
			in, err := ParsePorts(r.IntPort)
			if err != nil || len(in) != 1 {
				v.add(p+".int_port", "single port or range required")
			} else if len(ext) == 1 && in[0].Lo != in[0].Hi && r.IntPort != r.ExtPort {
				v.add(p+".int_port", "port ranges cannot be translated: leave internal port empty or use the same range")
			}
		}
		if a, err := netip.ParseAddr(r.IntAddress); err != nil || !a.Is4() {
			v.add(p+".int_address", "internal IPv4 address required")
		}
		if r.ExtAddress != "" {
			if _, err := netip.ParseAddr(r.ExtAddress); err != nil {
				v.add(p+".ext_address", "invalid address")
			}
		}
		if _, err := v.c.ResolveAddrs(r.SrcAddr); err != nil {
			v.add(p+".src_addr", "%v", err)
		}
	}
}

func (v *validator) routes() {
	names := map[string]bool{}
	for i, r := range v.c.Routes {
		p := fmt.Sprintf("routes[%d]", i)
		if !reObjName.MatchString(r.Name) || names[r.Name] {
			v.add(p+".name", "invalid or duplicate name")
		}
		names[r.Name] = true
		dst, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			v.add(p+".destination", "CIDR required")
		}
		switch r.Type {
		case "", "unicast":
			if r.Interface == "" {
				v.add(p+".interface", "outgoing interface required")
			} else if v.c.Iface(r.Interface) == nil {
				v.add(p+".interface", "unknown interface %q", r.Interface)
			}
			if r.Gateway != "" {
				gw, err := netip.ParseAddr(r.Gateway)
				if err != nil || (dst.IsValid() && gw.Is4() != dst.Addr().Is4()) {
					v.add(p+".gateway", "gateway must be an IP of the same family")
				}
			}
		case "blackhole", "unreachable":
		default:
			v.add(p+".type", "must be unicast, blackhole or unreachable")
		}
		if r.Metric < 0 {
			v.add(p+".metric", "must be >= 0")
		}
	}
}

func (v *validator) dhcp() {
	ifs := map[string]bool{}
	for i, s := range v.c.DHCP.Servers {
		p := fmt.Sprintf("dhcp.servers[%d]", i)
		if ifs[s.Interface] {
			v.add(p+".interface", "only one DHCP server per interface")
		}
		ifs[s.Interface] = true
		var net4 netip.Prefix
		for _, pr := range v.c.IfacePrefixes(s.Interface) {
			if pr.Addr().Is4() {
				net4 = pr.Masked()
				break
			}
		}
		if !net4.IsValid() {
			v.add(p+".interface", "interface %q has no static IPv4 address", s.Interface)
			continue
		}
		a, e1 := netip.ParseAddr(s.RangeStart)
		b, e2 := netip.ParseAddr(s.RangeEnd)
		if e1 != nil || e2 != nil || !net4.Contains(a) || !net4.Contains(b) || b.Less(a) {
			v.add(p+".range_start", "range must be inside %s and start <= end", net4)
		}
		if !reLease.MatchString(s.LeaseTime) {
			v.add(p+".lease_time", "e.g. 12h, 3600, infinite")
		}
		for _, d := range append(append([]string{}, s.DNSServers...), s.NTPServers...) {
			if _, err := netip.ParseAddr(d); err != nil {
				v.add(p, "invalid server address %q", d)
			}
		}
		if s.Gateway != "" {
			if _, err := netip.ParseAddr(s.Gateway); err != nil {
				v.add(p+".gateway", "invalid gateway")
			}
		}
	}
	macs, ips := map[string]bool{}, map[string]bool{}
	for i, l := range v.c.DHCP.StaticLeases {
		p := fmt.Sprintf("dhcp.static_leases[%d]", i)
		if !reHostname.MatchString(l.Name) {
			v.add(p+".name", "hostname required")
		}
		if !reMAC.MatchString(strings.ToLower(l.MAC)) || macs[l.MAC] {
			v.add(p+".mac", "invalid or duplicate MAC")
		}
		if a, err := netip.ParseAddr(l.IP); err != nil || !a.Is4() || ips[l.IP] {
			v.add(p+".ip", "invalid or duplicate IPv4")
		}
		macs[l.MAC], ips[l.IP] = true, true
	}
}

// ValidUpstream checks the syntax of a DNS upstream specification.
func ValidUpstream(u string) error {
	switch {
	case strings.HasPrefix(u, "https://"):
		if _, err := url.Parse(u); err != nil {
			return err
		}
		return nil
	case strings.HasPrefix(u, "tls://"), strings.HasPrefix(u, "udp://"), strings.HasPrefix(u, "tcp://"):
		rest := u[6:]
		host := strings.SplitN(rest, "#", 2)[0]
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
			return fmt.Errorf("upstream %q: host must be an IP (use #sni for TLS name)", u)
		}
		return nil
	default:
		h := u
		if hh, _, err := net.SplitHostPort(u); err == nil {
			h = hh
		}
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err != nil {
			return fmt.Errorf("upstream %q: expected IP, udp://, tcp://, tls:// or https://", u)
		}
	}
	return nil
}

func (v *validator) dns() {
	d := v.c.DNS
	if d.Enabled && len(d.Upstreams) == 0 {
		v.add("dns.upstreams", "at least one upstream required")
	}
	for i, u := range d.Upstreams {
		if err := ValidUpstream(u); err != nil {
			v.add(fmt.Sprintf("dns.upstreams[%d]", i), "%v", err)
		}
	}
	for i, b := range d.Bootstrap {
		if _, err := netip.ParseAddr(b); err != nil {
			v.add(fmt.Sprintf("dns.bootstrap[%d]", i), "must be an IP")
		}
	}
	if !set("failover", "parallel", "round-robin")[d.Strategy] {
		v.add("dns.strategy", "must be failover, parallel or round-robin")
	}
	if d.CacheSize < 0 || d.CacheSize > 1000000 {
		v.add("dns.cache_size", "must be 0-1000000")
	}
	ids := map[int]bool{}
	for i, r := range d.Records {
		p := fmt.Sprintf("dns.records[%d]", i)
		if r.ID <= 0 || ids[r.ID] {
			v.add(p+".id", "id must be unique")
		}
		ids[r.ID] = true
		if !reFQDN.MatchString(r.Name) {
			v.add(p+".name", "invalid name")
		}
		if !validRRTypes[r.Type] {
			v.add(p+".type", "unsupported type")
		}
		switch r.Type {
		case "A":
			if a, err := netip.ParseAddr(r.Value); err != nil || !a.Is4() {
				v.add(p+".value", "IPv4 required")
			}
		case "AAAA":
			if a, err := netip.ParseAddr(r.Value); err != nil || !a.Is6() {
				v.add(p+".value", "IPv6 required")
			}
		case "CNAME", "PTR":
			if !reFQDN.MatchString(r.Value) {
				v.add(p+".value", "hostname required")
			}
		case "MX":
			if f := strings.Fields(r.Value); len(f) != 2 {
				v.add(p+".value", `format "10 mail.example.com"`)
			}
		case "SRV":
			if f := strings.Fields(r.Value); len(f) != 4 {
				v.add(p+".value", `format "priority weight port target"`)
			}
		}
	}
	for i, f := range d.Forwarders {
		p := fmt.Sprintf("dns.forwarders[%d]", i)
		if !reFQDN.MatchString(f.Name) {
			v.add(p+".name", "domain required")
		}
		if len(f.Servers) == 0 {
			v.add(p+".servers", "server required")
		}
		for _, s := range f.Servers {
			if err := ValidUpstream(s); err != nil {
				v.add(p+".servers", "%v", err)
			}
		}
	}
	if !set("null", "nxdomain", "refused")[d.Blocking.Mode] {
		v.add("dns.blocking.mode", "must be null, nxdomain or refused")
	}
	names := map[string]bool{}
	for i, l := range d.Blocking.Lists {
		p := fmt.Sprintf("dns.blocking.lists[%d]", i)
		if !reObjName.MatchString(l.Name) || names[l.Name] {
			v.add(p+".name", "invalid or duplicate name")
		}
		names[l.Name] = true
		if u, err := url.Parse(l.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "file") {
			v.add(p+".url", "http(s):// or file:// URL required")
		}
	}
	for i, c := range d.BypassClients {
		if _, err := ParseAddrValue(c); err != nil {
			v.add(fmt.Sprintf("dns.bypass_clients[%d]", i), "%v", err)
		}
	}
}

// ValidWGKey checks a base64 Curve25519 key.
func ValidWGKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

func (v *validator) vpn() {
	ports := map[string]string{}
	usePort := func(path, proto string, port int) {
		k := fmt.Sprintf("%s/%d", proto, port)
		if o, ok := ports[k]; ok {
			v.add(path, "port %s already used by %s", k, o)
		}
		ports[k] = path
	}
	for i, w := range v.c.WireGuard {
		p := fmt.Sprintf("wireguard[%d]", i)
		if w.Enabled && !ValidWGKey(w.PrivateKey) {
			v.add(p+".private_key", "valid WireGuard private key required (generate one)")
		}
		if w.ListenPort < 0 || w.ListenPort > 65535 {
			v.add(p+".listen_port", "must be 0-65535")
		} else if w.ListenPort > 0 {
			usePort(p+".listen_port", "udp", w.ListenPort)
		}
		for _, a := range w.Addresses {
			if _, err := netip.ParsePrefix(a); err != nil {
				v.add(p+".addresses", "invalid CIDR %q", a)
			}
		}
		if w.DefaultRoute && w.Underlay != "" && v.c.Interface(w.Underlay) == nil {
			v.add(p+".underlay", "unknown underlay interface")
		}
		pn := map[string]bool{}
		for j, peer := range w.Peers {
			pp := fmt.Sprintf("%s.peers[%d]", p, j)
			if peer.Name == "" || pn[peer.Name] {
				v.add(pp+".name", "unique name required")
			}
			pn[peer.Name] = true
			if w.Enabled && peer.Enabled && !ValidWGKey(peer.PublicKey) {
				v.add(pp+".public_key", "valid public key required")
			}
			if peer.PresharedKey != "" && !ValidWGKey(peer.PresharedKey) {
				v.add(pp+".preshared_key", "invalid preshared key")
			}
			for _, a := range peer.AllowedIPs {
				if _, err := netip.ParsePrefix(a); err != nil {
					v.add(pp+".allowed_ips", "invalid CIDR %q", a)
				}
			}
			if peer.Endpoint != "" {
				if _, _, err := net.SplitHostPort(peer.Endpoint); err != nil {
					v.add(pp+".endpoint", "host:port required")
				}
			}
		}
		if w.DefaultRoute && w.Enabled {
			hasEP := false
			for _, peer := range w.Peers {
				if peer.Enabled && peer.Endpoint != "" {
					hasEP = true
				}
			}
			if !hasEP {
				v.add(p+".peers", "default-route tunnel needs a peer with endpoint")
			}
		}
	}
	for i, o := range v.c.OpenVPN {
		p := fmt.Sprintf("openvpn[%d]", i)
		switch o.Mode {
		case "server":
			if !set("udp", "tcp")[o.Proto] {
				v.add(p+".proto", "must be udp or tcp")
			}
			if o.Port < 1 || o.Port > 65535 {
				v.add(p+".port", "must be 1-65535")
			} else {
				usePort(p+".port", o.Proto, o.Port)
			}
			if pr, err := netip.ParsePrefix(o.Network); err != nil || !pr.Addr().Is4() || pr.Bits() > 29 {
				v.add(p+".network", "IPv4 tunnel network (/29 or larger) required")
			}
			for _, r := range o.PushRoutes {
				if _, err := netip.ParsePrefix(r); err != nil {
					v.add(p+".push_routes", "invalid CIDR %q", r)
				}
			}
			cn := map[string]bool{}
			for _, c := range o.Clients {
				if !reHostname.MatchString(c.Name) || cn[c.Name] {
					v.add(p+".clients", "invalid or duplicate client %q", c.Name)
				}
				cn[c.Name] = true
			}
			if !set("certificate", "password", "certificate+password")[o.Auth] {
				v.add(p+".auth", "must be certificate, password or certificate+password")
			}
			for _, g := range o.UserGroups {
				if v.c.UserGroup(g) == nil {
					v.add(p+".user_groups", "unknown user group %q", g)
				}
			}
			if o.SessionHours < 1 || o.SessionHours > 720 {
				v.add(p+".session_hours", "must be 1-720 hours")
			}
		case "client":
			if o.Enabled && !strings.Contains(o.ClientConfig, "remote ") {
				v.add(p+".client_config", "paste a complete client .ovpn profile")
			}
		default:
			v.add(p+".mode", "must be server or client")
		}
	}
	ifids := map[int]bool{}
	for i, s := range v.c.IPsec {
		p := fmt.Sprintf("ipsec[%d]", i)
		if s.IfID <= 0 || ifids[s.IfID] {
			v.add(p+".if_id", "unique interface id > 0 required")
		}
		ifids[s.IfID] = true
		if s.RemoteAddress == "" {
			v.add(p+".remote_address", "remote gateway required (IP, hostname or %%any)")
		}
		if len(s.PSK) < 16 {
			v.add(p+".psk", "pre-shared key must be at least 16 characters")
		}
		for _, n := range append(append([]string{}, s.LocalSubnets...), s.RemoteSubnets...) {
			if _, err := netip.ParsePrefix(n); err != nil {
				v.add(p, "invalid subnet %q", n)
			}
		}
		if len(s.LocalSubnets) == 0 || len(s.RemoteSubnets) == 0 {
			v.add(p, "local and remote subnets required")
		}
		if !set("start", "trap", "none", "")[s.StartAction] {
			v.add(p+".start_action", "must be start, trap or none")
		}
	}
}

func (v *validator) users() {
	groups := map[string]bool{}
	setNames := map[string]string{}
	for i, g := range v.c.UserGroups {
		p := fmt.Sprintf("user_groups[%d]", i)
		if !reGroup.MatchString(g.Name) {
			v.add(p+".name", "must start with a letter and contain letters, digits, '-' or '_' (max 31)")
		}
		if groups[g.Name] {
			v.add(p+".name", "duplicate group %q", g.Name)
		}
		groups[g.Name] = true
		if o, dup := setNames[GroupSetName(g.Name)]; dup {
			v.add(p+".name", "%q collides with group %q (- and _ are equivalent)", g.Name, o)
		}
		setNames[GroupSetName(g.Name)] = g.Name
	}
	names := map[string]bool{}
	for i, u := range v.c.Users {
		p := fmt.Sprintf("users[%d]", i)
		if !reUserName.MatchString(u.Name) {
			v.add(p+".name", "letters, digits and . _ @ - only (max 64)")
		}
		if names[u.Name] {
			v.add(p+".name", "duplicate user %q", u.Name)
		}
		names[u.Name] = true
		if u.Email != "" && !reEmail.MatchString(u.Email) {
			v.add(p+".email", "invalid e-mail address")
		}
		switch u.TwoFactor {
		case "none", "totp":
		case "email":
			if u.Email == "" {
				v.add(p+".email", "an e-mail address is required for e-mail codes")
			}
			if !v.c.Email.Enabled {
				v.add(p+".two_factor", "configure and enable the e-mail server first (System > E-mail Server)")
			}
		default:
			v.add(p+".two_factor", "must be none, totp or email")
		}
		if u.Password == "" {
			v.add(p+".password", "password required")
		}
		for _, g := range u.Groups {
			if !groups[g] {
				v.add(p+".groups", "unknown user group %q", g)
			}
		}
		if u.Expires != "" {
			if _, err := time.Parse("2006-01-02", u.Expires); err != nil || !reDate.MatchString(u.Expires) {
				v.add(p+".expires", "date must be YYYY-MM-DD")
			}
		}
		if u.VPNAddress != "" {
			a, err := netip.ParseAddr(u.VPNAddress)
			ok := false
			for _, o := range v.c.OpenVPN {
				if pr, e := netip.ParsePrefix(o.Network); e == nil && err == nil && o.Mode == "server" && pr.Contains(a) &&
					a != pr.Masked().Addr() && a != pr.Masked().Addr().Next() {
					ok = true
				}
			}
			if !ok {
				v.add(p+".vpn_address", "must be a free address inside an OpenVPN server tunnel network")
			}
			for j, w := range v.c.Users[:i] {
				if w.VPNAddress == u.VPNAddress {
					v.add(p+".vpn_address", "already assigned to %q", v.c.Users[j].Name)
				}
			}
		}
	}
	a := v.c.Auth
	if a.LockoutAttempts < 0 || a.LockoutAttempts > 100 {
		v.add("authentication.lockout_attempts", "must be 0-100 (0 disables the lockout)")
	}
	if a.LockoutMinutes < 1 || a.LockoutMinutes > 1440 {
		v.add("authentication.lockout_minutes", "must be 1-1440")
	}
	if a.PasswordMinLength < 6 || a.PasswordMinLength > 64 {
		v.add("authentication.password_min_length", "must be 6-64")
	}
	if a.EmailCodeLength < 6 || a.EmailCodeLength > 10 {
		v.add("authentication.email_code_length", "must be 6-10 digits")
	}
	if a.EmailCodeTTLSec < 60 || a.EmailCodeTTLSec > 1800 {
		v.add("authentication.email_code_ttl_sec", "must be 60-1800 seconds")
	}
	if strings.TrimSpace(a.TOTPIssuer) == "" || strings.ContainsAny(a.TOTPIssuer, ":") {
		v.add("authentication.totp_issuer", "required, without ':'")
	}
	e := v.c.Email
	if !set("starttls", "tls", "none")[e.Security] {
		v.add("email.security", "must be starttls, tls or none")
	}
	if e.Port < 1 || e.Port > 65535 {
		v.add("email.port", "must be 1-65535")
	}
	if e.Enabled {
		if e.Host == "" {
			v.add("email.host", "SMTP server required")
		}
		if !reEmail.MatchString(e.From) {
			v.add("email.from", "valid sender address required")
		}
		if e.Password != "" && e.Username == "" {
			v.add("email.username", "username required when a password is set")
		}
	}
}

func (v *validator) proxy() {
	ps := v.c.Proxy.Settings
	if ps.HTTPPort < 1 || ps.HTTPPort > 65535 || ps.HTTPSPort < 1 || ps.HTTPSPort > 65535 || ps.HTTPPort == ps.HTTPSPort {
		v.add("proxy.settings.http_port", "HTTP and HTTPS ports must be different and in 1-65535")
	}
	if ps.Enabled {
		for _, p := range []int{ps.HTTPPort, ps.HTTPSPort} {
			if p == v.c.System.Admin.HTTPSPort {
				v.add("proxy.settings.https_port", "port %d is used by the administration interface", p)
			}
		}
		if len(ps.Interfaces) == 0 {
			v.add("proxy.settings.interfaces", "choose the interfaces or zones where the proxy listens")
		}
		if _, _, err := v.c.ResolveIntfs(ps.Interfaces); err != nil && len(ps.Interfaces) > 0 {
			v.add("proxy.settings.interfaces", "%v", err)
		}
		for i, d := range v.c.NAT.DNAT {
			if !d.Enabled || d.Protocol == "udp" {
				continue
			}
			for _, p := range []int{ps.HTTPPort, ps.HTTPSPort} {
				if pr, err := ParsePorts(d.ExtPort); err == nil {
					for _, r := range pr {
						if p >= r.Lo && p <= r.Hi && sharesIntf(v.c, d.InIntf, ps.Interfaces) {
							v.add(fmt.Sprintf("nat.dnat[%d].ext_port", i), "port %d is used by the reverse proxy on the same interface", p)
						}
					}
				}
			}
		}
	}
	if ps.ACMEEmail != "" && !reEmail.MatchString(ps.ACMEEmail) {
		v.add("proxy.settings.acme_email", "invalid e-mail address")
	}
	names := map[string]bool{}
	domains := map[string]string{}
	for i, h := range v.c.Proxy.Hosts {
		p := fmt.Sprintf("proxy.hosts[%d]", i)
		if !reHostname.MatchString(h.Name) || len(h.Name) > 40 {
			v.add(p+".name", "lowercase letters, digits and '-' (max 40)")
		}
		if names[h.Name] {
			v.add(p+".name", "duplicate proxy host %q", h.Name)
		}
		names[h.Name] = true
		if len(h.Domains) == 0 {
			v.add(p+".domains", "at least one domain name required")
		}
		for _, d := range h.Domains {
			ld := strings.ToLower(strings.TrimSuffix(d, "."))
			if !reFQDN.MatchString(ld) || !strings.Contains(ld, ".") {
				v.add(p+".domains", "invalid domain name %q", d)
			}
			if strings.HasPrefix(ld, "*.") && h.TLS == "acme" {
				v.add(p+".domains", "wildcard %q needs a custom or self-signed certificate (Let's Encrypt HTTP validation cannot issue wildcards)", d)
			}
			if o, dup := domains[ld]; dup && o != h.Name {
				v.add(p+".domains", "%q is already published by %q", d, o)
			}
			domains[ld] = h.Name
		}
		if len(h.Upstreams) == 0 {
			v.add(p+".upstreams", "at least one upstream server required")
		}
		scheme := ""
		for _, u := range h.Upstreams {
			pu, err := url.Parse(u)
			if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || (pu.Path != "" && pu.Path != "/") || pu.RawQuery != "" {
				v.add(p+".upstreams", "%q must be http(s)://host[:port]", u)
				continue
			}
			if scheme != "" && pu.Scheme != scheme {
				v.add(p+".upstreams", "all upstreams must use the same scheme")
			}
			scheme = pu.Scheme
		}
		if !set("round_robin", "least_conn", "ip_hash")[h.Balance] {
			v.add(p+".balance", "must be round_robin, least_conn or ip_hash")
		}
		switch h.TLS {
		case "acme":
			if ps.ACMEEmail == "" && h.Enabled {
				v.add("proxy.settings.acme_email", "an e-mail address is required for Let's Encrypt")
			}
		case "self_signed", "none":
		case "custom":
			if _, err := tlsPair(h.Certificate, h.PrivateKey); err != nil {
				v.add(p+".certificate", "%v", err)
			}
		default:
			v.add(p+".tls", "must be acme, self_signed, custom or none")
		}
		if h.TLS == "none" && h.ForceHTTPS {
			v.add(p+".force_https", "cannot redirect to HTTPS without a certificate")
		}
		if _, err := v.c.ResolveAddrs(h.AllowFrom); err != nil && len(h.AllowFrom) > 0 {
			v.add(p+".allow_from", "%v", err)
		}
		for _, e := range h.BasicAuth {
			u, pw, ok := strings.Cut(e, ":")
			if !ok || !reUserName.MatchString(u) || pw == "" {
				v.add(p+".basic_auth", "entries must be user:password")
			}
		}
		if h.MaxBodyMB < 0 || h.MaxBodyMB > 10240 {
			v.add(p+".max_body_mb", "must be 0-10240 (0 = unlimited)")
		}
		if h.TimeoutSec < 1 || h.TimeoutSec > 3600 {
			v.add(p+".timeout_sec", "must be 1-3600")
		}
		for _, x := range h.Headers {
			n, val, ok := strings.Cut(x, ":")
			if !ok || !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(strings.TrimSpace(n)) || strings.TrimSpace(val) == "" || strings.ContainsAny(val, "\"\n;{}") {
				v.add(p+".headers", "headers must be \"Name: value\" (no quotes, ';' or braces)")
			}
		}
		if strings.Count(h.Advanced, "{") != strings.Count(h.Advanced, "}") {
			v.add(p+".advanced", "unbalanced braces")
		}
	}
}

// sharesIntf reports whether two interface/zone lists overlap ("any" overlaps everything).
func sharesIntf(c *Config, a, b []string) bool {
	ra, anyA, err1 := c.ResolveIntfs(a)
	rb, anyB, err2 := c.ResolveIntfs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	if anyA || anyB {
		return true
	}
	for _, x := range ra {
		for _, y := range rb {
			if x == y {
				return true
			}
		}
	}
	return false
}

func (v *validator) firewall() {
	f := v.c.Firewall
	if !set("nflog", "kmsg")[f.LogBackend] {
		v.add("firewall.log_backend", "must be nflog or kmsg")
	}
	if f.LogRate < 1 || f.LogRate > 10000 {
		v.add("firewall.log_rate", "must be 1-10000")
	}
	if f.SynFloodRate < 1 {
		v.add("firewall.synflood_rate", "must be > 0")
	}
}

func (v *validator) monitoring() {
	m := v.c.Monitoring
	if m.IntervalSec < 5 || m.IntervalSec > 300 {
		v.add("monitoring.interval_sec", "must be 5-300")
	}
	if m.RawHours < 1 || m.MinuteDays < 1 || m.FiveMinDays < 1 || m.HourDays < 1 {
		v.add("monitoring", "retention values must be >= 1")
	}
	notifiers := map[string]bool{}
	for i, n := range m.Notifiers {
		p := fmt.Sprintf("monitoring.notifiers[%d]", i)
		if !reObjName.MatchString(n.Name) || notifiers[n.Name] {
			v.add(p+".name", "invalid or duplicate name")
		}
		notifiers[n.Name] = true
		switch n.Type {
		case "webhook", "slack", "discord", "ntfy", "telegram":
			if _, err := url.ParseRequestURI(n.URL); err != nil && n.Type != "telegram" {
				v.add(p+".url", "URL required")
			}
			if n.Type == "telegram" && (n.Token == "" || n.ChatID == "") {
				v.add(p, "telegram needs token and chat_id")
			}
		case "email":
			if n.SMTPHost == "" || n.To == "" || n.From == "" {
				v.add(p, "email needs smtp_host, from and to")
			}
		default:
			v.add(p+".type", "unknown notifier type")
		}
	}
	for i, a := range m.Alerts {
		p := fmt.Sprintf("monitoring.alerts[%d]", i)
		if !set(">", "<", ">=", "<=", "==", "!=")[a.Operator] {
			v.add(p+".operator", "invalid operator")
		}
		if !set("info", "warning", "critical")[a.Severity] {
			v.add(p+".severity", "must be info, warning or critical")
		}
		for _, n := range a.Notify {
			if !notifiers[n] {
				v.add(p+".notify", "unknown notifier %q", n)
			}
		}
	}
	streams := set("metrics", "firewall", "dns", "audit", "alert", "flow", "system", "events")
	en := map[string]bool{}
	for i, e := range m.Exporters {
		p := fmt.Sprintf("monitoring.exporters[%d]", i)
		if !reObjName.MatchString(e.Name) || en[e.Name] {
			v.add(p+".name", "invalid or duplicate name")
		}
		en[e.Name] = true
		for _, s := range e.Streams {
			if !streams[s] {
				v.add(p+".streams", "unknown stream %q", s)
			}
		}
		switch e.Type {
		case "prometheus":
			if _, _, err := net.SplitHostPort(e.Address); err != nil {
				v.add(p+".address", "listen address like :9273")
			}
		case "influxdb", "http":
			if u, err := url.Parse(e.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				v.add(p+".url", "http(s) URL required")
			}
		case "graphite", "syslog":
			if _, _, err := net.SplitHostPort(e.Address); err != nil {
				v.add(p+".address", "host:port required")
			}
			if e.Type == "syslog" && !set("udp", "tcp", "tls")[e.Protocol] {
				v.add(p+".protocol", "must be udp, tcp or tls")
			}
		case "file":
			if !strings.HasPrefix(e.Path, "/") {
				v.add(p+".path", "absolute directory path required (e.g. NAS mount)")
			}
		default:
			v.add(p+".type", "unknown exporter type")
		}
	}
}

// tlsPair checks that a PEM certificate chain and private key belong together.
func tlsPair(certPEM, keyPEM string) (*x509.Certificate, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil, fmt.Errorf("paste the PEM certificate (with its chain) and the private key")
	}
	kp, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("certificate and key do not match or are invalid: %v", err)
	}
	return x509.ParseCertificate(kp.Certificate[0])
}
