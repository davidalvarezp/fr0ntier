// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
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
