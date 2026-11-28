// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// IfaceInfo is a unified view of every L3 interface the firewall knows about,
// including VPN tunnel interfaces defined in their own sections.
type IfaceInfo struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // physical vlan bridge wifi wireguard openvpn ipsec
	Role      string   `json:"role"`
	Enabled   bool     `json:"enabled"`
	Addresses []string `json:"addresses"`
	Access    []string `json:"allow_access"`
}

func (c *Config) AllInterfaces() []IfaceInfo {
	var out []IfaceInfo
	for _, i := range c.Interfaces {
		out = append(out, IfaceInfo{i.Name, i.Type, i.Role, i.Enabled, i.Addresses, i.AllowAccess})
	}
	for _, w := range c.WireGuard {
		out = append(out, IfaceInfo{w.Name, "wireguard", w.Role, w.Enabled, w.Addresses, w.AllowAccess})
	}
	for _, o := range c.OpenVPN {
		var addrs []string
		if o.Mode == "server" && o.Network != "" {
			if p, err := netip.ParsePrefix(o.Network); err == nil {
				first := p.Masked().Addr().Next()
				addrs = []string{netip.PrefixFrom(first, p.Bits()).String()}
			}
		}
		out = append(out, IfaceInfo{o.Name, "openvpn", o.Role, o.Enabled, addrs, nil})
	}
	for _, s := range c.IPsec {
		out = append(out, IfaceInfo{s.Name, "ipsec", s.Role, s.Enabled, nil, nil})
	}
	return out
}

func (c *Config) Iface(name string) *IfaceInfo {
	for _, i := range c.AllInterfaces() {
		if i.Name == name {
			ii := i
			return &ii
		}
	}
	return nil
}

func (c *Config) Interface(name string) *Interface {
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == name {
			return &c.Interfaces[i]
		}
	}
	return nil
}

func (c *Config) Zone(name string) *Zone {
	for i := range c.Zones {
		if c.Zones[i].Name == name {
			return &c.Zones[i]
		}
	}
	return nil
}

func isAny(names []string, words ...string) bool {
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		for _, w := range words {
			if strings.EqualFold(n, w) {
				return true
			}
		}
	}
	return false
}

// ResolveIntfs expands zones into interface names. any=true means "match all".
func (c *Config) ResolveIntfs(names []string) (devs []string, any bool, err error) {
	if isAny(names, "any") {
		return nil, true, nil
	}
	seen := map[string]bool{}
	for _, n := range names {
		if z := c.Zone(n); z != nil {
			for _, m := range z.Interfaces {
				if !seen[m] {
					seen[m] = true
					devs = append(devs, m)
				}
			}
			continue
		}
		if c.Iface(n) == nil {
			return nil, false, fmt.Errorf("unknown interface or zone %q", n)
		}
		if !seen[n] {
			seen[n] = true
			devs = append(devs, n)
		}
	}
	sort.Strings(devs)
	return devs, false, nil
}

// AddrItem is one resolved address element.
type AddrItem struct {
	Prefix  netip.Prefix
	Lo, Hi  netip.Addr
	IsRange bool
}

func (a AddrItem) String() string {
	if a.IsRange {
		return a.Lo.String() + "-" + a.Hi.String()
	}
	if a.Prefix.IsSingleIP() {
		return a.Prefix.Addr().String()
	}
	return a.Prefix.String()
}

func (a AddrItem) Contains(ip netip.Addr) bool {
	if a.IsRange {
		return a.Lo.Compare(ip) <= 0 && ip.Compare(a.Hi) <= 0
	}
	return a.Prefix.Contains(ip)
}

// Bounds returns the first and last address covered.
func (a AddrItem) Bounds() (netip.Addr, netip.Addr) {
	if a.IsRange {
		return a.Lo, a.Hi
	}
	p := a.Prefix.Masked()
	lo := p.Addr()
	b := lo.AsSlice()
	host := len(b)*8 - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		if host >= 8 {
			b[i] = 0xff
			host -= 8
		} else {
			b[i] |= byte(1<<host - 1)
			host = 0
		}
	}
	hi, _ := netip.AddrFromSlice(b)
	return lo, hi
}

type AddrSet struct {
	Any   bool
	V4    []AddrItem
	V6    []AddrItem
	FQDNs []string
}

func (s AddrSet) HasV4() bool { return s.Any || len(s.V4) > 0 || len(s.FQDNs) > 0 }
func (s AddrSet) HasV6() bool { return s.Any || len(s.V6) > 0 || len(s.FQDNs) > 0 }

// ParseAddrValue parses a literal: IP, CIDR or a-b range.
func ParseAddrValue(v string) (AddrItem, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "-") {
		parts := strings.SplitN(v, "-", 2)
		lo, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		hi, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
			return AddrItem{}, fmt.Errorf("invalid range %q", v)
		}
		return AddrItem{Lo: lo, Hi: hi, IsRange: true}, nil
	}
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return AddrItem{}, fmt.Errorf("invalid subnet %q", v)
		}
		return AddrItem{Prefix: p.Masked()}, nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return AddrItem{}, fmt.Errorf("invalid address %q", v)
	}
	return AddrItem{Prefix: netip.PrefixFrom(a, a.BitLen())}, nil
}

func (c *Config) ResolveAddrs(names []string) (AddrSet, error) {
	var s AddrSet
	if isAny(names, "all", "any") {
		s.Any = true
		return s, nil
	}
	err := c.resolveAddrs(names, &s, map[string]bool{})
	return s, err
}

func (c *Config) resolveAddrs(names []string, s *AddrSet, stack map[string]bool) error {
	add := func(it AddrItem) {
		ip := it.Prefix.Addr()
		if it.IsRange {
			ip = it.Lo
		}
		if ip.Is4() {
			s.V4 = append(s.V4, it)
		} else {
			s.V6 = append(s.V6, it)
		}
	}
	for _, n := range names {
		if stack[n] {
			return fmt.Errorf("address group loop at %q", n)
		}
		found := false
		for _, a := range c.Addresses {
			if a.Name == n {
				found = true
				switch a.Type {
				case "fqdn":
					s.FQDNs = append(s.FQDNs, a.Value)
				default:
					it, err := ParseAddrValue(a.Value)
					if err != nil {
						return fmt.Errorf("address %q: %v", n, err)
					}
					add(it)
				}
			}
		}
		for _, g := range c.AddressGroups {
			if g.Name == n {
				found = true
				stack[n] = true
				if err := c.resolveAddrs(g.Members, s, stack); err != nil {
					return err
				}
				delete(stack, n)
			}
		}
		if !found {
			it, err := ParseAddrValue(n)
			if err != nil {
				return fmt.Errorf("unknown address object %q", n)
			}
			add(it)
		}
	}
	return nil
}

type PortRange struct{ Lo, Hi int }

func (p PortRange) String() string {
	if p.Lo == p.Hi {
		return strconv.Itoa(p.Lo)
	}
	return fmt.Sprintf("%d-%d", p.Lo, p.Hi)
}

func ParsePorts(s string) ([]PortRange, error) {
	var out []PortRange
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi := part, part
		if i := strings.Index(part, "-"); i > 0 {
			lo, hi = part[:i], part[i+1:]
		}
		l, err1 := strconv.Atoi(lo)
		h, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || h < l {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		out = append(out, PortRange{l, h})
	}
	return out, nil
}

// SvcSpec is a resolved protocol/port tuple.
type SvcSpec struct {
	Proto    string // any tcp udp icmp icmpv6 num
	Ports    []PortRange
	ICMPType string
	ProtoNum int
}

func (s SvcSpec) PortsString() string {
	var p []string
	for _, r := range s.Ports {
		p = append(p, r.String())
	}
	return strings.Join(p, ", ")
}

// ResolveServices returns the flattened specs. any=true means all traffic.
func (c *Config) ResolveServices(names []string) (specs []SvcSpec, any bool, err error) {
	if isAny(names, "ALL", "any") {
		return nil, true, nil
	}
	err = c.resolveSvcs(names, &specs, map[string]bool{})
	for _, s := range specs {
		if s.Proto == "any" {
			return nil, true, err
		}
	}
	return specs, false, err
}

func (c *Config) resolveSvcs(names []string, out *[]SvcSpec, stack map[string]bool) error {
	for _, n := range names {
		if stack[n] {
			return fmt.Errorf("service group loop at %q", n)
		}
		found := false
		for _, s := range c.Services {
			if s.Name != n {
				continue
			}
			found = true
			ports, err := ParsePorts(s.Ports)
			if err != nil {
				return fmt.Errorf("service %q: %v", n, err)
			}
			switch s.Protocol {
			case "tcp", "udp":
				*out = append(*out, SvcSpec{Proto: s.Protocol, Ports: ports})
			case "tcp/udp":
				*out = append(*out, SvcSpec{Proto: "tcp", Ports: ports}, SvcSpec{Proto: "udp", Ports: ports})
			case "icmp", "icmpv6":
				*out = append(*out, SvcSpec{Proto: s.Protocol, ICMPType: s.ICMPType})
			case "ip":
				if s.ProtoNumber == 0 {
					*out = append(*out, SvcSpec{Proto: "any"})
				} else {
					*out = append(*out, SvcSpec{Proto: "num", ProtoNum: s.ProtoNumber})
				}
			default:
				return fmt.Errorf("service %q: unknown protocol %q", n, s.Protocol)
			}
		}
		for _, g := range c.ServiceGroups {
			if g.Name == n {
				found = true
				stack[n] = true
				if err := c.resolveSvcs(g.Members, out, stack); err != nil {
					return err
				}
				delete(stack, n)
			}
		}
		if !found {
			return fmt.Errorf("unknown service %q", n)
		}
	}
	return nil
}

func (c *Config) Schedule(name string) *Schedule {
	if name == "" || name == "always" {
		return nil
	}
	for i := range c.Schedules {
		if c.Schedules[i].Name == name {
			return &c.Schedules[i]
		}
	}
	return nil
}

// IfacePrefixes returns the connected networks of an interface.
func (c *Config) IfacePrefixes(name string) []netip.Prefix {
	ii := c.Iface(name)
	if ii == nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range ii.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// IfaceIPv4 returns the first IPv4 address of an interface (or invalid).
func (c *Config) IfaceIPv4(name string) netip.Addr {
	for _, p := range c.IfacePrefixes(name) {
		if p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// UserGroup returns a user group by name.
func (c *Config) UserGroup(name string) *UserGroup {
	for i := range c.UserGroups {
		if c.UserGroups[i].Name == name {
			return &c.UserGroups[i]
		}
	}
	return nil
}

// User returns a user by name.
func (c *Config) User(name string) *User {
	for i := range c.Users {
		if c.Users[i].Name == name {
			return &c.Users[i]
		}
	}
	return nil
}

// GroupSetName is the nftables set that holds the tunnel addresses of the
// connected members of a user group.
func GroupSetName(group string) string {
	return "ug_" + strings.ReplaceAll(group, "-", "_")
}

// InGroups reports whether the user belongs to any of the groups (an empty
// list means "every user").
func (u *User) InGroups(groups []string) bool {
	if len(groups) == 0 {
		return true
	}
	for _, g := range groups {
		for _, ug := range u.Groups {
			if g == ug {
				return true
			}
		}
	}
	return false
}

// Expired reports whether the account expiry date has passed (local time).
func (u *User) Expired(now time.Time) bool {
	if u.Expires == "" {
		return false
	}
	t, err := time.ParseInLocation("2006-01-02", u.Expires, now.Location())
	return err == nil && !now.Before(t.AddDate(0, 0, 1))
}
