// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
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
