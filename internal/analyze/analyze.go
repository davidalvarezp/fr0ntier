// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package analyze contains the policy lookup simulator and the rule-base
// analyzer (shadowed, redundant, overly permissive and unused rules/objects).
package analyze

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
)

// ---------------------------------------------------------------- lookup

type Query struct {
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip"`
	Proto   string    `json:"proto"` // tcp udp icmp icmpv6 or number
	DstPort int       `json:"dst_port"`
	InIntf  string    `json:"in_intf"`
	Time    time.Time `json:"time"`
}

type Step struct {
	PolicyID int    `json:"policy_id"`
	Name     string `json:"name"`
	Match    bool   `json:"match"`
	Reason   string `json:"reason"`
}

type Result struct {
	InIntf   string         `json:"in_intf"`
	OutIntf  string         `json:"out_intf"`
	DNAT     string         `json:"dnat,omitempty"`
	Policy   *config.Policy `json:"policy,omitempty"`
	Action   string         `json:"action"`
	Matched  string         `json:"matched"` // policy, dnat-auto, intrazone, implicit-deny, local
	SNAT     string         `json:"snat,omitempty"`
	Steps    []Step         `json:"steps"`
	Warnings []string       `json:"warnings,omitempty"`
}

func longestMatch(c *config.Config, ip netip.Addr) string {
	best, bits := "", -1
	for _, ii := range c.AllInterfaces() {
		if !ii.Enabled {
			continue
		}
		for _, p := range c.IfacePrefixes(ii.Name) {
			if p.Masked().Contains(ip) && p.Bits() > bits {
				best, bits = ii.Name, p.Bits()
			}
		}
	}
	for _, w := range c.WireGuard {
		for _, peer := range w.Peers {
			for _, a := range peer.AllowedIPs {
				if p, err := netip.ParsePrefix(a); err == nil && p.Bits() > 0 && p.Contains(ip) && p.Bits() > bits {
					best, bits = w.Name, p.Bits()
				}
			}
		}
	}
	for _, s := range c.IPsec {
		for _, a := range s.RemoteSubnets {
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(ip) && p.Bits() > bits {
				best, bits = s.Name, p.Bits()
			}
		}
	}
	return best
}

// Route returns the egress interface for a destination.
func Route(c *config.Config, ip netip.Addr) string {
	if i := longestMatch(c, ip); i != "" {
		return i
	}
	best, bits := "", -1
	for _, r := range c.Routes {
		if p, err := netip.ParsePrefix(r.Destination); err == nil && r.Enabled && p.Contains(ip) && p.Bits() > bits {
			best, bits = r.Interface, p.Bits()
		}
	}
	if best != "" {
		return best
	}
	metric := 1 << 30
	for _, w := range c.WireGuard {
		if w.Enabled && w.DefaultRoute && ip.Is4() {
			m := w.Metric
			if m == 0 {
				m = 10
			}
			if m < metric {
				best, metric = w.Name, m
			}
		}
	}
	for _, it := range c.Interfaces {
		if !it.Enabled || it.Role != "wan" && it.Gateway == "" && it.Mode != "dhcp" {
			continue
		}
		m := it.Metric
		if m == 0 {
			m = 100
		}
		if m < metric {
			best, metric = it.Name, m
		}
	}
	return best
}

func intfMatch(c *config.Config, names []string, ifc string) (bool, string) {
	devs, any, err := c.ResolveIntfs(names)
	if err != nil {
		return false, err.Error()
	}
	if any {
		return true, ""
	}
	for _, d := range devs {
		if d == ifc {
			return true, ""
		}
	}
	return false, fmt.Sprintf("interface %s not in %s", ifc, strings.Join(names, ","))
}

func addrMatch(c *config.Config, names []string, ip netip.Addr) (bool, error) {
	s, err := c.ResolveAddrs(names)
	if err != nil {
		return false, err
	}
	if s.Any {
		return true, nil
	}
	for _, it := range append(append([]config.AddrItem{}, s.V4...), s.V6...) {
		if it.Contains(ip) {
			return true, nil
		}
	}
	for _, h := range s.FQDNs {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		cancel()
		for _, x := range ips {
			if x.Unmap() == ip {
				return true, nil
			}
		}
	}
	return false, nil
}
