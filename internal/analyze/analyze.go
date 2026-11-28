// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/config"
)

// ---------------------------------------------------------------- lookup

type Query struct {
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip"`
	Proto   string    `json:"proto"` // tcp udp icmp icmpv6 or number
	DstPort int       `json:"dst_port"`
	InIntf  string    `json:"in_intf"`
	User    string    `json:"user"` // VPN user (identity-based policies)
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

func svcMatch(c *config.Config, names []string, proto string, port int) bool {
	specs, any, err := c.ResolveServices(names)
	if err != nil {
		return false
	}
	if any {
		return true
	}
	for _, s := range specs {
		switch s.Proto {
		case "tcp", "udp":
			if s.Proto != proto {
				continue
			}
			if len(s.Ports) == 0 {
				return true
			}
			for _, r := range s.Ports {
				if port >= r.Lo && port <= r.Hi {
					return true
				}
			}
		case "icmp", "icmpv6":
			if s.Proto == proto {
				return true
			}
		case "num":
			if fmt.Sprint(s.ProtoNum) == proto {
				return true
			}
		}
	}
	return false
}

var dayIdx = map[string]time.Weekday{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

func schedMatch(s *config.Schedule, t time.Time) bool {
	if s == nil {
		return true
	}
	if len(s.Days) > 0 {
		ok := false
		for _, d := range s.Days {
			if dayIdx[d] == t.Weekday() {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	hm := t.Format("15:04")
	if s.Start <= s.End {
		return hm >= s.Start && hm <= s.End
	}
	return hm >= s.Start || hm <= s.End
}

// Lookup simulates how the firewall would treat a new connection.
func Lookup(c *config.Config, q Query) (*Result, error) {
	src, err := netip.ParseAddr(q.SrcIP)
	if err != nil {
		return nil, fmt.Errorf("invalid source IP")
	}
	dst, err := netip.ParseAddr(q.DstIP)
	if err != nil {
		return nil, fmt.Errorf("invalid destination IP")
	}
	if q.Time.IsZero() {
		q.Time = time.Now()
	}
	proto := strings.ToLower(q.Proto)
	r := &Result{InIntf: q.InIntf}
	if r.InIntf == "" {
		r.InIntf = longestMatch(c, src)
		if r.InIntf == "" {
			r.InIntf = Route(c, src)
			r.Warnings = append(r.Warnings, "source is not on a connected network; assuming it arrives from "+r.InIntf)
		}
	}
	// local delivery?
	for _, ii := range c.AllInterfaces() {
		for _, p := range c.IfacePrefixes(ii.Name) {
			if p.Addr() == dst {
				r.Matched, r.Action, r.OutIntf = "local", "input-chain", "(firewall)"
				r.Warnings = append(r.Warnings, "destination is the firewall itself: governed by interface allow-access, not by policies")
				return r, nil
			}
		}
	}
	// DNAT
	for _, d := range c.NAT.DNAT {
		if !d.Enabled {
			continue
		}
		if ok, _ := intfMatch(c, d.InIntf, r.InIntf); !ok {
			continue
		}
		if d.Protocol != "tcp/udp" && d.Protocol != proto || (d.Protocol == "tcp/udp" && proto != "tcp" && proto != "udp") {
			continue
		}
		ext, _ := config.ParsePorts(d.ExtPort)
		if len(ext) != 1 || q.DstPort < ext[0].Lo || q.DstPort > ext[0].Hi {
			continue
		}
		if d.ExtAddress != "" && d.ExtAddress != dst.String() {
			continue
		}
		if ok, _ := addrMatch(c, d.SrcAddr, src); !ok {
			continue
		}
		nd, _ := netip.ParseAddr(d.IntAddress)
		np := q.DstPort
		if d.IntPort != "" {
			in, _ := config.ParsePorts(d.IntPort)
			if len(in) == 1 {
				np = in[0].Lo + (q.DstPort - ext[0].Lo)
				if in[0].Lo == in[0].Hi {
					np = in[0].Lo
				}
			}
		}
		r.DNAT = fmt.Sprintf("rule %d (%s): %s:%d -> %s:%d", d.ID, d.Name, dst, q.DstPort, nd, np)
		dst, q.DstPort = nd, np
		if d.AutoPolicy {
			r.OutIntf = Route(c, dst)
			r.Matched, r.Action = "dnat-auto", "accept"
			return r, nil
		}
		break
	}
	r.OutIntf = Route(c, dst)
	if r.OutIntf == "" {
		r.Matched, r.Action = "implicit-deny", "deny"
		r.Warnings = append(r.Warnings, "no route to destination")
		return r, nil
	}
	for i := range c.Policies {
		p := c.Policies[i]
		st := Step{PolicyID: p.ID, Name: p.Name}
		reason := ""
		switch {
		case !p.Enabled:
			reason = "disabled"
		default:
			if ok, why := intfMatch(c, p.SrcIntf, r.InIntf); !ok {
				reason = "source " + why
			} else if ok, why := intfMatch(c, p.DstIntf, r.OutIntf); !ok {
				reason = "destination " + why
			} else if ok, err := addrMatch(c, p.SrcAddr, src); err != nil || !ok {
				reason = "source address not matched"
			} else if ok, err := addrMatch(c, p.DstAddr, dst); err != nil || !ok {
				reason = "destination address not matched"
			} else if !svcMatch(c, p.Service, proto, q.DstPort) {
				reason = "service not matched"
			} else if !schedMatch(c.Schedule(p.Schedule), q.Time) {
				reason = "outside schedule " + p.Schedule
			} else if len(p.Groups) > 0 {
				if u := c.User(q.User); q.User == "" || u == nil {
					reason = "requires a VPN user of groups " + strings.Join(p.Groups, ", ")
				} else if !u.InGroups(p.Groups) {
					reason = "user " + q.User + " not in groups " + strings.Join(p.Groups, ", ")
				}
			}
		}
		st.Match = reason == ""
		st.Reason = reason
		r.Steps = append(r.Steps, st)
		if st.Match {
			r.Policy = &p
			r.Matched, r.Action = "policy", p.Action
			if p.NAT && p.Action == "accept" && src.Is4() {
				r.SNAT = "masquerade on " + r.OutIntf
			}
			return r, nil
		}
	}
	for _, z := range c.Zones {
		if z.IntraZone != "allow" {
			continue
		}
		in, out := false, false
		for _, m := range z.Interfaces {
			in = in || m == r.InIntf
			out = out || m == r.OutIntf
		}
		if in && out {
			r.Matched, r.Action = "intrazone", "accept"
			return r, nil
		}
	}
	r.Matched, r.Action = "implicit-deny", "deny"
	return r, nil
}

// ---------------------------------------------------------------- analyzer

type Finding struct {
	Severity string `json:"severity"` // critical, warning, info
	Code     string `json:"code"`
	Policy   int    `json:"policy,omitempty"`
	Related  int    `json:"related,omitempty"`
	Object   string `json:"object,omitempty"`
	Message  string `json:"message"`
}

// HitInfo is optional runtime information about policy usage.
type HitInfo struct {
	Packets uint64
	LastHit time.Time
	Since   time.Time
}

type rng struct{ lo, hi netip.Addr }

func ranges(items []config.AddrItem) []rng {
	var out []rng
	for _, it := range items {
		lo, hi := it.Bounds()
		out = append(out, rng{lo, hi})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].lo.Less(out[j].lo) })
	var m []rng
	for _, r := range out {
		if n := len(m); n > 0 && (!m[n-1].hi.Less(r.lo) || m[n-1].hi.Next() == r.lo) {
			if m[n-1].hi.Less(r.hi) {
				m[n-1].hi = r.hi
			}
			continue
		}
		m = append(m, r)
	}
	return m
}

func covered(outer []rng, inner []config.AddrItem) bool {
	for _, it := range inner {
		lo, hi := it.Bounds()
		ok := false
		for _, o := range outer {
			if !lo.Less(o.lo) && !o.hi.Less(hi) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func addrCovers(c *config.Config, outer, inner []string) bool {
	a, err1 := c.ResolveAddrs(outer)
	b, err2 := c.ResolveAddrs(inner)
	if err1 != nil || err2 != nil {
		return false
	}
	if a.Any {
		return true
	}
	if b.Any {
		return false
	}
	names := map[string]bool{}
	for _, f := range a.FQDNs {
		names[f] = true
	}
	for _, f := range b.FQDNs {
		if !names[f] {
			return false
		}
	}
	return covered(ranges(a.V4), b.V4) && covered(ranges(a.V6), b.V6)
}

func intfCovers(c *config.Config, outer, inner []string) bool {
	a, aAny, err1 := c.ResolveIntfs(outer)
	b, bAny, err2 := c.ResolveIntfs(inner)
	if err1 != nil || err2 != nil {
		return false
	}
	if aAny {
		return true
	}
	if bAny {
		return false
	}
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

func svcCovers(c *config.Config, outer, inner []string) bool {
	a, aAny, err1 := c.ResolveServices(outer)
	b, bAny, err2 := c.ResolveServices(inner)
	if err1 != nil || err2 != nil {
		return false
	}
	if aAny {
		return true
	}
	if bAny {
		return false
	}
	for _, s := range b {
		ok := false
		for _, o := range a {
			if o.Proto != s.Proto {
				continue
			}
			switch s.Proto {
			case "tcp", "udp":
				if len(o.Ports) == 0 {
					ok = true
				} else if len(s.Ports) > 0 {
					all := true
					for _, p := range s.Ports {
						in := false
						for _, op := range o.Ports {
							if p.Lo >= op.Lo && p.Hi <= op.Hi {
								in = true
							}
						}
						all = all && in
					}
					ok = all
				}
			case "icmp", "icmpv6":
				ok = o.ICMPType == "" || o.ICMPType == s.ICMPType
			case "num":
				ok = o.ProtoNum == s.ProtoNum
			}
			if ok {
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func covers(c *config.Config, a, b config.Policy) bool {
	return groupsCover(a.Groups, b.Groups) && intfCovers(c, a.SrcIntf, b.SrcIntf) && intfCovers(c, a.DstIntf, b.DstIntf) &&
		addrCovers(c, a.SrcAddr, b.SrcAddr) && addrCovers(c, a.DstAddr, b.DstAddr) &&
		svcCovers(c, a.Service, b.Service) &&
		(a.Schedule == "" || a.Schedule == "always" || a.Schedule == b.Schedule)
}

// groupsCover: a policy without groups covers everybody; with groups it only
// covers a policy restricted to a subset of them.
func groupsCover(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, g := range a {
		have[g] = true
	}
	for _, g := range b {
		if !have[g] {
			return false
		}
	}
	return true
}

func isAll(xs []string, words ...string) bool {
	if len(xs) == 0 {
		return true
	}
	for _, x := range xs {
		for _, w := range words {
			if strings.EqualFold(x, w) {
				return true
			}
		}
	}
	return false
}

// Analyze inspects the rule base. hits may be nil.
func Analyze(c *config.Config, hits map[int]HitInfo) []Finding {
	var f []Finding
	add := func(sev, code string, p, rel int, obj, msg string, a ...any) {
		f = append(f, Finding{Severity: sev, Code: code, Policy: p, Related: rel, Object: obj, Message: fmt.Sprintf(msg, a...)})
	}
	wan := map[string]bool{}
	for _, ii := range c.AllInterfaces() {
		if ii.Role == "wan" {
			wan[ii.Name] = true
		}
	}
	for j, pj := range c.Policies {
		if !pj.Enabled {
			add("info", "disabled", pj.ID, 0, "", "policy %d (%s) is disabled", pj.ID, pj.Name)
			continue
		}
		for i := 0; i < j; i++ {
			pi := c.Policies[i]
			if !pi.Enabled || !covers(c, pi, pj) {
				continue
			}
			if pi.Action == pj.Action {
				add("warning", "redundant", pj.ID, pi.ID, "", "policy %d is redundant: policy %d above already matches all of its traffic with the same action", pj.ID, pi.ID)
			} else {
				add("critical", "shadowed", pj.ID, pi.ID, "", "policy %d can never match: it is shadowed by policy %d (%s)", pj.ID, pi.ID, pi.Action)
			}
			break
		}
		if pj.Action == "accept" && isAll(pj.SrcAddr, "all", "any") && isAll(pj.DstAddr, "all", "any") && isAll(pj.Service, "ALL", "any") {
			src, srcAny, _ := c.ResolveIntfs(pj.SrcIntf)
			fromWAN := srcAny
			for _, s := range src {
				fromWAN = fromWAN || wan[s]
			}
			if fromWAN {
				add("critical", "permissive-wan", pj.ID, 0, "", "policy %d accepts any traffic that can arrive from a WAN interface", pj.ID)
			} else {
				add("warning", "permissive", pj.ID, 0, "", "policy %d accepts any source, destination and service", pj.ID)
			}
		}
		if pj.Action == "accept" && !pj.Log {
			add("info", "no-log", pj.ID, 0, "", "policy %d accepts traffic without logging", pj.ID)
		}
		src, srcAny, _ := c.ResolveIntfs(pj.SrcIntf)
		dst, dstAny, _ := c.ResolveIntfs(pj.DstIntf)
		if (!srcAny && len(src) == 0) || (!dstAny && len(dst) == 0) {
			add("warning", "empty-zone", pj.ID, 0, "", "policy %d references a zone without interfaces and never matches", pj.ID)
		}
		if h, ok := hits[pj.ID]; ok && h.Packets == 0 && time.Since(h.Since) > 7*24*time.Hour {
			add("info", "unused", pj.ID, 0, "", "policy %d had no hits since %s", pj.ID, h.Since.Format("2006-01-02"))
		}
	}
	// unused objects
	used := map[string]bool{}
	mark := func(xs ...string) {
		for _, x := range xs {
			used[x] = true
		}
	}
	for _, p := range c.Policies {
		mark(p.SrcAddr...)
		mark(p.DstAddr...)
		mark(p.Service...)
		mark(p.Schedule)
	}
	for _, g := range c.AddressGroups {
		mark(g.Members...)
	}
	for _, g := range c.ServiceGroups {
		mark(g.Members...)
	}
	for _, r := range c.NAT.SNAT {
		mark(r.SrcAddr...)
		mark(r.DstAddr...)
	}
	for _, r := range c.NAT.DNAT {
		mark(r.SrcAddr...)
	}
	for _, a := range c.Addresses {
		if !used[a.Name] {
			add("info", "unused-object", 0, 0, a.Name, "address %q is not referenced", a.Name)
		}
	}
	for _, g := range c.AddressGroups {
		if !used[g.Name] {
			add("info", "unused-object", 0, 0, g.Name, "address group %q is not referenced", g.Name)
		}
	}
	for _, g := range c.UserGroups {
		inUse := false
		for _, u := range c.Users {
			for _, x := range u.Groups {
				inUse = inUse || x == g.Name
			}
		}
		if !inUse {
			add("info", "unused-object", 0, 0, g.Name, "user group %q has no members", g.Name)
		}
	}
	for _, s := range c.Schedules {
		if !used[s.Name] {
			add("info", "unused-object", 0, 0, s.Name, "schedule %q is not referenced", s.Name)
		}
	}
	vals := map[string]string{}
	for _, a := range c.Addresses {
		k := a.Type + ":" + a.Value
		if o, ok := vals[k]; ok {
			add("info", "duplicate-object", 0, 0, a.Name, "address %q duplicates %q (%s)", a.Name, o, a.Value)
		}
		vals[k] = a.Name
	}
	// overlapping port forwards
	for i, a := range c.NAT.DNAT {
		for _, b := range c.NAT.DNAT[i+1:] {
			if !a.Enabled || !b.Enabled || a.ExtAddress != b.ExtAddress {
				continue
			}
			pa, _ := config.ParsePorts(a.ExtPort)
			pb, _ := config.ParsePorts(b.ExtPort)
			if len(pa) == 1 && len(pb) == 1 && pa[0].Lo <= pb[0].Hi && pb[0].Lo <= pa[0].Hi &&
				(a.Protocol == b.Protocol || a.Protocol == "tcp/udp" || b.Protocol == "tcp/udp") && intfCovers(c, a.InIntf, b.InIntf) {
				add("warning", "dnat-overlap", 0, 0, b.Name, "port forward %d overlaps %d on port %s", b.ID, a.ID, b.ExtPort)
			}
		}
	}
	for _, ii := range c.AllInterfaces() {
		if ii.Role == "wan" && ii.Enabled {
			for _, a := range ii.Access {
				if a == "https" || a == "ssh" {
					if len(c.System.Admin.TrustedHosts) == 0 {
						add("warning", "wan-admin", 0, 0, ii.Name, "administrative access (%s) is open on WAN interface %s without trusted hosts", a, ii.Name)
					}
				}
				if a == "dns" {
					add("critical", "wan-dns", 0, 0, ii.Name, "DNS is reachable on WAN interface %s (open resolver)", ii.Name)
				}
			}
		}
	}
	sevRank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.SliceStable(f, func(i, j int) bool { return sevRank[f[i].Severity] < sevRank[f[j].Severity] })
	return f
}
