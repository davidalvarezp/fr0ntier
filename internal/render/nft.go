// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
)

// NFLogGroup is the netlink log group used by every logging rule.
const NFLogGroup = 7310

var dayNames = map[string]string{"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday", "fri": "Friday", "sat": "Saturday", "sun": "Sunday"}

type nftCtx struct {
	c    *config.Config
	b    *Bundle
	sets []string // set declarations
}

// MergeAddrs merges overlapping/adjacent items and returns nft elements.
func MergeAddrs(items []config.AddrItem) []string {
	type rng struct{ lo, hi netip.Addr }
	var rs []rng
	for _, it := range items {
		lo, hi := it.Bounds()
		rs = append(rs, rng{lo, hi})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo.Less(rs[j].lo) })
	var merged []rng
	for _, r := range rs {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			if !last.hi.Less(r.lo) || last.hi.Next() == r.lo {
				if last.hi.Less(r.hi) {
					last.hi = r.hi
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	var out []string
	for _, r := range merged {
		out = append(out, rangeString(r.lo, r.hi))
	}
	return out
}

func rangeString(lo, hi netip.Addr) string {
	if lo == hi {
		return lo.String()
	}
	for bits := 0; bits <= lo.BitLen(); bits++ {
		p := netip.PrefixFrom(lo, bits)
		if p.Masked().Addr() != lo {
			continue
		}
		_, h := config.AddrItem{Prefix: p}.Bounds()
		if h == hi {
			return p.String()
		}
	}
	return lo.String() + "-" + hi.String()
}

func mergePorts(ps []config.PortRange) []string {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Lo < ps[j].Lo })
	var m []config.PortRange
	for _, p := range ps {
		if n := len(m); n > 0 && p.Lo <= m[n-1].Hi+1 {
			if p.Hi > m[n-1].Hi {
				m[n-1].Hi = p.Hi
			}
			continue
		}
		m = append(m, p)
	}
	var out []string
	for _, p := range m {
		out = append(out, p.String())
	}
	return out
}

func setExpr(elems []string) string {
	if len(elems) == 1 {
		return elems[0]
	}
	return "{ " + strings.Join(elems, ", ") + " }"
}

func ifaceMatch(dir string, devs []string, any bool) string {
	if any {
		return ""
	}
	if len(devs) == 1 {
		return dir + "name " + q(devs[0]) + " "
	}
	return dir + "name { " + quoteList(devs) + " } "
}

// addrMatch returns the match for one family, or ok=false if the family is impossible.
func (n *nftCtx) addrMatch(fam int, field string, s config.AddrSet, setName string) (string, bool) {
	if s.Any {
		return "", true
	}
	items := s.V4
	proto, typ := "ip", "ipv4_addr"
	if fam == 6 {
		items, proto, typ = s.V6, "ip6", "ipv6_addr"
	}
	if len(items) == 0 && len(s.FQDNs) == 0 {
		return "", false
	}
	elems := MergeAddrs(items)
	if len(s.FQDNs) > 0 {
		name := fmt.Sprintf("%s%d", setName, fam)
		decl := fmt.Sprintf("\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n", name, typ)
		if len(elems) > 0 {
			decl += "\t\telements = { " + strings.Join(elems, ", ") + " }\n"
		}
		n.sets = append(n.sets, decl+"\t}\n")
		n.b.FQDN = append(n.b.FQDN, FQDNSet{Set: name, Family: fam, Literals: elems, FQDNs: s.FQDNs})
		return fmt.Sprintf("%s %s @%s ", proto, field, name), true
	}
	return fmt.Sprintf("%s %s %s ", proto, field, setExpr(elems)), true
}

type protoMatch struct {
	fam  int // 0 any, 4 or 6 only
	expr string
}

func protoMatches(specs []config.SvcSpec, any bool) []protoMatch {
	if any {
		return []protoMatch{{0, ""}}
	}
	var tcp, udp []config.PortRange
	tcpAll, udpAll := false, false
	var out []protoMatch
	nums := map[int]bool{}
	icmp4, icmp6 := map[string]bool{}, map[string]bool{}
	for _, s := range specs {
		switch s.Proto {
		case "tcp":
			if len(s.Ports) == 0 {
				tcpAll = true
			}
			tcp = append(tcp, s.Ports...)
		case "udp":
			if len(s.Ports) == 0 {
				udpAll = true
			}
			udp = append(udp, s.Ports...)
		case "icmp":
			icmp4[s.ICMPType] = true
		case "icmpv6":
			icmp6[s.ICMPType] = true
		case "num":
			nums[s.ProtoNum] = true
		}
	}
	if tcpAll {
		out = append(out, protoMatch{0, "meta l4proto tcp "})
	} else if len(tcp) > 0 {
		out = append(out, protoMatch{0, "tcp dport " + setExpr(mergePorts(tcp)) + " "})
	}
	if udpAll {
		out = append(out, protoMatch{0, "meta l4proto udp "})
	} else if len(udp) > 0 {
		out = append(out, protoMatch{0, "udp dport " + setExpr(mergePorts(udp)) + " "})
	}
	icmpExpr := func(kind, l4 string, types map[string]bool) string {
		if types[""] || len(types) == 0 {
			return "meta l4proto " + l4 + " "
		}
		var t []string
		for k := range types {
			t = append(t, k)
		}
		sort.Strings(t)
		return kind + " type " + setExpr(t) + " "
	}
	if len(icmp4) > 0 {
		out = append(out, protoMatch{4, icmpExpr("icmp", "icmp", icmp4)})
	}
	if len(icmp6) > 0 {
		out = append(out, protoMatch{6, icmpExpr("icmpv6", "ipv6-icmp", icmp6)})
	}
	if len(nums) > 0 {
		var ns []string
		for k := range nums {
			ns = append(ns, strconv.Itoa(k))
		}
		sort.Strings(ns)
		out = append(out, protoMatch{0, "meta l4proto " + setExpr(ns) + " "})
	}
	return out
}

func scheduleMatch(s *config.Schedule) string {
	if s == nil {
		return ""
	}
	var out string
	if len(s.Days) > 0 && len(s.Days) < 7 {
		var d []string
		for _, x := range s.Days {
			d = append(d, q(dayNames[x]))
		}
		out += "meta day { " + strings.Join(d, ", ") + " } "
	}
	if s.Start != "" && s.End != "" && !(s.Start == "00:00" && s.End == "23:59") {
		out += fmt.Sprintf("meta hour %q-%q ", s.Start, s.End)
	}
	return out
}

func (n *nftCtx) logStmt(prefix string) string {
	if n.c.Firewall.LogBackend == "kmsg" {
		return fmt.Sprintf("log prefix %q level info ", prefix+" ")
	}
	return fmt.Sprintf("log prefix %q group %d ", prefix, NFLogGroup)
}

func (n *nftCtx) limit() string {
	r := n.c.Firewall.LogRate
	return fmt.Sprintf("limit rate %d/second burst %d packets ", r, r*2)
}

func verdict(a string) string {
	switch a {
	case "accept":
		return "accept"
	case "reject":
		return "reject"
	default:
		return "drop"
	}
}

// policyRules expands one policy into nft rules.
func (n *nftCtx) policyRules(p config.Policy) ([]string, error) {
	c := n.c
	src, srcAny, err := c.ResolveIntfs(p.SrcIntf)
	if err != nil {
		return nil, err
	}
	dst, dstAny, err := c.ResolveIntfs(p.DstIntf)
	if err != nil {
		return nil, err
	}
	sa, err := c.ResolveAddrs(p.SrcAddr)
	if err != nil {
		return nil, err
	}
	da, err := c.ResolveAddrs(p.DstAddr)
	if err != nil {
		return nil, err
	}
	specs, svcAny, err := c.ResolveServices(p.Service)
	if err != nil {
		return nil, err
	}
	if (!srcAny && len(src) == 0) || (!dstAny && len(dst) == 0) {
		return nil, nil // empty zone: nothing to match
	}
	ifm := ifaceMatch("iif", src, srcAny) + ifaceMatch("oif", dst, dstAny)
	sched := scheduleMatch(c.Schedule(p.Schedule))
	comment := fmt.Sprintf("comment %q", fmt.Sprintf("vx:pol:%d", p.ID))
	fams := []int{0}
	if !sa.Any || !da.Any {
		fams = []int{4, 6}
	}
	var rules []string
	for _, fam := range fams {
		var am string
		if fam != 0 {
			s1, ok1 := n.addrMatch(fam, "saddr", sa, fmt.Sprintf("fq_p%d_s", p.ID))
			d1, ok2 := n.addrMatch(fam, "daddr", da, fmt.Sprintf("fq_p%d_d", p.ID))
			if !ok1 || !ok2 {
				continue
			}
			am = s1 + d1
		}
		for _, pm := range protoMatches(specs, svcAny) {
			if pm.fam != 0 && fam != 0 && pm.fam != fam {
				continue
			}
			match := ifm + am + pm.expr + sched
			if p.Log {
				rules = append(rules, match+n.limit()+n.logStmt(fmt.Sprintf("vx:fwd:%d:%s", p.ID, p.Action)))
			}
			rules = append(rules, match+"counter "+verdict(p.Action)+" "+comment)
		}
	}
	return rules, nil
}

func accessPorts(c *config.Config, kind string) (proto string, ports []string) {
	switch kind {
	case "https":
		return "tcp", []string{strconv.Itoa(c.System.Admin.HTTPSPort)}
	case "ssh":
		return "tcp", []string{strconv.Itoa(c.System.SSHPort)}
	case "dns":
		return "tcp/udp", []string{"53"}
	case "dhcp":
		return "udp", []string{"67", "547"}
	case "ntp":
		return "udp", []string{"123"}
	case "prometheus":
		var ps []string
		for _, e := range c.Monitoring.Exporters {
			if e.Type == "prometheus" && e.Enabled {
				if _, p, err := net.SplitHostPort(e.Address); err == nil {
					ps = append(ps, p)
				}
			}
		}
		return "tcp", ps
	}
	return "", nil
}
