// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/config"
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
	comment := fmt.Sprintf("comment %q", fmt.Sprintf("fr:pol:%d", p.ID))
	fams := []int{0}
	if !sa.Any || !da.Any {
		fams = []int{4, 6}
	}
	// identity: only tunnel addresses of connected members of the groups
	// (sets maintained at runtime by the VPN authenticator, IPv4 only)
	idm := []string{""}
	if len(p.Groups) > 0 {
		idm = nil
		for _, g := range p.Groups {
			idm = append(idm, fmt.Sprintf("ip saddr @%s ", config.GroupSetName(g)))
		}
	}
	var rules []string
	for _, fam := range fams {
		if fam == 6 && len(p.Groups) > 0 {
			continue
		}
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
			if len(p.Groups) > 0 && pm.fam == 6 {
				continue
			}
			for _, id := range idm {
				match := ifm + id + am + pm.expr + sched
				if p.Log {
					rules = append(rules, match+n.limit()+n.logStmt(fmt.Sprintf("fr:fwd:%d:%s", p.ID, p.Action)))
				}
				rules = append(rules, match+"counter "+verdict(p.Action)+" "+comment)
			}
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

func renderNftables(c *config.Config, env Env, b *Bundle) error {
	n := &nftCtx{c: c, b: b}
	fw := c.Firewall
	var in, fwd, pre, post []string
	add := func(dst *[]string, r string) { *dst = append(*dst, strings.TrimSpace(r)) }

	// ---------------------------------------------------------- input
	add(&in, "ct state vmap { established : accept, related : accept, invalid : drop }")
	add(&in, `iif "lo" accept`)
	add(&in, "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } ip6 hoplimit 255 accept")
	add(&in, "icmpv6 type { mld-listener-query, mld-listener-report, mld2-listener-report } accept")
	add(&in, "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept")
	add(&in, "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept")
	for _, g := range c.UserGroups {
		n.sets = append(n.sets, fmt.Sprintf("\tset %s {\n\t\ttype ipv4_addr\n\t\tcomment \"user group %s\"\n\t}\n", config.GroupSetName(g.Name), g.Name))
	}
	if fw.SynFloodProtect {
		n.sets = append(n.sets,
			"\tset synflood4 {\n\t\ttype ipv4_addr\n\t\tflags dynamic, timeout\n\t\ttimeout 60s\n\t\tsize 65535\n\t}\n",
			"\tset synflood6 {\n\t\ttype ipv6_addr\n\t\tflags dynamic, timeout\n\t\ttimeout 60s\n\t\tsize 65535\n\t}\n")
		r := fw.SynFloodRate
		add(&in, fmt.Sprintf("tcp flags & (fin|syn|rst|ack) == syn update @synflood4 { ip saddr limit rate over %d/second burst %d packets } counter drop comment \"fr:in:synflood\"", r, r*2))
		add(&in, fmt.Sprintf("tcp flags & (fin|syn|rst|ack) == syn update @synflood6 { ip6 saddr limit rate over %d/second burst %d packets } counter drop comment \"fr:in:synflood\"", r, r*2))
	}
	// trusted hosts for management
	th, _ := c.ResolveAddrs(c.System.Admin.TrustedHosts)
	trusted := map[int]string{}
	if len(c.System.Admin.TrustedHosts) > 0 {
		if e := MergeAddrs(th.V4); len(e) > 0 {
			n.sets = append(n.sets, "\tset admin_trusted4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { "+strings.Join(e, ", ")+" }\n\t}\n")
			trusted[4] = "ip saddr @admin_trusted4 "
		}
		if e := MergeAddrs(th.V6); len(e) > 0 {
			n.sets = append(n.sets, "\tset admin_trusted6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { "+strings.Join(e, ", ")+" }\n\t}\n")
			trusted[6] = "ip6 saddr @admin_trusted6 "
		}
	}
	accessIfs := map[string][]string{}
	var dhcpClients, dhcp6Clients []string
	for _, ii := range c.AllInterfaces() {
		if !ii.Enabled {
			continue
		}
		for _, a := range ii.Access {
			accessIfs[a] = append(accessIfs[a], ii.Name)
		}
		if it := c.Interface(ii.Name); it != nil {
			if it.Mode == "dhcp" {
				dhcpClients = append(dhcpClients, it.Name)
			}
			if it.IPv6Mode == "dhcpv6" || it.IPv6Mode == "slaac" {
				dhcp6Clients = append(dhcp6Clients, it.Name)
			}
		}
	}
	if len(dhcpClients) > 0 {
		add(&in, ifaceMatch("iif", dhcpClients, false)+"udp sport 67 udp dport 68 accept comment \"fr:in:dhcp-client\"")
	}
	if len(dhcp6Clients) > 0 {
		add(&in, ifaceMatch("iif", dhcp6Clients, false)+"udp sport 547 udp dport 546 accept comment \"fr:in:dhcp6-client\"")
	}
	for _, kind := range []string{"https", "ssh", "ping", "dns", "dhcp", "ntp", "prometheus"} {
		ifs := accessIfs[kind]
		if len(ifs) == 0 {
			continue
		}
		sort.Strings(ifs)
		im := ifaceMatch("iif", ifs, false)
		cm := fmt.Sprintf(" comment \"fr:in:access:%s\"", kind)
		if kind == "ping" {
			add(&in, fmt.Sprintf("%sicmp type echo-request limit rate %d/second burst %d packets accept%s", im, fw.ICMPRate, fw.ICMPRate*2, cm))
			add(&in, fmt.Sprintf("%sicmpv6 type echo-request limit rate %d/second burst %d packets accept%s", im, fw.ICMPRate, fw.ICMPRate*2, cm))
			continue
		}
		proto, ports := accessPorts(c, kind)
		if len(ports) == 0 {
			continue
		}
		pm := setExpr(ports)
		var l4 []string
		if proto == "tcp/udp" {
			l4 = []string{"tcp", "udp"}
		} else {
			l4 = []string{proto}
		}
		for _, l := range l4 {
			if (kind == "https" || kind == "ssh") && len(trusted) > 0 {
				for _, fam := range []int{4, 6} {
					if t, ok := trusted[fam]; ok {
						add(&in, fmt.Sprintf("%s%s%s dport %s accept%s", im, t, l, pm, cm))
					}
				}
				continue
			}
			add(&in, fmt.Sprintf("%s%s dport %s accept%s", im, l, pm, cm))
		}
	}
	for _, w := range c.WireGuard {
		if w.Enabled && w.ListenPort > 0 {
			add(&in, fmt.Sprintf("udp dport %d accept comment \"fr:in:wireguard:%s\"", w.ListenPort, w.Name))
		}
	}
	for _, o := range c.OpenVPN {
		if o.Enabled && o.Mode == "server" {
			add(&in, fmt.Sprintf("%s dport %d accept comment \"fr:in:openvpn:%s\"", o.Proto, o.Port, o.Name))
		}
	}
	ipsecOn := false
	for _, s := range c.IPsec {
		ipsecOn = ipsecOn || s.Enabled
	}
	if ipsecOn {
		add(&in, `udp dport { 500, 4500 } accept comment "fr:in:ipsec"`)
		add(&in, `meta l4proto esp accept comment "fr:in:ipsec"`)
	}
	if ps := c.Proxy.Settings; ps.Enabled {
		hosts := 0
		for _, h := range c.Proxy.Hosts {
			if h.Enabled {
				hosts++
			}
		}
		if ifs, anyIf, err := c.ResolveIntfs(ps.Interfaces); err == nil && hosts > 0 && (anyIf || len(ifs) > 0) {
			add(&in, ifaceMatch("iif", ifs, anyIf)+fmt.Sprintf("tcp dport { %d, %d } accept comment \"fr:in:proxy\"", ps.HTTPPort, ps.HTTPSPort))
		}
	}
	if fw.LogDefaultDeny {
		add(&in, n.limit()+n.logStmt("fr:in:default:deny"))
	}
	add(&in, `counter drop comment "fr:in:default"`)

	// ---------------------------------------------------------- forward
	if fw.MSSClamp {
		add(&fwd, "tcp flags syn tcp option maxseg size set rt mtu")
	}
	add(&fwd, "ct state vmap { established : accept, related : accept, invalid : drop }")
	for _, d := range c.NAT.DNAT {
		if !d.Enabled || !d.AutoPolicy {
			continue
		}
		in, inAny, err := c.ResolveIntfs(d.InIntf)
		if err != nil {
			return err
		}
		port := d.IntPort
		if port == "" {
			port = d.ExtPort
		}
		var l4 string
		switch d.Protocol {
		case "tcp/udp":
			l4 = "meta l4proto { tcp, udp } th dport " + port
		default:
			l4 = d.Protocol + " dport " + port
		}
		base := fmt.Sprintf("%sip daddr %s %s ct status dnat ", ifaceMatch("iif", in, inAny), d.IntAddress, l4)
		if d.Log {
			add(&fwd, base+n.limit()+n.logStmt(fmt.Sprintf("fr:dnat:%d:accept", d.ID)))
		}
		add(&fwd, base+fmt.Sprintf("counter accept comment \"fr:dnat:%d\"", d.ID))
	}
	for _, p := range c.Policies {
		if !p.Enabled {
			continue
		}
		rs, err := n.policyRules(p)
		if err != nil {
			return fmt.Errorf("policy %d: %w", p.ID, err)
		}
		for _, r := range rs {
			add(&fwd, r)
		}
	}
	for _, z := range c.Zones {
		if z.IntraZone == "allow" && len(z.Interfaces) > 0 {
			m := "{ " + quoteList(z.Interfaces) + " }"
			add(&fwd, fmt.Sprintf("iifname %s oifname %s counter accept comment \"fr:zone:%s\"", m, m, z.Name))
		}
	}
	if fw.LogDefaultDeny {
		add(&fwd, n.limit()+n.logStmt("fr:fwd:default:deny"))
	}
	add(&fwd, `counter drop comment "fr:fwd:default"`)

	// ---------------------------------------------------------- NAT
	for _, d := range c.NAT.DNAT {
		if !d.Enabled {
			continue
		}
		in, inAny, _ := c.ResolveIntfs(d.InIntf)
		m := ifaceMatch("iif", in, inAny)
		if sa, err := c.ResolveAddrs(d.SrcAddr); err == nil && !sa.Any {
			if e := MergeAddrs(sa.V4); len(e) > 0 {
				m += "ip saddr " + setExpr(e) + " "
			}
		}
		if d.ExtAddress != "" {
			m += "ip daddr " + d.ExtAddress + " "
		}
		switch d.Protocol {
		case "tcp/udp":
			m += "meta l4proto { tcp, udp } th dport " + d.ExtPort + " "
		default:
			m += d.Protocol + " dport " + d.ExtPort + " "
		}
		to := d.IntAddress
		if d.IntPort != "" && d.IntPort != d.ExtPort {
			to += ":" + d.IntPort
		}
		add(&pre, fmt.Sprintf("%sdnat ip to %s comment \"fr:dnat:%d\"", m, to, d.ID))
	}
	for _, s := range c.NAT.SNAT {
		if !s.Enabled {
			continue
		}
		out, outAny, _ := c.ResolveIntfs(s.OutIntf)
		m := ifaceMatch("oif", out, outAny)
		sa, _ := c.ResolveAddrs(s.SrcAddr)
		da, _ := c.ResolveAddrs(s.DstAddr)
		if !sa.Any {
			if e := MergeAddrs(sa.V4); len(e) > 0 {
				m += "ip saddr " + setExpr(e) + " "
			} else {
				continue
			}
		}
		if !da.Any {
			if e := MergeAddrs(da.V4); len(e) > 0 {
				m += "ip daddr " + setExpr(e) + " "
			} else {
				continue
			}
		}
		var act string
		switch s.Translation {
		case "masquerade":
			act = "masquerade"
		case "snat":
			act = "snat ip to " + s.ToAddress
		default:
			act = "accept"
		}
		if sa.Any && da.Any {
			m += "meta nfproto ipv4 "
		}
		add(&post, fmt.Sprintf("%s%s comment \"fr:snat:%d\"", m, act, s.ID))
	}
	var wans []string
	for _, ii := range c.AllInterfaces() {
		if ii.Role == "wan" && ii.Enabled {
			wans = append(wans, ii.Name)
		}
	}
	for _, p := range c.Policies {
		if !p.Enabled || !p.NAT || p.Action != "accept" {
			continue
		}
		out, outAny, _ := c.ResolveIntfs(p.DstIntf)
		if outAny {
			out = wans
		}
		if len(out) == 0 {
			b.note("policy %d: NAT enabled but no outgoing WAN interface", p.ID)
			continue
		}
		m := ifaceMatch("oif", out, false)
		if src, _, _ := c.ResolveIntfs(p.SrcIntf); len(src) > 0 {
			m = ifaceMatch("iif", src, false) + m
		}
		sa, _ := c.ResolveAddrs(p.SrcAddr)
		if !sa.Any {
			e := MergeAddrs(sa.V4)
			if len(e) == 0 {
				continue
			}
			m += "ip saddr " + setExpr(e) + " "
		} else {
			m += "meta nfproto ipv4 "
		}
		add(&post, fmt.Sprintf("%smasquerade comment \"fr:pol:%d\"", m, p.ID))
	}

	var s strings.Builder
	fmt.Fprintf(&s, "#!/usr/sbin/nft -f\n# %s\n\n", header)
	s.WriteString("table inet fr0ntier\ndelete table inet fr0ntier\ntable inet fr0ntier_nat\ndelete table inet fr0ntier_nat\n\n")
	s.WriteString("table inet fr0ntier {\n")
	for _, d := range n.sets {
		s.WriteString(d)
	}
	chain := func(name, hook string, policy string, rules []string) {
		fmt.Fprintf(&s, "\tchain %s {\n\t\ttype filter hook %s priority filter; policy %s;\n", name, hook, policy)
		for _, r := range rules {
			s.WriteString("\t\t" + r + "\n")
		}
		s.WriteString("\t}\n")
	}
	chain("input", "input", "drop", in)
	chain("forward", "forward", "drop", fwd)
	chain("output", "output", "accept", nil)
	s.WriteString("}\n\ntable inet fr0ntier_nat {\n")
	s.WriteString("\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range pre {
		s.WriteString("\t\t" + r + "\n")
	}
	s.WriteString("\t}\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	for _, r := range post {
		s.WriteString("\t\t" + r + "\n")
	}
	s.WriteString("\t}\n}\n")
	b.add("nftables", "/etc/fr0ntier/nftables.nft", 0o600, s.String())
	return nil
}

// renderFastpath renders the flowtable (software flow offload). It lives in
// its own table so that a missing device never prevents the firewall itself
// from loading at boot.
func renderFastpath(c *config.Config, env Env, b *Bundle) error {
	var devs []string
	if c.Firewall.FastPath {
		for _, it := range c.Interfaces {
			if it.Enabled && (it.Type == config.IfPhysical || it.Type == config.IfVLAN || it.Type == config.IfBridge) && env.LinkExists(it.Name) {
				devs = append(devs, it.Name)
			}
		}
	}
	sort.Strings(devs)
	var s strings.Builder
	fmt.Fprintf(&s, "#!/usr/sbin/nft -f\n# %s\n\ntable inet fr0ntier_fp\ndelete table inet fr0ntier_fp\n", header)
	if len(devs) > 0 {
		s.WriteString("\ntable inet fr0ntier_fp {\n")
		fmt.Fprintf(&s, "\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { %s }\n\t\tcounter\n\t}\n", quoteList(devs))
		s.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n")
		s.WriteString("\t\tmeta l4proto { tcp, udp } ct state established flow add @ft\n\t}\n}\n")
	}
	b.add("fastpath", "/etc/fr0ntier/fastpath.nft", 0o600, s.String())
	return nil
}
