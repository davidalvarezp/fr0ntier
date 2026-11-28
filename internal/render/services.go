// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/dns"
)

// LeasesFile is where dnsmasq stores DHCP leases.
const LeasesFile = "/var/lib/fr0ntier/dhcp/dnsmasq.leases"

func renderDHCP(c *config.Config, env Env, b *Bundle) error {
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\n# DHCP / RA only - DNS is served by fr0ntier-dns\n", header)
	s.WriteString("port=0\nbind-dynamic\ndhcp-authoritative\nno-resolv\nno-hosts\n")
	fmt.Fprintf(&s, "dhcp-leasefile=%s\nlog-facility=-\n", LeasesFile)
	active := false
	for _, d := range c.DHCP.Servers {
		if !d.Enabled {
			continue
		}
		ii := c.Iface(d.Interface)
		if ii == nil || !ii.Enabled {
			continue
		}
		var pfx netip.Prefix
		for _, p := range c.IfacePrefixes(d.Interface) {
			if p.Addr().Is4() {
				pfx = p
				break
			}
		}
		if !pfx.IsValid() {
			continue
		}
		active = true
		tag := strings.ReplaceAll(d.Interface, "-", "_")
		fmt.Fprintf(&s, "\n# %s\ninterface=%s\n", d.Interface, d.Interface)
		fmt.Fprintf(&s, "dhcp-range=set:%s,%s,%s,%s,%s\n", tag, d.RangeStart, d.RangeEnd, prefixMask(pfx.Bits()), d.LeaseTime)
		gw := d.Gateway
		if gw == "" {
			gw = pfx.Addr().String()
		}
		fmt.Fprintf(&s, "dhcp-option=tag:%s,option:router,%s\n", tag, gw)
		dnsS := d.DNSServers
		if len(dnsS) == 0 {
			dnsS = []string{pfx.Addr().String()}
		}
		fmt.Fprintf(&s, "dhcp-option=tag:%s,option:dns-server,%s\n", tag, strings.Join(dnsS, ","))
		dom := d.Domain
		if dom == "" {
			dom = c.System.Domain
		}
		if dom != "" {
			fmt.Fprintf(&s, "dhcp-option=tag:%s,option:domain-name,%s\ndhcp-option=tag:%s,option:domain-search,%s\n", tag, dom, tag, dom)
		}
		if len(d.NTPServers) > 0 {
			fmt.Fprintf(&s, "dhcp-option=tag:%s,option:ntp-server,%s\n", tag, strings.Join(d.NTPServers, ","))
		}
		for _, o := range d.Options {
			fmt.Fprintf(&s, "dhcp-option=tag:%s,%s\n", tag, o)
		}
		if d.IPv6RA {
			for _, p := range c.IfacePrefixes(d.Interface) {
				if p.Addr().Is6() {
					fmt.Fprintf(&s, "dhcp-range=set:%s6,::,constructor:%s,ra-stateless,ra-names,12h\n", tag, d.Interface)
					s.WriteString("enable-ra\n")
					break
				}
			}
		}
	}
	for _, l := range c.DHCP.StaticLeases {
		fmt.Fprintf(&s, "dhcp-host=%s,%s,%s\n", strings.ToLower(l.MAC), l.IP, l.Name)
	}
	b.add("dhcp", "/etc/fr0ntier/dnsmasq.conf", 0o644, s.String())
	b.unit("dhcp", "fr0ntier-dhcp.service", active, false)
	return nil
}

func prefixMask(bits int) string {
	m := uint32(0xffffffff) << (32 - bits)
	if bits == 0 {
		m = 0
	}
	return fmt.Sprintf("%d.%d.%d.%d", m>>24, m>>16&0xff, m>>8&0xff, m&0xff)
}

func renderDNS(c *config.Config, env Env, b *Bundle) error {
	d := c.DNS
	sc := dns.ServerConfig{
		Listen:           []string{":53"},
		Upstreams:        d.Upstreams,
		Bootstrap:        d.Bootstrap,
		Strategy:         d.Strategy,
		CacheSize:        d.CacheSize,
		MinTTL:           d.MinTTL,
		MaxTTL:           d.MaxTTL,
		LocalDomain:      c.System.Domain,
		Hostname:         c.System.Hostname,
		Forwarders:       map[string][]string{},
		Blocking:         d.Blocking.Enabled,
		BlockMode:        d.Blocking.Mode,
		UpdateHours:      d.Blocking.UpdateHours,
		Allow:            d.Blocking.Allow,
		Deny:             d.Blocking.Deny,
		Bypass:           d.BypassClients,
		AllowNets:        []string{"127.0.0.0/8", "::1/128"},
		LeasesFile:       LeasesFile,
		RegisterDHCP:     d.RegisterDHCP,
		RebindProtection: d.RebindProtection,
		RateLimitQPS:     d.RateLimitQPS,
		QueryLog:         d.QueryLog,
		QueryLogDir:      "/var/lib/fr0ntier/logs/dns",
		QueryLogDays:     d.QueryLogDays,
		Anonymize:        d.AnonymizeClients,
		StatsSocket:      "/run/fr0ntier-dns/dns.sock",
		StateDir:         "/var/lib/fr0ntier/dns",
	}
	for _, l := range d.Blocking.Lists {
		if l.Enabled {
			sc.Lists = append(sc.Lists, dns.List{Name: l.Name, URL: l.URL})
		}
	}
	for _, f := range d.Forwarders {
		sc.Forwarders[strings.TrimSuffix(strings.ToLower(f.Name), ".")] = f.Servers
	}
	for _, r := range d.Records {
		sc.Records = append(sc.Records, dns.Record{Name: r.Name, Type: r.Type, Value: r.Value, TTL: r.TTL})
	}
	for _, l := range c.DHCP.StaticLeases {
		sc.Records = append(sc.Records, dns.Record{Name: l.Name, Type: "A", Value: l.IP, TTL: 300})
	}
	nets := map[string]bool{}
	for _, ii := range c.AllInterfaces() {
		if !ii.Enabled {
			continue
		}
		for _, p := range c.IfacePrefixes(ii.Name) {
			if ii.Role != "wan" {
				sc.HostIPs = append(sc.HostIPs, p.Addr().String())
			}
			if has(ii.Access, "dns") {
				nets[p.Masked().String()] = true
			}
		}
		if has(ii.Access, "dns") && ii.Kind == "openvpn" {
			for _, o := range c.OpenVPN {
				if o.Name == ii.Name && o.Network != "" {
					nets[o.Network] = true
				}
			}
		}
	}
	for _, w := range c.WireGuard {
		if has(w.AllowAccess, "dns") {
			for _, p := range w.Peers {
				for _, a := range p.AllowedIPs {
					if a != "0.0.0.0/0" && a != "::/0" {
						nets[a] = true
					}
				}
			}
		}
	}
	for n := range nets {
		sc.AllowNets = append(sc.AllowNets, n)
	}
	sort.Strings(sc.AllowNets)
	sort.Strings(sc.HostIPs)
	j, _ := json.MarshalIndent(sc, "", "  ")
	b.addOwned("dns", "/etc/fr0ntier/dns.json", 0o640, "root:fr0ntier-dns", string(j)+"\n")
	b.unit("dns", "fr0ntier-dns.service", d.Enabled, true)
	return nil
}
