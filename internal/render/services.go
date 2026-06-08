// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/dns"
)

// LeasesFile is where dnsmasq stores DHCP leases.
const LeasesFile = "/var/lib/vixia/dhcp/dnsmasq.leases"

func renderDHCP(c *config.Config, env Env, b *Bundle) error {
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\n# DHCP / RA only - DNS is served by vixia-dns\n", header)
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
	b.add("dhcp", "/etc/vixia/dnsmasq.conf", 0o644, s.String())
	b.unit("dhcp", "vixia-dhcp.service", active, false)
	return nil
}

func prefixMask(bits int) string {
	m := uint32(0xffffffff) << (32 - bits)
	if bits == 0 {
		m = 0
	}
	return fmt.Sprintf("%d.%d.%d.%d", m>>24, m>>16&0xff, m>>8&0xff, m&0xff)
}
