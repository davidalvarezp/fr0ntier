// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/config"
)

const netDir = "/etc/systemd/network"

type netFile struct {
	sections []string
}

func (n *netFile) sec(name string, kv ...string) {
	var s strings.Builder
	fmt.Fprintf(&s, "[%s]\n", name)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			continue
		}
		fmt.Fprintf(&s, "%s=%s\n", kv[i], kv[i+1])
	}
	n.sections = append(n.sections, s.String())
}

func (n *netFile) String() string {
	return "# " + header + "\n\n" + strings.Join(n.sections, "\n")
}

func itoa0(v int) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprint(v)
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func activation(enabled bool) string {
	if enabled {
		return "up"
	}
	return "down"
}

// gatewayFor returns the next hop used for host routes through an interface.
func gatewayFor(it *config.Interface) string {
	if it.Mode == "dhcp" {
		return "_dhcp4"
	}
	return it.Gateway
}

func renderNetworkd(c *config.Config, env Env, b *Bundle) error {
	extraRoutes := map[string][]string{} // iface -> [Route] sections
	routeSec := func(dst, gw string, metric int, typ string) string {
		nf := &netFile{}
		nf.sec("Route", "Destination", dst, "Gateway", gw, "Metric", itoa0(metric), "Type", typ)
		return nf.sections[0]
	}
	for _, r := range c.Routes {
		if !r.Enabled {
			continue
		}
		typ := ""
		if r.Type == "blackhole" || r.Type == "unreachable" {
			typ = r.Type
			// attach blackhole routes to the first enabled interface (networkd needs a link)
			if r.Interface == "" && len(c.Interfaces) > 0 {
				r.Interface = c.Interfaces[0].Name
			}
		}
		extraRoutes[r.Interface] = append(extraRoutes[r.Interface], routeSec(r.Destination, r.Gateway, r.Metric, typ))
	}
	// WireGuard default-route tunnels need a host route to the endpoint via the underlay.
	for _, w := range c.WireGuard {
		if !w.Enabled || !w.DefaultRoute {
			continue
		}
		under := c.Interface(w.Underlay)
		if under == nil {
			for i := range c.Interfaces {
				if c.Interfaces[i].Role == "wan" || c.Interfaces[i].Mode == "dhcp" {
					under = &c.Interfaces[i]
					break
				}
			}
		}
		if under == nil {
			b.note("wireguard %s: default route without underlay interface, endpoint may become unreachable", w.Name)
			continue
		}
		for _, p := range w.Peers {
			if !p.Enabled || p.Endpoint == "" {
				continue
			}
			host, _, _ := net.SplitHostPort(p.Endpoint)
			var ips []netip.Addr
			if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
				ips = []netip.Addr{a}
			} else {
				ips = env.LookupHost(host)
				if len(ips) == 0 {
					b.note("wireguard %s: could not resolve endpoint %s; host route not installed", w.Name, host)
				}
			}
			for _, ip := range ips {
				if ip.Is4() {
					extraRoutes[under.Name] = append(extraRoutes[under.Name], routeSec(ip.String()+"/32", gatewayFor(under), 1, ""))
				}
			}
		}
	}

	children := map[string][]string{}
	bridgeOf := map[string]string{}
	for _, it := range c.Interfaces {
		if it.Type == config.IfVLAN && it.Enabled {
			children[it.Parent] = append(children[it.Parent], it.Name)
		}
		if it.Type == config.IfBridge && it.Enabled {
			for _, m := range it.Members {
				bridgeOf[m] = it.Name
			}
		}
	}

	for _, it := range c.Interfaces {
		it := it
		switch it.Type {
		case config.IfPhysical, config.IfWiFi:
			lf := &netFile{}
			lf.sec("Match", "MACAddress", it.MAC)
			lf.sec("Link", "Name", it.Name, "NamePolicy", "", "MACAddressPolicy", "persistent")
			b.add("links", fmt.Sprintf("%s/10-fr0ntier-%s.link", netDir, it.Name), 0o644, lf.String())
		case config.IfVLAN:
			nd := &netFile{}
			nd.sec("NetDev", "Name", it.Name, "Kind", "vlan", "MTUBytes", itoa0(it.MTU))
			nd.sec("VLAN", "Id", fmt.Sprint(it.VLANID))
			b.add("networkd", fmt.Sprintf("%s/15-fr0ntier-%s.netdev", netDir, it.Name), 0o644, nd.String())
			b.Netdevs = append(b.Netdevs, it.Name)
		case config.IfBridge:
			nd := &netFile{}
			nd.sec("NetDev", "Name", it.Name, "Kind", "bridge", "MTUBytes", itoa0(it.MTU))
			nd.sec("Bridge", "STP", "no")
			b.add("networkd", fmt.Sprintf("%s/15-fr0ntier-%s.netdev", netDir, it.Name), 0o644, nd.String())
			b.Netdevs = append(b.Netdevs, it.Name)
		}
		nf := &netFile{}
		nf.sec("Match", "Name", it.Name)
		nf.sec("Link", "RequiredForOnline", "no", "ActivationPolicy", activation(it.Enabled), "MTUBytes", itoa0(it.MTU))
		kv := []string{}
		if br, ok := bridgeOf[it.Name]; ok {
			if it.Type != config.IfWiFi { // hostapd attaches wifi to the bridge
				kv = append(kv, "Bridge", br)
			}
			kv = append(kv, "LinkLocalAddressing", "no")
			nf.sec("Network", kv...)
			b.add("networkd", fmt.Sprintf("%s/20-fr0ntier-%s.network", netDir, it.Name), 0o644, nf.String())
			continue
		}
		dhcp := "no"
		v4dhcp := it.Mode == "dhcp"
		v6dhcp := it.IPv6Mode == "dhcpv6"
		switch {
		case v4dhcp && v6dhcp:
			dhcp = "yes"
		case v4dhcp:
			dhcp = "ipv4"
		case v6dhcp:
			dhcp = "ipv6"
		}
		kv = append(kv, "DHCP", dhcp, "ConfigureWithoutCarrier", "yes",
			"IPv6AcceptRA", yesno(it.IPv6Mode == "slaac" || it.IPv6Mode == "dhcpv6"),
			"LinkLocalAddressing", map[bool]string{true: "ipv6", false: "no"}[it.IPv6Mode != "none" && it.IPv6Mode != ""])
		var addrs []string
		if it.Mode == "static" || it.IPv6Mode == "static" {
			addrs = it.Addresses
		}
		nf.sec("Network", kv...)
		var s strings.Builder
		s.WriteString(nf.String())
		for _, ch := range children[it.Name] {
			fmt.Fprintf(&s, "VLAN=%s\n", ch)
		}
		for _, a := range addrs {
			fmt.Fprintf(&s, "\n[Address]\nAddress=%s\n", a)
		}
		metric := it.Metric
		if metric == 0 && it.Role == "wan" {
			metric = 100
		}
		if v4dhcp {
			fmt.Fprintf(&s, "\n[DHCPv4]\nClientIdentifier=mac\nUseDNS=no\nUseNTP=no\nUseHostname=no\nSendHostname=yes\nRouteMetric=%d\n", nz(metric, 1024))
		}
		if v6dhcp {
			s.WriteString("\n[DHCPv6]\nUseDNS=no\nUseNTP=no\n")
		}
		if it.IPv6Mode == "slaac" || v6dhcp {
			fmt.Fprintf(&s, "\n[IPv6AcceptRA]\nUseDNS=no\nRouteMetric=%d\n", nz(metric, 1024))
		}
		if it.Mode == "static" && it.Gateway != "" {
			s.WriteString("\n" + routeSec("0.0.0.0/0", it.Gateway, metric, ""))
		}
		if it.IPv6Mode == "static" && it.Gateway6 != "" {
			s.WriteString("\n" + routeSec("::/0", it.Gateway6, metric, ""))
		}
		for _, r := range extraRoutes[it.Name] {
			s.WriteString("\n" + r)
		}
		if it.EgressMbit > 0 {
			fmt.Fprintf(&s, "\n[CAKE]\nBandwidth=%dM\n", it.EgressMbit)
		}
		b.add("networkd", fmt.Sprintf("%s/20-fr0ntier-%s.network", netDir, it.Name), 0o644, s.String())
	}

	// WireGuard tunnels
	for _, w := range c.WireGuard {
		nd := &netFile{}
		nd.sec("NetDev", "Name", w.Name, "Kind", "wireguard", "MTUBytes", itoa0(w.MTU), "Description", w.Description)
		nd.sec("WireGuard", "PrivateKeyFile", "/etc/fr0ntier/wireguard/"+w.Name+".key", "ListenPort", itoa0(w.ListenPort))
		for _, p := range w.Peers {
			if !p.Enabled {
				continue
			}
			nd.sec("WireGuardPeer", "PublicKey", p.PublicKey, "PresharedKey", p.PresharedKey, "Endpoint", p.Endpoint,
				"AllowedIPs", strings.Join(p.AllowedIPs, ","), "PersistentKeepalive", itoa0(p.Keepalive))
		}
		b.addOwned("networkd", fmt.Sprintf("%s/15-fr0ntier-%s.netdev", netDir, w.Name), 0o640, "root:systemd-network", nd.String())
		b.Netdevs = append(b.Netdevs, w.Name)
		nf := &netFile{}
		nf.sec("Match", "Name", w.Name)
		nf.sec("Link", "RequiredForOnline", "no", "ActivationPolicy", activation(w.Enabled))
		nf.sec("Network", "LinkLocalAddressing", "no", "ConfigureWithoutCarrier", "yes")
		var s strings.Builder
		s.WriteString(nf.String())
		for _, a := range w.Addresses {
			fmt.Fprintf(&s, "\n[Address]\nAddress=%s\n", a)
		}
		seen := map[string]bool{}
		if w.DefaultRoute {
			s.WriteString("\n" + routeSec("0.0.0.0/0", "", nz(w.Metric, 10), ""))
			seen["0.0.0.0/0"] = true
		}
		for _, p := range w.Peers {
			if !p.Enabled || !p.RouteAllowedIPs {
				continue
			}
			for _, a := range p.AllowedIPs {
				if seen[a] || (a == "0.0.0.0/0" && !w.DefaultRoute) {
					continue
				}
				seen[a] = true
				s.WriteString("\n" + routeSec(a, "", w.Metric, ""))
			}
		}
		b.add("networkd", fmt.Sprintf("%s/20-fr0ntier-%s.network", netDir, w.Name), 0o644, s.String())
	}

	// Route-based IPsec (XFRM interfaces)
	for _, x := range c.IPsec {
		nd := &netFile{}
		nd.sec("NetDev", "Name", x.Name, "Kind", "xfrm")
		nd.sec("Xfrm", "InterfaceId", fmt.Sprint(x.IfID), "Independent", "yes")
		b.add("networkd", fmt.Sprintf("%s/15-fr0ntier-%s.netdev", netDir, x.Name), 0o644, nd.String())
		b.Netdevs = append(b.Netdevs, x.Name)
		nf := &netFile{}
		nf.sec("Match", "Name", x.Name)
		nf.sec("Link", "RequiredForOnline", "no", "ActivationPolicy", activation(x.Enabled))
		nf.sec("Network", "LinkLocalAddressing", "no", "ConfigureWithoutCarrier", "yes")
		var s strings.Builder
		s.WriteString(nf.String())
		for _, r := range x.RemoteSubnets {
			s.WriteString("\n" + routeSec(r, "", 0, ""))
		}
		b.add("networkd", fmt.Sprintf("%s/20-fr0ntier-%s.network", netDir, x.Name), 0o644, s.String())
	}

	// OpenVPN tun devices are configured by OpenVPN itself.
	for _, o := range c.OpenVPN {
		nf := &netFile{}
		nf.sec("Match", "Name", o.Name)
		nf.sec("Link", "Unmanaged", "yes")
		b.add("networkd", fmt.Sprintf("%s/20-fr0ntier-%s.network", netDir, o.Name), 0o644, nf.String())
	}
	sort.Strings(b.Netdevs)
	b.unit("networkd", "systemd-networkd.service", true, true)
	return nil
}

func nz(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}
