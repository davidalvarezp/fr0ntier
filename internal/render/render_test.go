// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davidalvarezp/vixia/internal/config"
)

func fullConfig(t *testing.T) *config.Config {
	c, err := config.Init(config.InitOptions{Preset: "router", NICs: []config.NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}}})
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, _ := GenerateWGKey()
	c.WireGuard = append(c.WireGuard, config.WGTunnel{Name: "wg0", Enabled: true, PrivateKey: priv, ListenPort: 51820, Addresses: []string{"10.9.0.1/24"}, Role: "vpn",
		Peers: []config.WGPeer{{Name: "p", Enabled: true, PublicKey: pub, AllowedIPs: []string{"10.9.0.2/32"}}}})
	c.Addresses = append(c.Addresses, config.Address{Name: "a", Type: "subnet", Value: "192.168.10.0/25"}, config.Address{Name: "b", Type: "range", Value: "192.168.10.100-192.168.10.200"},
		config.Address{Name: "f", Type: "fqdn", Value: "example.org"}, config.Address{Name: "v6", Type: "subnet", Value: "2001:db8::/64"})
	c.Schedules = append(c.Schedules, config.Schedule{Name: "night", Days: []string{"sat"}, Start: "22:00", End: "06:00"})
	c.Policies = append(c.Policies, config.Policy{ID: 2, Name: "x", Enabled: true, SrcIntf: []string{"wg0"}, DstIntf: []string{"LAN"}, SrcAddr: []string{"all"},
		DstAddr: []string{"a", "b", "f", "v6"}, Service: []string{"WEB", "PING", "PING6", "SSH"}, Schedule: "night", Action: "reject", Log: true})
	c.NAT.DNAT = append(c.NAT.DNAT, config.DNATRule{ID: 1, Name: "w", Enabled: true, InIntf: []string{"WAN"}, Protocol: "tcp/udp", ExtPort: "8080", IntAddress: "192.168.10.5", IntPort: "80", AutoPolicy: true, Log: true})
	c.NAT.SNAT = append(c.NAT.SNAT, config.SNATRule{ID: 1, Enabled: true, OutIntf: []string{"port1"}, SrcAddr: []string{"a"}, DstAddr: []string{"all"}, Translation: "snat", ToAddress: "203.0.113.9"})
	c.IPsec = append(c.IPsec, config.IPsec{Name: "ipsec1", Enabled: true, IfID: 1, LocalAddress: "%any", RemoteAddress: "203.0.113.5", PSK: "0123456789abcdef0123",
		IKEProposals: "aes256gcm16-prfsha384-ecp384", ESPProposals: "aes256gcm16-ecp384", LocalSubnets: []string{"192.168.10.0/24"}, RemoteSubnets: []string{"10.50.0.0/16"}, StartAction: "start"})
	c.System.Admin.TrustedHosts = []string{"192.168.10.0/24", "fd00::/8"}
	if errs := config.Validate(c); len(errs) > 0 {
		t.Fatal(errs)
	}
	return c
}
