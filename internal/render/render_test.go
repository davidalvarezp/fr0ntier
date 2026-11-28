// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davidalvarezp/fr0ntier/internal/config"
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
	c.UserGroups = []config.UserGroup{{Name: "sales"}, {Name: "it-admins"}}
	c.Policies = append(c.Policies, config.Policy{ID: 3, Name: "id", Enabled: true, SrcIntf: []string{"wg0"}, DstIntf: []string{"LAN"}, SrcAddr: []string{"all"},
		DstAddr: []string{"a", "v6"}, Service: []string{"HTTPS", "PING6"}, Schedule: "always", Action: "accept", Groups: []string{"sales", "it-admins"}})
	if errs := config.Validate(c); len(errs) > 0 {
		t.Fatal(errs)
	}
	return c
}

func TestNftablesRulesetIsAcceptedByKernel(t *testing.T) {
	c := fullConfig(t)
	b, err := All(c, Env{PKI: &PKI{Dir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	var nft string
	for _, f := range b.Files {
		if f.Path == "/etc/fr0ntier/nftables.nft" {
			nft = string(f.Content)
		}
	}
	for _, want := range []string{"dnat ip to 192.168.10.5:80", "snat ip to 203.0.113.9", `meta hour "22:00"-"06:00"`, "192.168.10.0-192.168.10.200", "@fq_p2_d4", "reject", "fr:pol:2",
		"set ug_it_admins {", "ip saddr @ug_sales ip daddr 192.168.10.0/25 tcp dport 443", "ip saddr @ug_it_admins"} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("nft -c needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	p := filepath.Join(t.TempDir(), "r.nft")
	os.WriteFile(p, []byte(nft), 0o600)
	if out, err := exec.Command("nft", "-c", "-f", p).CombinedOutput(); err != nil {
		if strings.Contains(string(out), "Operation not permitted") {
			t.Skip("netlink not permitted")
		}
		t.Fatalf("kernel rejected ruleset: %s\n%s", out, nft)
	}
}

func TestMergeAddrs(t *testing.T) {
	items := []config.AddrItem{}
	for _, v := range []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.0.5", "10.0.3.1-10.0.3.9"} {
		it, _ := config.ParseAddrValue(v)
		items = append(items, it)
	}
	got := strings.Join(MergeAddrs(items), ",")
	if got != "10.0.0.0/23,10.0.3.1-10.0.3.9" {
		t.Fatalf("got %s", got)
	}
}

func TestWireGuardKeysAndClient(t *testing.T) {
	c := fullConfig(t)
	c.WireGuard[0].PublicHost = "vpn.example.org"
	priv, pub, _ := GenerateWGKey()
	c.WireGuard[0].Peers[0].PrivateKey, c.WireGuard[0].Peers[0].PublicKey = priv, pub
	if p2, _ := WGPublicKey(priv); p2 != pub {
		t.Fatal("public key derivation mismatch")
	}
	conf, err := WGClientConfig(c, "wg0", "p", true)
	if err != nil || !strings.Contains(conf, "Endpoint = vpn.example.org:51820") || !strings.Contains(conf, priv) {
		t.Fatalf("client config: %v\n%s", err, conf)
	}
}

func TestOpenVPNUsers(t *testing.T) {
	c := fullConfig(t)
	c.OpenVPN = append(c.OpenVPN, config.OpenVPN{Name: "ovpn1", Enabled: true, Mode: "server", Proto: "udp", Port: 1194, Network: "10.8.0.0/24", Cipher: "AES-256-GCM",
		Auth: "certificate+password", SessionHours: 8, UserGroups: []string{"sales"}})
	c.Users = []config.User{{Name: "ana", Enabled: true, Password: "x", TwoFactor: "totp", TOTPSecret: "ABC", Groups: []string{"sales"}},
		{Name: "bob", Enabled: true, Password: "x", TwoFactor: "none", Groups: []string{"it-admins"}}}
	pki := &PKI{Dir: t.TempDir()}
	b, err := All(c, Env{PKI: pki})
	if err != nil {
		t.Fatal(err)
	}
	var conf string
	for _, f := range b.Files {
		if f.Path == "/etc/fr0ntier/openvpn/ovpn1.conf" {
			conf = string(f.Content)
		}
	}
	for _, want := range []string{"management /run/fr0ntier/openvpn/ovpn1.mgmt unix", "management-client-auth", "auth-gen-token 28800 external-auth"} {
		if !strings.Contains(conf, want) {
			t.Errorf("server config lacks %q", want)
		}
	}
	prof, err := pki.ClientProfile(c, "ovpn1", "ana")
	if err != nil || !strings.Contains(prof, "auth-user-pass") || !strings.Contains(prof, `static-challenge "Authenticator code" 1`) || !strings.Contains(prof, "BEGIN CERTIFICATE") {
		t.Fatalf("profile: %v\n%s", err, prof)
	}
	if _, err := pki.ClientProfile(c, "ovpn1", "bob"); err == nil {
		t.Fatal("bob is not in an allowed group")
	}
	c.OpenVPN[0].Auth = "password"
	if _, err := All(c, Env{PKI: pki}); err != nil {
		t.Fatal(err)
	}
	prof, _ = pki.ClientProfile(c, "ovpn1", "ana")
	if strings.Contains(prof, "<cert>") || !strings.Contains(prof, "<ca>") {
		t.Fatalf("password profile must not carry a certificate:\n%s", prof)
	}
}

func TestOpenVPNPKI(t *testing.T) {
	c := fullConfig(t)
	c.OpenVPN = append(c.OpenVPN, config.OpenVPN{Name: "ovpn1", Enabled: true, Mode: "server", Proto: "udp", Port: 1194, Network: "10.8.0.0/24", Cipher: "AES-256-GCM",
		Auth: "certificate", Clients: []config.OpenVPNClient{{Name: "laptop", Enabled: true}}})
	pki := &PKI{Dir: t.TempDir()}
	if _, err := All(c, Env{PKI: pki}); err != nil {
		t.Fatal(err)
	}
	prof, err := pki.ClientProfile(c, "ovpn1", "laptop")
	if err != nil || !strings.Contains(prof, "<tls-crypt>") || !strings.Contains(prof, "BEGIN CERTIFICATE") {
		t.Fatalf("profile: %v", err)
	}
	c.OpenVPN[0].Clients[0].Enabled = false
	if _, err := All(c, Env{PKI: pki}); err != nil {
		t.Fatal(err)
	}
	idx, _ := os.ReadFile(filepath.Join(pki.Dir, "openvpn", "ovpn1", "index.json"))
	if !strings.Contains(string(idx), `"revoked": true`) {
		t.Fatalf("client not revoked: %s", idx)
	}
}
