// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/config"
)

// MgmtSocket is the management socket of an OpenVPN instance; the fr0ntier
// daemon connects to it to authenticate users and to track sessions.
func MgmtSocket(inst string) string { return "/run/fr0ntier/openvpn/" + inst + ".mgmt" }

// CertUsers returns the users that get a personal certificate on a server
// using certificate+password authentication.
func CertUsers(c *config.Config, o config.OpenVPN) []string {
	if o.Auth != "certificate+password" {
		return nil
	}
	var out []string
	for i := range c.Users {
		u := &c.Users[i]
		if u.Enabled && u.InGroups(o.UserGroups) {
			out = append(out, u.Name)
		}
	}
	return out
}

// dataCiphers lists the preferred cipher first, then the other AEAD ciphers.
func dataCiphers(pref string) string {
	out := []string{nzs(pref, "AES-256-GCM")}
	for _, c := range []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"} {
		if c != out[0] {
			out = append(out, c)
		}
	}
	return strings.Join(out, ":")
}

func renderOpenVPN(c *config.Config, env Env, b *Bundle) error {
	for _, o := range c.OpenVPN {
		var s strings.Builder
		fmt.Fprintf(&s, "# %s\n", header)
		status := fmt.Sprintf("/run/fr0ntier/openvpn/%s.status", o.Name)
		if o.Mode == "client" {
			for _, l := range strings.Split(o.ClientConfig, "\n") {
				t := strings.TrimSpace(l)
				if strings.HasPrefix(t, "dev ") || strings.HasPrefix(t, "dev-type ") || strings.HasPrefix(t, "status ") ||
					strings.HasPrefix(t, "management") || strings.HasPrefix(t, "script-security") || strings.HasPrefix(t, "up ") || strings.HasPrefix(t, "down ") {
					continue
				}
				s.WriteString(strings.TrimRight(l, "\r") + "\n")
			}
			fmt.Fprintf(&s, "\ndev %s\ndev-type tun\nstatus %s 10\nstatus-version 2\n", o.Name, status)
		} else {
			if o.Enabled && env.PKI != nil {
				if err := env.PKI.EnsureOpenVPN(o, CertUsers(c, o)); err != nil {
					return fmt.Errorf("openvpn %s pki: %w", o.Name, err)
				}
			}
			pk := filepath.Join("/var/lib/fr0ntier/pki/openvpn", o.Name)
			p, err := netip.ParsePrefix(o.Network)
			if err != nil {
				return err
			}
			fmt.Fprintf(&s, "dev %s\ndev-type tun\nproto %s\nport %d\ntopology subnet\n", o.Name, o.Proto, o.Port)
			fmt.Fprintf(&s, "server %s %s\n", p.Masked().Addr(), prefixMask(p.Bits()))
			fmt.Fprintf(&s, "ca %s/ca.crt\ncert %s/server.crt\nkey %s/server.key\ndh none\ntls-crypt %s/tc.key\ncrl-verify %s/crl.pem\n", pk, pk, pk, pk, pk)
			fmt.Fprintf(&s, "data-ciphers %s\nauth SHA256\ntls-version-min 1.2\n", dataCiphers(o.Cipher))
			s.WriteString("keepalive 10 60\npersist-key\npersist-tun\nuser nobody\ngroup nogroup\nverb 3\n")
			fmt.Fprintf(&s, "status %s 10\nstatus-version 2\nmax-clients %d\n", status, nz(o.MaxClients, 32))
			if o.Proto == "udp" {
				s.WriteString("explicit-exit-notify 1\n")
			}
			// every connection is authorised by the fr0ntier daemon through the
			// management interface (users, groups, 2FA, expiry, sessions)
			fmt.Fprintf(&s, "management %s unix\nmanagement-client-auth\n", MgmtSocket(o.Name))
			switch o.Auth {
			case "password":
				s.WriteString("verify-client-cert none\nusername-as-common-name\n")
			}
			if o.Auth != "certificate" {
				// clients re-authenticate with a token until the session expires;
				// the daemon still checks every token (account state, groups)
				fmt.Fprintf(&s, "auth-gen-token %d external-auth\n", nz(o.SessionHours, 8)*3600)
			}
			if o.MultipleLogins || o.Auth == "certificate" {
				s.WriteString("duplicate-cn\n")
			}
			if o.ClientToClient {
				s.WriteString("client-to-client\n")
			}
			for _, r := range o.PushRoutes {
				if rp, err := netip.ParsePrefix(r); err == nil && rp.Addr().Is4() {
					fmt.Fprintf(&s, "push \"route %s %s\"\n", rp.Masked().Addr(), prefixMask(rp.Bits()))
				}
			}
			if o.PushDNS {
				fmt.Fprintf(&s, "push \"dhcp-option DNS %s\"\n", p.Masked().Addr().Next())
				if c.System.Domain != "" {
					fmt.Fprintf(&s, "push \"dhcp-option DOMAIN %s\"\n", c.System.Domain)
				}
			}
			if o.RedirectGateway {
				s.WriteString("push \"redirect-gateway def1 bypass-dhcp\"\n")
			}
		}
		b.add("openvpn:"+o.Name, "/etc/fr0ntier/openvpn/"+o.Name+".conf", 0o600, s.String())
		b.unit("openvpn:"+o.Name, "fr0ntier-openvpn@"+o.Name+".service", o.Enabled, false)
	}
	return nil
}
