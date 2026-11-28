// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/config"
)

// ---------------------------------------------------------------- Wi-Fi

func renderWiFi(c *config.Config, env Env, b *Bundle) error {
	bridgeOf := map[string]string{}
	for _, it := range c.Interfaces {
		if it.Type == config.IfBridge {
			for _, m := range it.Members {
				bridgeOf[m] = it.Name
			}
		}
	}
	for _, it := range c.Interfaces {
		if it.Type != config.IfWiFi {
			continue
		}
		w := it.WiFi
		ap := it.Enabled && w.Mode == "ap"
		cl := it.Enabled && w.Mode == "client"
		if ap {
			var s strings.Builder
			fmt.Fprintf(&s, "# %s\ninterface=%s\ndriver=nl80211\nctrl_interface=/run/hostapd\n", header, it.Name)
			if br, ok := bridgeOf[it.Name]; ok {
				fmt.Fprintf(&s, "bridge=%s\n", br)
			}
			fmt.Fprintf(&s, "ssid=%s\nutf8_ssid=1\ncountry_code=%s\nieee80211d=1\n", w.SSID, strings.ToUpper(w.Country))
			ch := w.Channel
			if w.Band == "5" {
				if ch == 0 {
					ch = 36
				}
				fmt.Fprintf(&s, "hw_mode=a\nchannel=%d\nieee80211n=1\nieee80211ac=1\nieee80211h=1\n", ch)
			} else {
				if ch == 0 {
					ch = 6
				}
				fmt.Fprintf(&s, "hw_mode=g\nchannel=%d\nieee80211n=1\n", ch)
			}
			s.WriteString("wmm_enabled=1\nauth_algs=1\nwpa=2\nrsn_pairwise=CCMP\n")
			if w.Hidden {
				s.WriteString("ignore_broadcast_ssid=1\n")
			}
			switch w.Security {
			case "wpa3":
				fmt.Fprintf(&s, "wpa_key_mgmt=SAE\nsae_password=%s\nieee80211w=2\n", w.PSK)
			case "wpa2-wpa3":
				fmt.Fprintf(&s, "wpa_key_mgmt=WPA-PSK SAE\nwpa_passphrase=%s\nsae_password=%s\nieee80211w=1\n", w.PSK, w.PSK)
			default:
				fmt.Fprintf(&s, "wpa_key_mgmt=WPA-PSK\nwpa_passphrase=%s\n", w.PSK)
			}
			b.add("wifi:"+it.Name, "/etc/fr0ntier/hostapd/"+it.Name+".conf", 0o600, s.String())
		}
		b.unit("wifi:"+it.Name, "fr0ntier-hostapd@"+it.Name+".service", ap, false)
		if cl {
			km := "WPA-PSK"
			pmf := ""
			if w.Security == "wpa3" {
				km, pmf = "SAE", "\tieee80211w=2\n"
			} else if w.Security == "wpa2-wpa3" {
				km, pmf = "WPA-PSK SAE", "\tieee80211w=1\n"
			}
			conf := fmt.Sprintf("# %s\nctrl_interface=DIR=/run/wpa_supplicant\ncountry=%s\nupdate_config=0\n\nnetwork={\n\tssid=%q\n\tpsk=%q\n\tkey_mgmt=%s\n%s\tscan_ssid=%d\n}\n",
				header, strings.ToUpper(nzs(w.Country, "US")), w.SSID, w.PSK, km, pmf, map[bool]int{true: 1, false: 0}[w.Hidden])
			b.add("wifi:"+it.Name, "/etc/fr0ntier/wpa/"+it.Name+".conf", 0o600, conf)
		}
		b.unit("wifi:"+it.Name, "fr0ntier-wpa@"+it.Name+".service", cl, false)
	}
	return nil
}

func nzs(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ---------------------------------------------------------------- WireGuard

// GenerateWGKey returns a new (private, public) WireGuard key pair.
func GenerateWGKey() (string, string, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	pub, err := WGPublicKey(base64.StdEncoding.EncodeToString(k))
	return base64.StdEncoding.EncodeToString(k), pub, err
}

// WGPublicKey derives the public key of a base64 private key.
func WGPublicKey(priv string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid private key")
	}
	pk, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes()), nil
}

// GeneratePSK returns a random WireGuard preshared key.
func GeneratePSK() string {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return base64.StdEncoding.EncodeToString(k)
}

func renderWireGuardKeys(c *config.Config, env Env, b *Bundle) error {
	for _, w := range c.WireGuard {
		if w.PrivateKey == "" {
			continue
		}
		b.addOwned("networkd", "/etc/fr0ntier/wireguard/"+w.Name+".key", 0o640, "root:systemd-network", w.PrivateKey+"\n")
	}
	return nil
}

// WGClientConfig renders a wg-quick style configuration for a remote peer.
func WGClientConfig(c *config.Config, tunnel, peer string, fullTunnel bool) (string, error) {
	var t *config.WGTunnel
	for i := range c.WireGuard {
		if c.WireGuard[i].Name == tunnel {
			t = &c.WireGuard[i]
		}
	}
	if t == nil {
		return "", fmt.Errorf("tunnel %q not found", tunnel)
	}
	var p *config.WGPeer
	for i := range t.Peers {
		if t.Peers[i].Name == peer {
			p = &t.Peers[i]
		}
	}
	if p == nil {
		return "", fmt.Errorf("peer %q not found", peer)
	}
	pub, err := WGPublicKey(t.PrivateKey)
	if err != nil {
		return "", err
	}
	priv := p.PrivateKey
	if priv == "" {
		priv = "<PEER-PRIVATE-KEY>"
	}
	var s strings.Builder
	fmt.Fprintf(&s, "# fr0ntier WireGuard client - %s / %s\n[Interface]\nPrivateKey = %s\nAddress = %s\n", tunnel, peer, priv, strings.Join(p.AllowedIPs, ", "))
	dnsS := t.ClientDNS
	if len(dnsS) == 0 {
		for _, a := range t.Addresses {
			if pr, err := netip.ParsePrefix(a); err == nil {
				dnsS = append(dnsS, pr.Addr().String())
				break
			}
		}
	}
	if len(dnsS) > 0 {
		fmt.Fprintf(&s, "DNS = %s\n", strings.Join(dnsS, ", "))
	}
	fmt.Fprintf(&s, "\n[Peer]\nPublicKey = %s\n", pub)
	if p.PresharedKey != "" {
		fmt.Fprintf(&s, "PresharedKey = %s\n", p.PresharedKey)
	}
	host := t.PublicHost
	if host == "" {
		host = "<FIREWALL-PUBLIC-ADDRESS>"
	}
	fmt.Fprintf(&s, "Endpoint = %s:%d\n", host, t.ListenPort)
	if fullTunnel {
		s.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	} else {
		var nets []string
		for _, a := range t.Addresses {
			if pr, err := netip.ParsePrefix(a); err == nil {
				nets = append(nets, pr.Masked().String())
			}
		}
		for _, it := range c.Interfaces {
			if it.Role == "lan" && it.Enabled {
				for _, a := range it.Addresses {
					if pr, err := netip.ParsePrefix(a); err == nil {
						nets = append(nets, pr.Masked().String())
					}
				}
			}
		}
		fmt.Fprintf(&s, "AllowedIPs = %s\n", strings.Join(nets, ", "))
	}
	s.WriteString("PersistentKeepalive = 25\n")
	return s.String(), nil
}

// ---------------------------------------------------------------- IPsec

func renderIPsec(c *config.Config, env Env, b *Bundle) error {
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\nconnections {\n", header)
	any := false
	for _, x := range c.IPsec {
		if !x.Enabled {
			continue
		}
		any = true
		fmt.Fprintf(&s, "\t%s {\n\t\tversion = 2\n\t\tlocal_addrs = %s\n\t\tremote_addrs = %s\n\t\tproposals = %s\n", x.Name, nzs(x.LocalAddress, "%any"), x.RemoteAddress, x.IKEProposals)
		fmt.Fprintf(&s, "\t\tdpd_delay = %ds\n\t\trekey_time = 4h\n\t\tif_id_in = %d\n\t\tif_id_out = %d\n", nz(x.DPDDelay, 30), x.IfID, x.IfID)
		fmt.Fprintf(&s, "\t\tlocal {\n\t\t\tauth = psk\n")
		if x.LocalID != "" {
			fmt.Fprintf(&s, "\t\t\tid = %s\n", x.LocalID)
		}
		fmt.Fprintf(&s, "\t\t}\n\t\tremote {\n\t\t\tauth = psk\n")
		if x.RemoteID != "" {
			fmt.Fprintf(&s, "\t\t\tid = %s\n", x.RemoteID)
		}
		fmt.Fprintf(&s, "\t\t}\n\t\tchildren {\n\t\t\t%s {\n", x.Name)
		fmt.Fprintf(&s, "\t\t\t\tlocal_ts = %s\n\t\t\t\tremote_ts = %s\n\t\t\t\tesp_proposals = %s\n", strings.Join(x.LocalSubnets, ","), strings.Join(x.RemoteSubnets, ","), x.ESPProposals)
		fmt.Fprintf(&s, "\t\t\t\tif_id_in = %d\n\t\t\t\tif_id_out = %d\n\t\t\t\trekey_time = 1h\n", x.IfID, x.IfID)
		sa := nzs(x.StartAction, "start")
		if sa != "none" {
			fmt.Fprintf(&s, "\t\t\t\tstart_action = %s\n", sa)
		}
		s.WriteString("\t\t\t\tdpd_action = restart\n\t\t\t\tclose_action = start\n\t\t\t}\n\t\t}\n\t}\n")
	}
	s.WriteString("}\n\nsecrets {\n")
	for _, x := range c.IPsec {
		if !x.Enabled {
			continue
		}
		fmt.Fprintf(&s, "\tike-%s {\n", x.Name)
		if x.RemoteID != "" {
			fmt.Fprintf(&s, "\t\tid-remote = %s\n", x.RemoteID)
		}
		fmt.Fprintf(&s, "\t\tsecret = %q\n\t}\n", x.PSK)
	}
	s.WriteString("}\n")
	b.add("ipsec", "/etc/swanctl/conf.d/fr0ntier.conf", 0o600, s.String())
	b.unit("ipsec", "strongswan.service", any, false)
	return nil
}
