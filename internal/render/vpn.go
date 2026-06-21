// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package render

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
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
			b.add("wifi:"+it.Name, "/etc/vixia/hostapd/"+it.Name+".conf", 0o600, s.String())
		}
		b.unit("wifi:"+it.Name, "vixia-hostapd@"+it.Name+".service", ap, false)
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
			b.add("wifi:"+it.Name, "/etc/vixia/wpa/"+it.Name+".conf", 0o600, conf)
		}
		b.unit("wifi:"+it.Name, "vixia-wpa@"+it.Name+".service", cl, false)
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
		b.addOwned("networkd", "/etc/vixia/wireguard/"+w.Name+".key", 0o640, "root:systemd-network", w.PrivateKey+"\n")
	}
	return nil
}
