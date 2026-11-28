// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// PKI is a tiny certificate authority used for OpenVPN (one CA per instance).
type PKI struct {
	Dir string // real path, e.g. /var/lib/fr0ntier/pki
	mu  sync.Mutex
}

type issued struct {
	Name      string    `json:"name"`
	Serial    string    `json:"serial"`
	Revoked   bool      `json:"revoked"`
	RevokedAt time.Time `json:"revoked_at"`
}

func (p *PKI) dir(inst string) string { return filepath.Join(p.Dir, "openvpn", inst) }

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return sysx.WriteAtomic(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("bad pem")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("bad pem")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not ecdsa")
	}
	return ek, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func (p *PKI) issue(dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, server bool) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: name, Organization: []string{"fr0ntier"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
	}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := writePEM(filepath.Join(dir, name+".key"), "PRIVATE KEY", kd, 0o600); err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(dir, name+".crt"), "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// EnsureOpenVPN creates or updates the CA, server cert, client certs, the
// tls-crypt key and the CRL of an OpenVPN server instance. Device
// certificates come from o.Clients (certificate mode) and personal
// certificates from users (certificate+password mode); every other
// certificate issued before is revoked.
func (p *PKI) EnsureOpenVPN(o config.OpenVPN, users []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	dir := p.dir(o.Name)
	cdir := filepath.Join(dir, "clients")
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		return err
	}
	ca, err := readCert(filepath.Join(dir, "ca.crt"))
	caKey, err2 := readKey(filepath.Join(dir, "ca.key"))
	if err != nil || err2 != nil {
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		tpl := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: "fr0ntier OpenVPN CA " + o.Name, Organization: []string{"fr0ntier"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &caKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		kd, _ := x509.MarshalPKCS8PrivateKey(caKey)
		if err := writePEM(filepath.Join(dir, "ca.key"), "PRIVATE KEY", kd, 0o600); err != nil {
			return err
		}
		if err := writePEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE", der, 0o644); err != nil {
			return err
		}
		ca, _ = x509.ParseCertificate(der)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.crt")); err != nil {
		if _, err := p.issue(dir, "server", ca, caKey, true); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "tc.key")); err != nil {
		k := make([]byte, 256)
		_, _ = rand.Read(k)
		h := hex.EncodeToString(k)
		var s strings.Builder
		s.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
		for i := 0; i < len(h); i += 32 {
			s.WriteString(h[i:i+32] + "\n")
		}
		s.WriteString("-----END OpenVPN Static key V1-----\n")
		if err := sysx.WriteAtomic(filepath.Join(dir, "tc.key"), []byte(s.String()), 0o600); err != nil {
			return err
		}
	}
	var idx []issued
	if b, err := os.ReadFile(filepath.Join(dir, "index.json")); err == nil {
		_ = json.Unmarshal(b, &idx)
	}
	want := map[string]bool{}
	switch o.Auth {
	case "certificate", "":
		for _, c := range o.Clients {
			if c.Enabled {
				want[c.Name] = true
			}
		}
	case "certificate+password":
		for _, u := range users {
			want[u] = true
		}
	}
	active := map[string]bool{}
	for i := range idx {
		if !idx[i].Revoked {
			if want[idx[i].Name] {
				active[idx[i].Name] = true
			} else {
				idx[i].Revoked, idx[i].RevokedAt = true, time.Now().UTC()
			}
		}
	}
	for name := range want {
		if active[name] {
			continue
		}
		crt, err := p.issue(cdir, name, ca, caKey, false)
		if err != nil {
			return err
		}
		idx = append(idx, issued{Name: name, Serial: crt.SerialNumber.Text(16)})
	}
	var rev []x509.RevocationListEntry
	for _, e := range idx {
		if e.Revoked {
			n, _ := new(big.Int).SetString(e.Serial, 16)
			rev = append(rev, x509.RevocationListEntry{SerialNumber: n, RevocationTime: e.RevokedAt})
		}
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(time.Now().Unix()), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().AddDate(1, 0, 0),
		RevokedCertificateEntries: rev,
	}, ca, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "crl.pem"), "X509 CRL", crl, 0o644); err != nil {
		return err
	}
	ib, _ := json.MarshalIndent(idx, "", "  ")
	return sysx.WriteAtomic(filepath.Join(dir, "index.json"), ib, 0o600)
}

// ClientProfile builds an inline .ovpn profile for a device certificate
// (certificate mode) or for a user (password modes).
func (p *PKI) ClientProfile(c *config.Config, inst, client string) (string, error) {
	var o *config.OpenVPN
	for i := range c.OpenVPN {
		if c.OpenVPN[i].Name == inst {
			o = &c.OpenVPN[i]
		}
	}
	if o == nil || o.Mode != "server" {
		return "", fmt.Errorf("openvpn server %q not found", inst)
	}
	var user *config.User
	if o.Auth != "certificate" && o.Auth != "" {
		if user = c.User(client); user == nil {
			return "", fmt.Errorf("user %q not found in the running configuration - commit first", client)
		}
		if !user.InGroups(o.UserGroups) {
			return "", fmt.Errorf("user %q is not a member of the groups allowed on %s", client, inst)
		}
	}
	dir := p.dir(inst)
	rd := func(n string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return "", fmt.Errorf("%s not issued yet - commit the configuration first", n)
		}
		return strings.TrimSpace(string(b)), nil
	}
	ca, err := rd("ca.crt")
	if err != nil {
		return "", err
	}
	tc, err := rd("tc.key")
	if err != nil {
		return "", err
	}
	host := nzs(o.PublicHost, "<FIREWALL-PUBLIC-ADDRESS>")
	var s strings.Builder
	fmt.Fprintf(&s, "# fr0ntier OpenVPN profile - %s / %s\n# %s\n", inst, client, nzs(c.System.Hostname, "fr0ntier"))
	fmt.Fprintf(&s, "client\ndev tun\nproto %s\nremote %s %d\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n", o.Proto, host, o.Port)
	fmt.Fprintf(&s, "remote-cert-tls server\ndata-ciphers %s:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nauth SHA256\ntls-version-min 1.2\nverb 3\n", nzs(o.Cipher, "AES-256-GCM"))
	fmt.Fprintf(&s, "setenv FRIENDLY_NAME \"%s (%s)\"\n", nzs(c.System.Hostname, "fr0ntier"), inst)
	if o.PushDNS && o.RedirectGateway {
		s.WriteString("setenv opt block-outside-dns\n")
	}
	if user != nil {
		fmt.Fprintf(&s, "auth-user-pass\nauth-nocache\nauth-retry interact\n")
		if user.TwoFactor == "totp" {
			s.WriteString("static-challenge \"Authenticator code\" 1\n")
		}
	}
	fmt.Fprintf(&s, "<ca>\n%s\n</ca>\n", ca)
	if o.Auth != "password" {
		crt, err := rd("clients/" + client + ".crt")
		if err != nil {
			return "", err
		}
		key, err := rd("clients/" + client + ".key")
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&s, "<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n", crt, key)
	}
	fmt.Fprintf(&s, "<tls-crypt>\n%s\n</tls-crypt>\n", tc)
	return s.String(), nil
}
