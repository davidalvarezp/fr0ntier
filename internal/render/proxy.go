// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package render

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// Reverse proxy (nginx) and ACME (dehydrated) locations.
const (
	NginxConf      = "/etc/fr0ntier/nginx/nginx.conf"
	ProxyCertDir   = "/var/lib/fr0ntier/proxy/certs"
	ACMEDir        = "/var/lib/fr0ntier/acme"
	ACMEWebroot    = "/var/lib/fr0ntier/acme/webroot"
	ACMEConfig     = "/etc/fr0ntier/acme/config"
	ACMEDomains    = "/etc/fr0ntier/acme/domains.txt"
	ProxyLogSocket = "/run/fr0ntier/proxy-log.sock"
)

// ProxyCerts keeps the certificate of every proxy host in place: issued by
// Let's Encrypt (copied from the dehydrated certificate store), uploaded by
// the administrator or self-signed. Until Let's Encrypt delivers, a
// self-signed placeholder lets nginx start.
type ProxyCerts struct {
	Dir     string // real path of ProxyCertDir
	ACMEDir string // real path of the dehydrated certificate store (ACMEDir/certs)
	mu      sync.Mutex
}

// CertStatus describes the certificate served for a proxy host.
type CertStatus struct {
	Host       string    `json:"host"`
	TLS        string    `json:"tls"`
	Domains    []string  `json:"domains"`
	Subject    string    `json:"subject,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	NotAfter   time.Time `json:"not_after,omitempty"`
	DaysLeft   int       `json:"days_left"`
	SelfSigned bool      `json:"self_signed"`
	Covers     bool      `json:"covers"`
	Pending    bool      `json:"acme_pending"`
	Error      string    `json:"error,omitempty"`
}

func loadPEMCert(path string) (*x509.Certificate, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, nil, fmt.Errorf("no PEM certificate in %s", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	return c, b, err
}

// covers reports whether the certificate is valid for every domain (a
// wildcard entry is checked with a sample label).
func covers(c *x509.Certificate, domains []string) bool {
	if c == nil || len(domains) == 0 {
		return false
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if strings.HasPrefix(d, "*.") {
			d = "fr0ntier-check" + d[1:]
		}
		if c.VerifyHostname(d) != nil {
			return false
		}
	}
	return true
}

// rangeCIDRs splits an address range into the smallest list of prefixes
// (nginx allow/deny only understands addresses and CIDRs).
func rangeCIDRs(lo, hi netip.Addr) []string {
	var out []string
	for lo.Compare(hi) <= 0 {
		bits := lo.BitLen()
		size := bits
		for size > 0 {
			p := netip.PrefixFrom(lo, size-1).Masked()
			if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
				break
			}
			size--
		}
		p := netip.PrefixFrom(lo, size)
		out = append(out, p.String())
		last := lastAddr(p)
		if !last.Next().IsValid() || last == hi {
			break
		}
		lo = last.Next()
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(a)*8; i++ {
		a[i/8] |= 1 << (7 - uint(i%8))
	}
	r, _ := netip.AddrFromSlice(a)
	return r
}

// allowList resolves allowed sources into nginx allow entries.
func allowList(c *config.Config, names []string) []string {
	set, err := c.ResolveAddrs(names)
	if err != nil || set.Any {
		return nil
	}
	var out []string
	for _, it := range append(append([]config.AddrItem{}, set.V4...), set.V6...) {
		if it.IsRange {
			out = append(out, rangeCIDRs(it.Lo, it.Hi)...)
		} else {
			out = append(out, it.Prefix.String())
		}
	}
	return out
}

func selfSigned(c *x509.Certificate) bool {
	return c != nil && bytes.Equal(c.RawIssuer, c.RawSubject)
}

func writeIfChanged(path string, data []byte, mode os.FileMode) error {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	return sysx.WriteAtomic(path, data, mode)
}

func (p *ProxyCerts) hostDir(name string) string { return filepath.Join(p.Dir, name) }

// Ensure installs the certificate of a host and returns a fingerprint of the
// served chain, so a certificate change also changes the nginx configuration.
func (p *ProxyCerts) Ensure(h config.ProxyHost) (string, error) {
	if h.TLS == "none" {
		return "", nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	dir := p.hostDir(h.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	chain, key := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	switch h.TLS {
	case "custom":
		if err := writeIfChanged(key, []byte(strings.TrimSpace(h.PrivateKey)+"\n"), 0o600); err != nil {
			return "", err
		}
		if err := writeIfChanged(chain, []byte(strings.TrimSpace(h.Certificate)+"\n"), 0o644); err != nil {
			return "", err
		}
	case "acme":
		ac, ab, err := loadPEMCert(filepath.Join(p.ACMEDir, h.Name, "fullchain.pem"))
		if err == nil && covers(ac, h.Domains) && time.Now().Before(ac.NotAfter) {
			kb, err := os.ReadFile(filepath.Join(p.ACMEDir, h.Name, "privkey.pem"))
			if err == nil {
				if err := writeIfChanged(key, kb, 0o600); err != nil {
					return "", err
				}
				if err := writeIfChanged(chain, ab, 0o644); err != nil {
					return "", err
				}
				break
			}
		}
		fallthrough // placeholder until Let's Encrypt delivers
	case "self_signed":
		cur, _, err := loadPEMCert(chain)
		if err != nil || !covers(cur, h.Domains) || time.Until(cur.NotAfter) < 30*24*time.Hour || (h.TLS == "self_signed" && !selfSigned(cur)) {
			if err := writeSelfSigned(chain, key, h.Domains); err != nil {
				return "", err
			}
		}
	}
	b, err := os.ReadFile(chain)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8]), nil
}

func writeSelfSigned(chain, key string, domains []string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	cn := "fr0ntier"
	if len(domains) > 0 {
		cn = strings.TrimPrefix(domains[0], "*.")
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"fr0ntier self-signed"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     domains,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := writePEM(key, "PRIVATE KEY", kd, 0o600); err != nil {
		return err
	}
	return writePEM(chain, "CERTIFICATE", der, 0o644)
}

// Status reports the certificate currently served for each host.
func (p *ProxyCerts) Status(c *config.Config) []CertStatus {
	out := []CertStatus{}
	for _, h := range c.Proxy.Hosts {
		st := CertStatus{Host: h.Name, TLS: h.TLS, Domains: append([]string{}, h.Domains...)}
		if h.TLS != "none" {
			cert, _, err := loadPEMCert(filepath.Join(p.hostDir(h.Name), "fullchain.pem"))
			if err != nil {
				st.Error = "not installed yet - commit the configuration"
			} else {
				st.Subject, st.Issuer, st.NotAfter = cert.Subject.CommonName, cert.Issuer.CommonName, cert.NotAfter
				st.DaysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
				st.SelfSigned, st.Covers = selfSigned(cert), covers(cert, h.Domains)
				st.Pending = h.TLS == "acme" && st.SelfSigned
				if len(cert.Issuer.Organization) > 0 && st.Issuer == "" {
					st.Issuer = cert.Issuer.Organization[0]
				}
			}
		}
		out = append(out, st)
	}
	return out
}

func nginxQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func renderProxy(c *config.Config, env Env, b *Bundle) error {
	ps := c.Proxy.Settings
	var hosts []config.ProxyHost
	for _, h := range c.Proxy.Hosts {
		if h.Enabled {
			hosts = append(hosts, h)
		}
	}
	active := ps.Enabled && len(hosts) > 0
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\n", header)
	s.WriteString(`user www-data;
worker_processes auto;
pid /run/fr0ntier/nginx.pid;
error_log /var/log/fr0ntier/nginx-error.log warn;
worker_rlimit_nofile 8192;

events {
	worker_connections 1024;
}

http {
	include /etc/nginx/mime.types;
	default_type application/octet-stream;
	sendfile on;
	tcp_nopush on;
	server_tokens off;
	keepalive_timeout 65;
	types_hash_max_size 2048;
	server_names_hash_bucket_size 128;
	client_body_temp_path /var/lib/fr0ntier/proxy/tmp/body;
	proxy_temp_path /var/lib/fr0ntier/proxy/tmp/proxy;
	fastcgi_temp_path /var/lib/fr0ntier/proxy/tmp/fastcgi;
	uwsgi_temp_path /var/lib/fr0ntier/proxy/tmp/uwsgi;
	scgi_temp_path /var/lib/fr0ntier/proxy/tmp/scgi;

	ssl_protocols TLSv1.2 TLSv1.3;
	ssl_prefer_server_ciphers off;
	ssl_session_cache shared:fr0ntier:10m;
	ssl_session_timeout 1d;
	ssl_session_tickets off;

	# access log as JSON, collected by the fr0ntier daemon (stream "proxy")
	log_format fr0ntier escape=json '{"site":"$fr_site","host":"$host","client":"$remote_addr","method":"$request_method",'
		'"uri":"$request_uri","status":$status,"bytes":$body_bytes_sent,"duration":$request_time,'
		'"upstream":"$upstream_addr","upstream_status":"$upstream_status","referer":"$http_referer","agent":"$http_user_agent","tls":"$ssl_protocol"}';
	access_log syslog:server=unix:` + ProxyLogSocket + `,tag=nginx,nohostname fr0ntier;

	map $http_upgrade $connection_upgrade {
		default upgrade;
		'' '';
	}
	map $host $fr_site {
		default "-";
`)
	for _, h := range hosts {
		for _, d := range h.Domains {
			fmt.Fprintf(&s, "\t\t%s %s;\n", nginxQuote(strings.ToLower(d)), nginxQuote(h.Name))
		}
	}
	s.WriteString("\t}\n\n")
	listen := func(port int, extra string) string {
		return fmt.Sprintf("\t\tlisten %d%s;\n\t\tlisten [::]:%d%s;\n", port, extra, port, extra)
	}
	acmeLoc := "\t\tlocation ^~ /.well-known/acme-challenge/ {\n\t\t\troot " + ACMEWebroot + ";\n\t\t\tdefault_type text/plain;\n\t\t}\n"
	// unknown host names: Let's Encrypt challenges only, everything else is closed
	s.WriteString("\tserver {\n" + listen(ps.HTTPPort, " default_server") + "\t\tserver_name _;\n" + acmeLoc + "\t\tlocation / {\n\t\t\treturn 444;\n\t\t}\n\t}\n")
	s.WriteString("\tserver {\n" + listen(ps.HTTPSPort, " ssl default_server") + "\t\tserver_name _;\n\t\tssl_reject_handshake on;\n\t}\n")

	var acme []config.ProxyHost
	for _, h := range hosts {
		fp := ""
		if active && env.Certs != nil {
			var err error
			if fp, err = env.Certs.Ensure(h); err != nil {
				return fmt.Errorf("proxy host %s certificate: %w", h.Name, err)
			}
		}
		if h.TLS == "acme" {
			acme = append(acme, h)
		}
		up := "up_" + strings.ReplaceAll(h.Name, "-", "_")
		scheme := "http"
		fmt.Fprintf(&s, "\n\t# ---- %s: %s\n", h.Name, strings.Join(h.Domains, " "))
		if fp != "" {
			fmt.Fprintf(&s, "\t# certificate %s\n", fp)
		}
		fmt.Fprintf(&s, "\tupstream %s {\n", up)
		switch h.Balance {
		case "least_conn":
			s.WriteString("\t\tleast_conn;\n")
		case "ip_hash":
			s.WriteString("\t\tip_hash;\n")
		}
		for _, u := range h.Upstreams {
			pu, _ := url.Parse(u)
			scheme = pu.Scheme
			host := pu.Host
			if pu.Port() == "" {
				if scheme == "https" {
					host += ":443"
				} else {
					host += ":80"
				}
			}
			fmt.Fprintf(&s, "\t\tserver %s max_fails=3 fail_timeout=10s;\n", host)
		}
		s.WriteString("\t\tkeepalive 16;\n\t}\n")
		names := strings.ToLower(strings.Join(h.Domains, " "))
		allow := allowList(c, h.AllowFrom)
		if h.TLS != "none" {
			// HTTPS site
			s.WriteString("\tserver {\n" + listen(ps.HTTPSPort, " ssl"))
			if h.HTTP2 {
				s.WriteString("\t\thttp2 on;\n")
			}
			fmt.Fprintf(&s, "\t\tserver_name %s;\n", names)
			fmt.Fprintf(&s, "\t\tssl_certificate %s/%s/fullchain.pem;\n\t\tssl_certificate_key %s/%s/privkey.pem;\n", ProxyCertDir, h.Name, ProxyCertDir, h.Name)
			s.WriteString(proxyLocation(h, up, scheme, allow, true) + "\t}\n")
		}
		// HTTP site: ACME challenges plus redirect or proxy
		s.WriteString("\tserver {\n" + listen(ps.HTTPPort, ""))
		fmt.Fprintf(&s, "\t\tserver_name %s;\n", names)
		s.WriteString(acmeLoc)
		if h.TLS != "none" && h.ForceHTTPS {
			port := ""
			if ps.HTTPSPort != 443 {
				port = fmt.Sprintf(":%d", ps.HTTPSPort)
			}
			fmt.Fprintf(&s, "\t\tlocation / {\n\t\t\treturn 301 https://$host%s$request_uri;\n\t\t}\n", port)
		} else {
			s.WriteString(proxyLocation(h, up, scheme, allow, false))
		}
		s.WriteString("\t}\n")
		if len(h.BasicAuth) > 0 {
			b.addOwned("proxy", fmt.Sprintf("/etc/fr0ntier/nginx/htpasswd-%s", h.Name), 0o640, "root:www-data", strings.Join(h.BasicAuth, "\n")+"\n")
		}
	}
	s.WriteString("}\n")
	b.add("proxy", NginxConf, 0o644, s.String())
	b.unit("proxy", "fr0ntier-proxy.service", active, true)

	// Let's Encrypt (dehydrated, HTTP-01 through the proxy)
	var cfg, dom strings.Builder
	fmt.Fprintf(&cfg, "# %s\n", header)
	ca := "letsencrypt"
	if ps.ACMEStaging {
		ca = "letsencrypt-test"
	}
	fmt.Fprintf(&cfg, "CA=%q\nCHALLENGETYPE=\"http-01\"\nBASEDIR=%q\nWELLKNOWN=%q\nCERTDIR=%q\nACCOUNTDIR=%q\nDOMAINS_TXT=%q\n",
		ca, ACMEDir, ACMEWebroot+"/.well-known/acme-challenge", ACMEDir+"/certs", ACMEDir+"/accounts", ACMEDomains)
	fmt.Fprintf(&cfg, "HOOK=%q\nCONTACT_EMAIL=%q\nKEY_ALGO=\"secp384r1\"\nRENEW_DAYS=\"30\"\nPRIVATE_KEY_RENEW=\"yes\"\nLOCKFILE=%q\n",
		"/usr/lib/fr0ntier/acme-hook.sh", ps.ACMEEmail, "/run/fr0ntier/acme.lock")
	fmt.Fprintf(&dom, "# %s\n", header)
	sort.Slice(acme, func(i, j int) bool { return acme[i].Name < acme[j].Name })
	for _, h := range acme {
		fmt.Fprintf(&dom, "%s > %s\n", strings.ToLower(strings.Join(h.Domains, " ")), h.Name)
	}
	b.add("acme", ACMEConfig, 0o644, cfg.String())
	b.add("acme", ACMEDomains, 0o644, dom.String())
	b.unit("acme", "fr0ntier-acme.timer", active && len(acme) > 0, false)
	return nil
}

// proxyLocation renders the "location /" block of a host.
// Response headers are emitted here (not at server level) because nginx
// drops inherited add_header directives as soon as a level defines its own.
func proxyLocation(h config.ProxyHost, upstream, scheme string, allow []string, tls bool) string {
	var s strings.Builder
	s.WriteString("\t\tlocation / {\n")
	if len(h.AllowFrom) > 0 {
		for _, a := range allow {
			fmt.Fprintf(&s, "\t\t\tallow %s;\n", a)
		}
		s.WriteString("\t\t\tdeny all;\n")
	}
	if tls && h.HSTS {
		s.WriteString("\t\t\tadd_header Strict-Transport-Security \"max-age=31536000\" always;\n")
	}
	if len(h.BasicAuth) > 0 {
		fmt.Fprintf(&s, "\t\t\tauth_basic %s;\n\t\t\tauth_basic_user_file /etc/fr0ntier/nginx/htpasswd-%s;\n", nginxQuote("Restricted - "+h.Name), h.Name)
	}
	fmt.Fprintf(&s, "\t\t\tclient_max_body_size %dm;\n", h.MaxBodyMB)
	fmt.Fprintf(&s, "\t\t\tproxy_pass %s://%s;\n\t\t\tproxy_http_version 1.1;\n", scheme, upstream)
	s.WriteString("\t\t\tproxy_set_header Host $host;\n\t\t\tproxy_set_header X-Real-IP $remote_addr;\n")
	s.WriteString("\t\t\tproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\t\t\tproxy_set_header X-Forwarded-Proto $scheme;\n\t\t\tproxy_set_header X-Forwarded-Host $host;\n")
	if h.WebSockets {
		s.WriteString("\t\t\tproxy_set_header Upgrade $http_upgrade;\n\t\t\tproxy_set_header Connection $connection_upgrade;\n")
	} else {
		s.WriteString("\t\t\tproxy_set_header Connection \"\";\n")
	}
	fmt.Fprintf(&s, "\t\t\tproxy_connect_timeout 10s;\n\t\t\tproxy_read_timeout %ds;\n\t\t\tproxy_send_timeout %ds;\n", h.TimeoutSec, h.TimeoutSec)
	if scheme == "https" {
		s.WriteString("\t\t\tproxy_ssl_server_name on;\n")
		if h.VerifyTLS {
			s.WriteString("\t\t\tproxy_ssl_verify on;\n\t\t\tproxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n")
		} else {
			s.WriteString("\t\t\tproxy_ssl_verify off;\n")
		}
	}
	for _, x := range h.Headers {
		n, v, _ := strings.Cut(x, ":")
		fmt.Fprintf(&s, "\t\t\tadd_header %s %s always;\n", strings.TrimSpace(n), nginxQuote(strings.TrimSpace(v)))
	}
	for _, l := range strings.Split(strings.TrimSpace(h.Advanced), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			s.WriteString("\t\t\t" + l + "\n")
		}
	}
	s.WriteString("\t\t}\n")
	return s.String()
}
