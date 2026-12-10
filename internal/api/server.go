// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package api serves the REST API, the WebSocket terminal and the embedded
// web interface over HTTPS.
package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/cli"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/monitor"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
	"github.com/davidalvarezp/fr0ntier/internal/update"
	"github.com/davidalvarezp/fr0ntier/internal/vpnauth"
	"github.com/davidalvarezp/fr0ntier/internal/web"
)

type Server struct {
	P       *paths.Paths
	Store   *config.Store
	Engine  *engine.Engine
	Auth    *auth.Manager
	Mon     *monitor.Monitor
	Log     *slog.Logger
	Run     sysx.Runner
	Listen  string // override (dev)
	Backup  func() (string, error)
	Factory func(user string) error
	VPN     *vpnauth.Manager
	Update  *update.Manager

	mu      sync.Mutex
	srv     *http.Server
	addr    string
	trusted []netip.Prefix
}

type ctxKey int

const sessKey ctxKey = 1

func sessionOf(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessKey).(*auth.Session)
	return s
}

// ---------------------------------------------------------------- helpers

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type apiError struct {
	Error   string `json:"error"`
	Details any    `json:"details,omitempty"`
}

func fail(w http.ResponseWriter, code int, err error) {
	var ve config.Errors
	if errors.As(err, &ve) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError{Error: "validation failed", Details: []config.FieldError(ve)})
		return
	}
	var nf config.ErrNotFound
	if errors.As(err, &nf) {
		code = http.StatusNotFound
	}
	if errors.Is(err, config.ErrLocked) {
		code = http.StatusLocked
	}
	writeJSON(w, code, apiError{Error: err.Error()})
}

func readJSON(r *http.Request, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	d.UseNumber()
	return d.Decode(v)
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) audit(r *http.Request, action string, fields map[string]any) {
	f := map[string]any{"action": action, "remote": remoteIP(r), "severity": "info"}
	if ss := sessionOf(r); ss != nil {
		f["user"] = ss.User
	}
	for k, v := range fields {
		f[k] = v
	}
	s.Mon.Publish(monitor.NewEvent("audit", f))
}

// CLIEnv builds a CLI environment for a user.
func (s *Server) CLIEnv(user, role string) cli.Env {
	return cli.Env{Store: s.Store, Engine: s.Engine, Mon: s.Mon, User: user, Role: role, Backup: s.Backup, Factory: s.Factory, VPN: s.VPN, Update: s.Update,
		Audit: func(u, c string) {
			s.Mon.Publish(monitor.NewEvent("audit", map[string]any{"action": "cli", "user": u, "command": c, "severity": "info"}))
		}}
}

// ---------------------------------------------------------------- middleware

func (s *Server) isTrusted(r *http.Request) bool {
	s.mu.Lock()
	tr := s.trusted
	s.mu.Unlock()
	if len(tr) == 0 {
		return true
	}
	a, err := netip.ParseAddr(remoteIP(r))
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range tr {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.ServeHTTP(w, r)
	})
}

// authed wraps a handler with authentication and an authorisation level.
func (s *Server) authed(level string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isTrusted(r) {
			fail(w, http.StatusForbidden, errors.New("administrative access is not allowed from this address"))
			return
		}
		var sess *auth.Session
		if b := r.Header.Get("Authorization"); strings.HasPrefix(b, "Bearer ") {
			if ss, ok := s.Auth.TokenSession(strings.TrimPrefix(b, "Bearer "), remoteIP(r)); ok {
				sess = ss
			}
		} else if c, err := r.Cookie("fr0ntier_sid"); err == nil {
			if ss, ok := s.Auth.Session(c.Value); ok {
				sess = ss
				if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-CSRF-Token") != ss.CSRF {
					fail(w, http.StatusForbidden, errors.New("missing or invalid CSRF token"))
					return
				}
			}
		}
		if sess == nil {
			fail(w, http.StatusUnauthorized, errors.New("authentication required"))
			return
		}
		if !auth.Can(sess.Role, level) {
			fail(w, http.StatusForbidden, errors.New("your role does not allow this operation"))
			return
		}
		if !sess.Token && s.Auth.MustChange(sess.User) && !strings.HasPrefix(r.URL.Path, "/api/v1/auth/") {
			fail(w, http.StatusPreconditionRequired, errors.New("password change required"))
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), sessKey, sess)))
	}
}

// ---------------------------------------------------------------- lifecycle

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	s.authRoutes(mux)
	s.configRoutes(mux)
	s.systemRoutes(mux)
	s.monitorRoutes(mux)
	s.vpnRoutes(mux)
	s.proxyRoutes(mux)
	s.updateRoutes(mux)
	mux.HandleFunc("GET /api/v1/terminal", s.authed("read", s.terminal))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotFound, fmt.Errorf("no such endpoint: %s %s", r.Method, r.URL.Path))
	})
	static, _ := fs.Sub(web.Static, "static")
	files := http.FileServer(http.FS(static))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean(r.URL.Path)
		if p == "/" || !strings.Contains(path.Base(p), ".") {
			b, _ := fs.ReadFile(static, "index.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(b)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	return secHeaders(mux)
}

// Configure is called after every commit: it updates trusted hosts and
// rebinds the listener when the HTTPS port changed.
func (s *Server) Configure(c *config.Config) {
	var tr []netip.Prefix
	for _, h := range c.System.Admin.TrustedHosts {
		if it, err := config.ParseAddrValue(h); err == nil && !it.IsRange {
			tr = append(tr, it.Prefix)
		}
	}
	s.Auth.Timeout = time.Duration(c.System.Admin.SessionTimeoutMin) * time.Minute
	s.Auth.MaxFail = c.System.Admin.LockoutAttempts
	s.Auth.LockFor = time.Duration(c.System.Admin.LockoutMinutes) * time.Minute
	addr := s.Listen
	if addr == "" {
		addr = fmt.Sprintf(":%d", c.System.Admin.HTTPSPort)
	}
	s.mu.Lock()
	s.trusted = tr
	change := s.srv != nil && addr != s.addr
	s.mu.Unlock()
	if change {
		go func() {
			time.Sleep(2 * time.Second) // let the commit response reach the browser
			if err := s.restart(addr); err != nil {
				s.Log.Error("rebinding admin listener failed", "addr", addr, "err", err)
			}
		}()
	}
}

func (s *Server) tlsConfig() (*tls.Config, error) {
	cert, key := s.P.EtcFile("tls", "cert.pem"), s.P.EtcFile("tls", "key.pem")
	if _, err := os.Stat(cert); err != nil {
		if err := GenerateCert(cert, key); err != nil {
			return nil, err
		}
	}
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, nil
}

// GenerateCert creates a self-signed certificate for the admin interface.
func GenerateCert(certPath, keyPath string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host, Organization: []string{"fr0ntier Firewall"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host, "fr0ntier", "localhost", host + ".lan"},
	}
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifs {
			if ipn, ok := a.(*net.IPNet); ok {
				tpl.IPAddresses = append(tpl.IPAddresses, ipn.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := sysx.WriteAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return err
	}
	return sysx.WriteAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func (s *Server) restart(addr string) error {
	tc, err := s.tlsConfig()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.routes(), TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		ErrorLog: nil}
	s.mu.Lock()
	old := s.srv
	s.srv, s.addr = srv, addr
	s.mu.Unlock()
	if old != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = old.Shutdown(ctx)
		cancel()
	}
	s.Log.Info("web interface listening", "addr", "https://"+addr)
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("https server", "err", err)
		}
	}()
	return nil
}

// Start binds the HTTPS listener.
func (s *Server) Start(c *config.Config) error {
	s.Configure(c)
	addr := s.Listen
	if addr == "" {
		addr = fmt.Sprintf(":%d", c.System.Admin.HTTPSPort)
	}
	return s.restart(addr)
}

func (s *Server) Shutdown(ctx context.Context) {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
}
