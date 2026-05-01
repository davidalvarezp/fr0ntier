// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/cli"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/monitor"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/sysx"
	"github.com/davidalvarezp/vixia/internal/web"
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
	return cli.Env{Store: s.Store, Engine: s.Engine, Mon: s.Mon, User: user, Role: role, Backup: s.Backup, Factory: s.Factory,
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
