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
