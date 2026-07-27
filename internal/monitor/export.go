// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/version"
)

// ExporterStatus is reported in the UI.
type ExporterStatus struct {
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Sent      uint64    `json:"sent"`
	Errors    uint64    `json:"errors"`
	Dropped   uint64    `json:"dropped"`
	LastError string    `json:"last_error,omitempty"`
	LastSent  time.Time `json:"last_sent"`
}

type exporter struct {
	cfg     config.Exporter
	cancel  context.CancelFunc
	sent    atomic.Uint64
	errs    atomic.Uint64
	dropped atomic.Uint64
	mu      sync.Mutex
	lastErr string
	lastOK  time.Time
}

func (e *exporter) fail(err error) {
	e.errs.Add(1)
	e.mu.Lock()
	e.lastErr = err.Error()
	e.mu.Unlock()
}

func (e *exporter) ok(n int) {
	e.sent.Add(uint64(n))
	e.mu.Lock()
	e.lastOK, e.lastErr = time.Now(), ""
	e.mu.Unlock()
}

// Exporters manages exporter goroutines.
type Exporters struct {
	mu       sync.Mutex
	list     map[string]*exporter
	bus      *Bus
	snapshot func() []Sample
	log      *slog.Logger
	host     string
}

func NewExporters(bus *Bus, snapshot func() []Sample, log *slog.Logger) *Exporters {
	h, _ := os.Hostname()
	return &Exporters{list: map[string]*exporter{}, bus: bus, snapshot: snapshot, log: log, host: h}
}
