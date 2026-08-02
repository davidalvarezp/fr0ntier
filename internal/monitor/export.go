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

func (x *Exporters) Configure(c *config.Config) {
	x.mu.Lock()
	defer x.mu.Unlock()
	want := map[string]config.Exporter{}
	for _, e := range c.Monitoring.Exporters {
		if e.Enabled {
			want[e.Name] = e
		}
	}
	for n, e := range x.list {
		w, ok := want[n]
		if !ok || !sameExporter(w, e.cfg) {
			e.cancel()
			delete(x.list, n)
		}
	}
	for n, cfg := range want {
		if _, ok := x.list[n]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		e := &exporter{cfg: cfg, cancel: cancel}
		x.list[n] = e
		go x.run(ctx, e)
	}
}

func sameExporter(a, b config.Exporter) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func (x *Exporters) Status() []ExporterStatus {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []ExporterStatus{}
	for _, e := range x.list {
		e.mu.Lock()
		out = append(out, ExporterStatus{Name: e.cfg.Name, Type: e.cfg.Type, Sent: e.sent.Load(), Errors: e.errs.Load(), Dropped: e.dropped.Load(), LastError: e.lastErr, LastSent: e.lastOK})
		e.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func hasStream(e config.Exporter, s string) bool {
	for _, x := range e.Streams {
		if x == s {
			return true
		}
	}
	return false
}

func (x *Exporters) run(ctx context.Context, e *exporter) {
	defer func() {
		if r := recover(); r != nil {
			x.log.Error("exporter crashed", "name", e.cfg.Name, "err", r)
		}
	}()
	switch e.cfg.Type {
	case "prometheus":
		x.runPrometheus(ctx, e)
	case "influxdb", "graphite":
		x.runMetricsPush(ctx, e)
	default:
		x.runEvents(ctx, e)
	}
}

// ---------------------------------------------------------------- prometheus
