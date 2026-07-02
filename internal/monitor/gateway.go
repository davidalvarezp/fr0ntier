// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
)

// GatewayStatus is the health of a monitored WAN link.
type GatewayStatus struct {
	Iface    string  `json:"iface"`
	Target   string  `json:"target"`
	Up       bool    `json:"up"`
	RTT      float64 `json:"rtt_ms"`
	Loss     float64 `json:"loss_percent"`
	Failover bool    `json:"failover"`
	Demoted  bool    `json:"demoted"`
	Changed  int64   `json:"changed"`
}

type gwProbe struct {
	cfg     config.Interface
	results []float64 // rtt ms, -1 = lost
	status  GatewayStatus
	cancel  context.CancelFunc
}

// GatewayMonitor pings a target through each WAN interface and optionally
// demotes the default route of a failed link (multi-WAN failover).
type GatewayMonitor struct {
	mu     sync.Mutex
	probes map[string]*gwProbe
	log    *slog.Logger
	events func(Event)
	dry    bool
}

func NewGatewayMonitor(log *slog.Logger, events func(Event), dry bool) *GatewayMonitor {
	return &GatewayMonitor{probes: map[string]*gwProbe{}, log: log, events: events, dry: dry}
}

func (g *GatewayMonitor) Configure(c *config.Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	want := map[string]config.Interface{}
	for _, it := range c.Interfaces {
		if it.Enabled && it.Monitor.Enabled && it.Monitor.Target != "" {
			want[it.Name] = it
		}
	}
	for n, p := range g.probes {
		if w, ok := want[n]; !ok || w.Monitor != p.cfg.Monitor {
			p.cancel()
			delete(g.probes, n)
		}
	}
	for n, it := range want {
		if _, ok := g.probes[n]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		p := &gwProbe{cfg: it, cancel: cancel, status: GatewayStatus{Iface: n, Target: it.Monitor.Target, Up: true, RTT: -1, Failover: it.Monitor.Failover}}
		g.probes[n] = p
		if !g.dry {
			go g.loop(ctx, p)
		}
	}
}
