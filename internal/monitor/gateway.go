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

func (g *GatewayMonitor) Status() []GatewayStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []GatewayStatus{}
	for _, p := range g.probes {
		out = append(out, p.status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iface < out[j].Iface })
	return out
}

func (g *GatewayMonitor) loop(ctx context.Context, p *gwProbe) {
	iv := time.Duration(nzi(p.cfg.Monitor.IntervalSec, 5)) * time.Second
	fails := nzi(p.cfg.Monitor.FailCount, 3)
	t := time.NewTicker(iv)
	defer t.Stop()
	seq := uint16(0)
	for {
		seq++
		rtt := ping(ctx, p.cfg.Name, p.cfg.Monitor.Target, seq, 2*time.Second)
		g.mu.Lock()
		p.results = append(p.results, rtt)
		if len(p.results) > 20 {
			p.results = p.results[1:]
		}
		lost, sum, ok := 0, 0.0, 0
		for _, r := range p.results {
			if r < 0 {
				lost++
			} else {
				sum += r
				ok++
			}
		}
		p.status.Loss = float64(lost) * 100 / float64(len(p.results))
		if ok > 0 {
			p.status.RTT = sum / float64(ok)
		}
		recent := p.results
		if len(recent) > fails {
			recent = recent[len(recent)-fails:]
		}
		allLost := len(recent) >= fails
		for _, r := range recent {
			if r >= 0 {
				allLost = false
			}
		}
		was := p.status.Up
		p.status.Up = !allLost
		changed := was != p.status.Up
		if changed {
			p.status.Changed = time.Now().Unix()
		}
		st := p.status
		g.mu.Unlock()
		if changed {
			state := "up"
			sev := "info"
			if !st.Up {
				state, sev = "down", "critical"
			}
			g.log.Warn("gateway state changed", "iface", st.Iface, "state", state)
			if g.events != nil {
				g.events(NewEvent("system", map[string]any{"event": "gateway-" + state, "iface": st.Iface, "target": st.Target, "severity": sev}))
			}
			if p.cfg.Monitor.Failover {
				g.failover(p, !st.Up)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
