// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/config"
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

// failover demotes (or restores) the default route of an interface.
func (g *GatewayMonitor) failover(p *gwProbe, demote bool) {
	if !demote {
		_ = exec.Command("networkctl", "reconfigure", p.cfg.Name).Run()
		g.mu.Lock()
		p.status.Demoted = false
		g.mu.Unlock()
		return
	}
	out, err := exec.Command("ip", "-j", "route", "show", "default", "dev", p.cfg.Name).Output()
	if err != nil {
		return
	}
	var routes []struct {
		Gateway  string `json:"gateway"`
		Metric   int    `json:"metric"`
		Protocol string `json:"protocol"`
	}
	if json.Unmarshal(out, &routes) != nil {
		return
	}
	for _, r := range routes {
		if r.Gateway == "" {
			continue
		}
		_ = exec.Command("ip", "route", "del", "default", "via", r.Gateway, "dev", p.cfg.Name, "metric", strconv.Itoa(r.Metric)).Run()
		_ = exec.Command("ip", "route", "add", "default", "via", r.Gateway, "dev", p.cfg.Name, "metric", strconv.Itoa(r.Metric+10000)).Run()
	}
	_ = exec.Command("conntrack", "-F").Run() // move existing flows to the backup link
	g.mu.Lock()
	p.status.Demoted = true
	g.mu.Unlock()
}

func nzi(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// ping sends one ICMP echo through a specific device; returns RTT ms or -1.
func ping(ctx context.Context, dev, target string, seq uint16, timeout time.Duration) float64 {
	ip := net.ParseIP(target)
	if ip == nil || ip.To4() == nil {
		return -1
	}
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		})
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
	if err != nil {
		return -1
	}
	defer pc.Close()
	id := uint16(time.Now().UnixNano()) ^ 0x5658
	msg := make([]byte, 16)
	msg[0] = 8
	binary.BigEndian.PutUint16(msg[4:], id)
	binary.BigEndian.PutUint16(msg[6:], seq)
	binary.BigEndian.PutUint64(msg[8:], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint16(msg[2:], checksum(msg))
	start := time.Now()
	if _, err := pc.WriteTo(msg, &net.IPAddr{IP: ip}); err != nil {
		return -1
	}
	_ = pc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return -1
		}
		b := buf[:n]
		if n > 20 && b[0]>>4 == 4 { // raw socket may include the IP header
			b = b[int(b[0]&0xf)*4:]
		}
		if len(b) >= 8 && b[0] == 0 && binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq {
			if fa, ok := from.(*net.IPAddr); ok && fa.IP.Equal(ip) {
				return float64(time.Since(start).Microseconds()) / 1000
			}
		}
	}
}
