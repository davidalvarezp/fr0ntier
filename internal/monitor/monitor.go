// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/render"
)

// Monitor wires collectors, storage, logging, alerting and exporters.
type Monitor struct {
	Bus    *Bus
	DB     *DB
	Logs   *LogStore
	Coll   *Collector
	GW     *GatewayMonitor
	Alerts *Alerter
	Exp    *Exporters
	Talk   *Talkers

	p    *paths.Paths
	log  *slog.Logger
	dry  bool
	mu   sync.RWMutex
	cfg  *config.Config
	last []Sample
	sess []Session

	fwCancel   context.CancelFunc
	fwBackend  string
	flowCancel context.CancelFunc
	reconf     chan struct{}
}

func New(p *paths.Paths, log *slog.Logger, dry bool) *Monitor {
	m := &Monitor{p: p, log: log, dry: dry, Bus: NewBus(), reconf: make(chan struct{}, 1)}
	m.Logs = NewLogStore(p.StateFile("logs"), 30, 2048)
	m.GW = NewGatewayMonitor(log, m.Publish, dry)
	m.Coll = NewCollector(m.GW, "/run/vixia-dns/dns.sock")
	m.Alerts = NewAlerter(log, m.Publish)
	m.Exp = NewExporters(m.Bus, m.Latest, log)
	m.Talk = NewTalkers(m.isLocal, m.hostNames)
	return m
}

// Publish sends an event to storage and every subscriber.
func (m *Monitor) Publish(e Event) {
	m.Logs.Write(e)
	m.Bus.Publish(e)
}

// Configure applies a new running configuration (called after every commit).
func (m *Monitor) Configure(c *config.Config) {
	m.mu.Lock()
	first := m.cfg == nil
	m.cfg = c
	m.mu.Unlock()
	if first {
		m.DB = OpenDB(m.p.StateFile("tsdb"), Retention{RawRes: int64(c.Monitoring.IntervalSec), RawHours: c.Monitoring.RawHours,
			MinuteDays: c.Monitoring.MinuteDays, FiveMinDays: c.Monitoring.FiveMinDays, HourDays: c.Monitoring.HourDays})
	}
	m.Logs.SetRetention(c.Monitoring.LogDays, c.Monitoring.LogMaxMB)
	m.Coll.SetConfig(c)
	m.GW.Configure(c)
	m.Alerts.Configure(c)
	m.Exp.Configure(c)
	select {
	case m.reconf <- struct{}{}:
	default:
	}
}

func (m *Monitor) Config() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Monitor) Latest() []Sample {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Sample(nil), m.last...)
}

func (m *Monitor) Sessions() []Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Session(nil), m.sess...)
}

func (m *Monitor) isLocal(a netip.Addr) bool {
	c := m.Config()
	if c == nil {
		return a.IsPrivate()
	}
	for _, ii := range c.AllInterfaces() {
		if ii.Role == "wan" {
			continue
		}
		for _, p := range c.IfacePrefixes(ii.Name) {
			if p.Masked().Contains(a) {
				return true
			}
		}
	}
	for _, o := range c.OpenVPN {
		if p, err := netip.ParsePrefix(o.Network); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// HostNames maps IPs to DHCP / static names.
func (m *Monitor) hostNames() map[string]string {
	out := map[string]string{}
	if c := m.Config(); c != nil {
		for _, l := range c.DHCP.StaticLeases {
			out[l.IP] = l.Name
		}
	}
	for _, l := range m.Leases() {
		if l.Hostname != "" {
			out[l.IP] = l.Hostname
		}
	}
	return out
}

// Lease is an active DHCP lease.
type Lease struct {
	Expiry   int64  `json:"expiry"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	ClientID string `json:"client_id"`
	Static   bool   `json:"static"`
}

func (m *Monitor) Leases() []Lease {
	b, err := os.ReadFile(m.p.Real(render.LeasesFile))
	if err != nil {
		return []Lease{}
	}
	static := map[string]bool{}
	if c := m.Config(); c != nil {
		for _, l := range c.DHCP.StaticLeases {
			static[strings.ToLower(l.MAC)] = true
		}
	}
	out := []Lease{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		exp, _ := strconv.ParseInt(f[0], 10, 64)
		le := Lease{Expiry: exp, MAC: f[1], IP: f[2], Static: static[strings.ToLower(f[1])]}
		if f[3] != "*" {
			le.Hostname = f[3]
		}
		if len(f) > 4 && f[4] != "*" {
			le.ClientID = f[4]
		}
		out = append(out, le)
	}
	return out
}

// Start runs the collection loop and log readers.
func (m *Monitor) Start(ctx context.Context) {
	go m.loop(ctx)
	go m.tailDNS(ctx)
}
