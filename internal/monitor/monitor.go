// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/render"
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
	m.Coll = NewCollector(m.GW, "/run/fr0ntier-dns/dns.sock")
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
	go m.runProxyLog(ctx, m.p.Real("/run/fr0ntier/proxy-log.sock"))
}

func (m *Monitor) loop(ctx context.Context) {
	iv := 10 * time.Second
	if c := m.Config(); c != nil {
		iv = time.Duration(c.Monitoring.IntervalSec) * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	save := time.NewTicker(30 * time.Minute)
	defer save.Stop()
	prune := time.NewTicker(24 * time.Hour)
	defer prune.Stop()
	m.readers(ctx)
	collect := func() {
		now := time.Now()
		samples := m.Coll.Collect(ctx, now)
		if m.DB != nil {
			for _, s := range samples {
				if !s.Counter {
					m.DB.Add(s.Name, s.Labels, now, s.Value)
				}
			}
		}
		c := m.Config()
		var sess []Session
		if c != nil && c.Monitoring.Sessions && !m.dry {
			if s, err := ReadSessions(ctx); err == nil {
				sess = s
				m.Talk.Update(s, now)
			}
		}
		m.mu.Lock()
		m.last, m.sess = samples, sess
		m.mu.Unlock()
		m.Alerts.Evaluate(samples, now)
	}
	collect()
	for {
		select {
		case <-ctx.Done():
			if m.DB != nil {
				_ = m.DB.Save()
			}
			m.Logs.Flush()
			return
		case <-m.reconf:
			if c := m.Config(); c != nil {
				if n := time.Duration(c.Monitoring.IntervalSec) * time.Second; n != iv {
					iv = n
					t.Reset(iv)
				}
			}
			m.readers(ctx)
		case <-t.C:
			collect()
		case <-save.C:
			if m.DB != nil {
				if err := m.DB.Save(); err != nil {
					m.log.Warn("tsdb save", "err", err)
				}
			}
		case <-prune.C:
			if m.DB != nil {
				m.DB.Prune(7 * 24 * time.Hour)
			}
		}
	}
}

// readers (re)starts the firewall log reader and the flow logger.
func (m *Monitor) readers(ctx context.Context) {
	c := m.Config()
	if c == nil || m.dry {
		return
	}
	if m.fwBackend != c.Firewall.LogBackend || m.fwCancel == nil {
		if m.fwCancel != nil {
			m.fwCancel()
		}
		fctx, cancel := context.WithCancel(ctx)
		m.fwCancel, m.fwBackend = cancel, c.Firewall.LogBackend
		backend := c.Firewall.LogBackend
		go func() {
			for fctx.Err() == nil {
				var err error
				if backend == "kmsg" {
					err = RunKmsg(fctx, m.firewallEvent)
				} else {
					err = RunNFLOG(fctx, render.NFLogGroup, m.firewallEvent)
				}
				if err != nil && fctx.Err() == nil {
					m.log.Warn("firewall log reader stopped, retrying", "backend", backend, "err", err)
					select {
					case <-fctx.Done():
					case <-time.After(15 * time.Second):
					}
				}
			}
		}()
	}
	if c.Monitoring.FlowLog && m.flowCancel == nil {
		fctx, cancel := context.WithCancel(ctx)
		m.flowCancel = cancel
		go func() {
			for fctx.Err() == nil {
				if err := RunFlowLog(fctx, m.Publish); err != nil && fctx.Err() == nil {
					m.log.Warn("flow log stopped", "err", err)
					time.Sleep(15 * time.Second)
				}
			}
		}()
	} else if !c.Monitoring.FlowLog && m.flowCancel != nil {
		m.flowCancel()
		m.flowCancel = nil
	}
}

func (m *Monitor) firewallEvent(e Event) {
	if id, ok := e["policy_id"].(int); ok {
		if c := m.Config(); c != nil {
			for _, p := range c.Policies {
				if p.ID == id {
					e["policy"] = p.Name
				}
			}
		}
	}
	m.Publish(e)
}

// tailDNS follows the fr0ntier-dns query log and republishes it on the bus so
// exporters can forward DNS queries to a SIEM.
func (m *Monitor) tailDNS(ctx context.Context) {
	dir := m.p.StateFile("logs", "dns")
	var fh *os.File
	var rd *bufio.Reader
	day := ""
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if fh != nil {
				fh.Close()
			}
			return
		case <-t.C:
		}
		d := time.Now().UTC().Format("2006-01-02")
		if d != day || fh == nil {
			if fh != nil {
				fh.Close()
				fh = nil
			}
			f, err := os.Open(filepath.Join(dir, d+".jsonl"))
			if err != nil {
				continue
			}
			if day == "" {
				_, _ = f.Seek(0, io.SeekEnd)
			}
			fh, rd, day = f, bufio.NewReaderSize(f, 64*1024), d
		}
		for {
			line, err := rd.ReadBytes('\n')
			if err != nil {
				if len(line) > 0 {
					_, _ = fh.Seek(-int64(len(line)), io.SeekCurrent)
					rd.Reset(fh)
				}
				break
			}
			var e Event
			if json.Unmarshal(line, &e) == nil {
				m.Bus.Publish(e)
			}
		}
	}
}
