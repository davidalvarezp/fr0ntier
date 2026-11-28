// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session is one conntrack entry.
type Session struct {
	Family  string `json:"family"`
	Proto   string `json:"proto"`
	State   string `json:"state"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SPort   int    `json:"sport"`
	DPort   int    `json:"dport"`
	RSrc    string `json:"reply_src"`
	RDst    string `json:"reply_dst"`
	TxBytes uint64 `json:"tx_bytes"`
	RxBytes uint64 `json:"rx_bytes"`
	TxPkts  uint64 `json:"tx_packets"`
	RxPkts  uint64 `json:"rx_packets"`
	Timeout int    `json:"timeout"`
	Assured bool   `json:"assured"`
	SNAT    bool   `json:"snat"`
	DNAT    bool   `json:"dnat"`
	Mark    string `json:"mark,omitempty"`
}

func (s Session) key() string {
	return s.Proto + "|" + s.Src + "|" + strconv.Itoa(s.SPort) + "|" + s.Dst + "|" + strconv.Itoa(s.DPort)
}

var l4names = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmpv6": true, "sctp": true, "gre": true, "udplite": true, "dccp": true, "unknown": true}

// ParseConntrack parses /proc/net/nf_conntrack or `conntrack -L -o extended` lines.
func ParseConntrack(line string) (Session, bool) {
	var s Session
	f := strings.Fields(line)
	if len(f) < 5 {
		return s, false
	}
	i := 0
	if f[0] == "ipv4" || f[0] == "ipv6" {
		s.Family = f[0]
		i = 2
	}
	if i >= len(f) || !l4names[f[i]] {
		return s, false
	}
	s.Proto = f[i]
	i += 2 // proto name + number
	if i < len(f) {
		s.Timeout, _ = strconv.Atoi(f[i])
		i++
	}
	set := 0
	for ; i < len(f); i++ {
		t := f[i]
		if t == "[ASSURED]" {
			s.Assured = true
			continue
		}
		kv := strings.SplitN(t, "=", 2)
		if len(kv) != 2 {
			if strings.ToUpper(t) == t && !strings.HasPrefix(t, "[") {
				s.State = t
			}
			continue
		}
		k, v := kv[0], kv[1]
		switch k {
		case "src":
			set++
			if set == 1 {
				s.Src = v
			} else {
				s.RSrc = v
			}
		case "dst":
			if set <= 1 {
				s.Dst = v
			} else {
				s.RDst = v
			}
		case "sport":
			if set <= 1 {
				s.SPort, _ = strconv.Atoi(v)
			}
		case "dport":
			if set <= 1 {
				s.DPort, _ = strconv.Atoi(v)
			}
		case "packets":
			n, _ := strconv.ParseUint(v, 10, 64)
			if set <= 1 {
				s.TxPkts = n
			} else {
				s.RxPkts = n
			}
		case "bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			if set <= 1 {
				s.TxBytes = n
			} else {
				s.RxBytes = n
			}
		case "mark":
			if v != "0" {
				s.Mark = v
			}
		}
	}
	if s.Family == "" {
		if a, err := netip.ParseAddr(s.Src); err == nil && a.Is6() {
			s.Family = "ipv6"
		} else {
			s.Family = "ipv4"
		}
	}
	s.SNAT = s.RDst != "" && s.RDst != s.Src
	s.DNAT = s.RSrc != "" && s.RSrc != s.Dst
	return s, s.Src != ""
}

// ReadSessions returns the conntrack table.
func ReadSessions(ctx context.Context) ([]Session, error) {
	var data []byte
	if b, err := os.ReadFile("/proc/net/nf_conntrack"); err == nil {
		data = b
	} else {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, "conntrack", "-L", "-o", "extended").Output()
		if err != nil && len(out) == 0 {
			return nil, err
		}
		data = out
	}
	out := []Session{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		if s, ok := ParseConntrack(sc.Text()); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// Talker is a host with its current throughput.
type Talker struct {
	IP       string  `json:"ip"`
	Name     string  `json:"name,omitempty"`
	TxBps    float64 `json:"tx_bps"`
	RxBps    float64 `json:"rx_bps"`
	Sessions int     `json:"sessions"`
	TxTotal  uint64  `json:"tx_total"`
	RxTotal  uint64  `json:"rx_total"`
}

// AppStat aggregates by destination service.
type AppStat struct {
	Proto    string  `json:"proto"`
	Port     int     `json:"port"`
	Bps      float64 `json:"bps"`
	Sessions int     `json:"sessions"`
}

// Talkers tracks per-host throughput from conntrack byte counters (works
// with flow offload because offloaded flows still update conntrack counters).
type Talkers struct {
	mu     sync.Mutex
	prev   map[string]Session
	prevT  time.Time
	hosts  []Talker
	apps   []AppStat
	totals map[string][2]uint64
	day    int
	count  int
	local  func(netip.Addr) bool
	names  func() map[string]string
}

func NewTalkers(local func(netip.Addr) bool, names func() map[string]string) *Talkers {
	return &Talkers{prev: map[string]Session{}, totals: map[string][2]uint64{}, local: local, names: names}
}

func (t *Talkers) Update(sess []Session, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	dt := now.Sub(t.prevT).Seconds()
	if day := now.YearDay(); day != t.day {
		t.totals, t.day = map[string][2]uint64{}, day
	}
	type agg struct {
		tx, rx float64
		n      int
	}
	hosts := map[string]*agg{}
	apps := map[string]*AppStat{}
	cur := make(map[string]Session, len(sess))
	for _, s := range sess {
		k := s.key()
		cur[k] = s
		var dTx, dRx uint64
		if p, ok := t.prev[k]; ok && s.TxBytes >= p.TxBytes && s.RxBytes >= p.RxBytes {
			dTx, dRx = s.TxBytes-p.TxBytes, s.RxBytes-p.RxBytes
		} else if !t.prevT.IsZero() {
			dTx, dRx = s.TxBytes, s.RxBytes
		}
		host := s.Src
		up, down := dTx, dRx
		if a, err := netip.ParseAddr(s.Src); err == nil && t.local != nil && !t.local(a) {
			if b, err := netip.ParseAddr(s.Dst); err == nil && t.local(b) {
				host, up, down = s.Dst, dRx, dTx
			}
		}
		h := hosts[host]
		if h == nil {
			h = &agg{}
			hosts[host] = h
		}
		h.n++
		if dt > 0 {
			h.tx += float64(up) * 8 / dt
			h.rx += float64(down) * 8 / dt
		}
		tot := t.totals[host]
		tot[0] += up
		tot[1] += down
		t.totals[host] = tot
		ak := s.Proto + "/" + strconv.Itoa(s.DPort)
		ap := apps[ak]
		if ap == nil {
			ap = &AppStat{Proto: s.Proto, Port: s.DPort}
			apps[ak] = ap
		}
		ap.Sessions++
		if dt > 0 {
			ap.Bps += float64(dTx+dRx) * 8 / dt
		}
	}
	var names map[string]string
	if t.names != nil {
		names = t.names()
	}
	t.hosts = t.hosts[:0]
	for ip, a := range hosts {
		if addr, err := netip.ParseAddr(ip); err == nil && t.local != nil && !t.local(addr) {
			continue
		}
		tot := t.totals[ip]
		t.hosts = append(t.hosts, Talker{IP: ip, Name: names[ip], TxBps: a.tx, RxBps: a.rx, Sessions: a.n, TxTotal: tot[0], RxTotal: tot[1]})
	}
	sort.Slice(t.hosts, func(i, j int) bool { return t.hosts[i].TxBps+t.hosts[i].RxBps > t.hosts[j].TxBps+t.hosts[j].RxBps })
	t.apps = t.apps[:0]
	for _, a := range apps {
		t.apps = append(t.apps, *a)
	}
	sort.Slice(t.apps, func(i, j int) bool {
		if t.apps[i].Bps == t.apps[j].Bps {
			return t.apps[i].Sessions > t.apps[j].Sessions
		}
		return t.apps[i].Bps > t.apps[j].Bps
	})
	if len(t.apps) > 50 {
		t.apps = t.apps[:50]
	}
	t.prev, t.prevT, t.count = cur, now, len(sess)
}

func (t *Talkers) Snapshot(n int) ([]Talker, []AppStat, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := append([]Talker{}, t.hosts...)
	a := append([]AppStat{}, t.apps...)
	if n > 0 && len(h) > n {
		h = h[:n]
	}
	if n > 0 && len(a) > n {
		a = a[:n]
	}
	return h, a, t.count
}

// RunFlowLog streams conntrack DESTROY events as "flow" log records.
func RunFlowLog(ctx context.Context, out func(Event)) error {
	cmd := exec.CommandContext(ctx, "conntrack", "-E", "-e", "DESTROY", "-o", "extended,timestamp")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := sc.Text()
		// "[1700000000.123] [DESTROY] ipv4 2 tcp 6 src=... [start=...] [stop=...]"
		var start, stop float64
		for _, tok := range strings.Fields(line) {
			if strings.HasPrefix(tok, "[start=") {
				start, _ = strconv.ParseFloat(strings.Trim(tok[7:], "]"), 64)
			}
			if strings.HasPrefix(tok, "[stop=") {
				stop, _ = strconv.ParseFloat(strings.Trim(tok[6:], "]"), 64)
			}
		}
		if i := strings.Index(line, "ipv"); i >= 0 {
			line = line[i:]
		} else if i := strings.Index(line, "] "); i >= 0 {
			line = line[strings.LastIndex(line, "] ")+2:]
		}
		s, ok := ParseConntrack(line)
		if !ok {
			continue
		}
		ev := NewEvent("flow", map[string]any{"proto": s.Proto, "src": s.Src, "dst": s.Dst, "sport": s.SPort, "dport": s.DPort,
			"tx_bytes": s.TxBytes, "rx_bytes": s.RxBytes, "tx_packets": s.TxPkts, "rx_packets": s.RxPkts, "state": s.State,
			"nat_src": s.RDst, "nat_dst": s.RSrc, "snat": s.SNAT, "dnat": s.DNAT})
		if stop > start && start > 0 {
			ev["duration_s"] = stop - start
		}
		out(ev)
	}
	return cmd.Wait()
}
