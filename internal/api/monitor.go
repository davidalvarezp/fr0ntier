// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/cli"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/dns"
	"github.com/davidalvarezp/fr0ntier/internal/monitor"
	"github.com/davidalvarezp/fr0ntier/internal/ws"
)

const dnsSock = "/run/fr0ntier-dns/dns.sock"

func newAudit(action, user, remote, sev string) monitor.Event {
	return monitor.NewEvent("audit", map[string]any{"action": action, "user": user, "remote": remote, "severity": sev})
}

var ranges = map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
	"7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour, "1y": 365 * 24 * time.Hour}

func (s *Server) value(name string, l monitor.Labels) (float64, bool) {
	for _, x := range s.Mon.Latest() {
		if x.Name != name {
			continue
		}
		ok := true
		for k, v := range l {
			if x.Labels[k] != v {
				ok = false
			}
		}
		if ok {
			return x.Value, true
		}
	}
	return 0, false
}

type ifaceStat struct {
	config.IfaceInfo
	Up    bool    `json:"up"`
	Speed float64 `json:"speed_mbps"`
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
	RxPps float64 `json:"rx_pps"`
	TxPps float64 `json:"tx_pps"`
	Err   float64 `json:"errors_per_second"`
	Drop  float64 `json:"drops_per_second"`
	RxTot float64 `json:"rx_bytes_total"`
	TxTot float64 `json:"tx_bytes_total"`
}

func (s *Server) ifaceStats() []ifaceStat {
	latest := s.Mon.Latest()
	m := map[string]map[string]float64{}
	for _, x := range latest {
		if n := x.Labels["iface"]; n != "" && strings.HasPrefix(x.Name, "fr0ntier_iface_") {
			if m[n] == nil {
				m[n] = map[string]float64{}
			}
			m[n][x.Name] = x.Value
		}
	}
	out := []ifaceStat{}
	for _, ii := range s.Store.Running().AllInterfaces() {
		v := m[ii.Name]
		out = append(out, ifaceStat{IfaceInfo: ii, Up: v["fr0ntier_iface_up"] == 1, Speed: v["fr0ntier_iface_speed_mbps"],
			RxBps: v["fr0ntier_iface_rx_bps"], TxBps: v["fr0ntier_iface_tx_bps"], RxPps: v["fr0ntier_iface_rx_pps"], TxPps: v["fr0ntier_iface_tx_pps"],
			Err: v["fr0ntier_iface_rx_errors_per_second"] + v["fr0ntier_iface_tx_errors_per_second"], Drop: v["fr0ntier_iface_rx_drops_per_second"] + v["fr0ntier_iface_tx_drops_per_second"],
			RxTot: v["fr0ntier_iface_rx_bytes_total"], TxTot: v["fr0ntier_iface_tx_bytes_total"]})
	}
	return out
}

func (s *Server) monitorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/monitor/summary", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		g := func(n string) float64 { v, _ := s.value(n, nil); return v }
		temps := []map[string]any{}
		disks := []map[string]any{}
		for _, x := range s.Mon.Latest() {
			switch x.Name {
			case "fr0ntier_temperature_celsius":
				temps = append(temps, map[string]any{"zone": x.Labels["zone"], "value": x.Value})
			case "fr0ntier_disk_used_percent":
				disks = append(disks, map[string]any{"mount": x.Labels["mount"], "used_percent": x.Value})
			}
		}
		hosts, apps, sessions := s.Mon.Talk.Snapshot(8)
		wg, ov, is := s.Mon.Coll.VPNStatus()
		vpnUp, vpnTotal := 0, 0
		for _, p := range wg {
			vpnTotal++
			if p.Up {
				vpnUp++
			}
		}
		for _, cl := range ov {
			vpnUp += len(cl)
			vpnTotal += len(cl)
		}
		for _, st := range is {
			vpnTotal++
			if st == "ESTABLISHED" {
				vpnUp++
			}
		}
		var dnsRep *dns.Report
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		if rep, err := monitor.DNSStats(ctx, dnsSock); err == nil {
			dnsRep = rep
		}
		cancel()
		av, _ := s.Store.ActiveVersion()
		th, _ := s.value("fr0ntier_throttled_now", nil)
		writeJSON(w, 200, map[string]any{
			"cpu": g("fr0ntier_cpu_usage_percent"), "memory": g("fr0ntier_memory_used_percent"), "memory_total": g("fr0ntier_memory_total_bytes"),
			"memory_used": g("fr0ntier_memory_used_bytes"), "load": []float64{g("fr0ntier_load1"), g("fr0ntier_load5"), g("fr0ntier_load15")},
			"temperature": g("fr0ntier_temperature_max_celsius"), "temperatures": temps, "throttled": th, "uptime": g("fr0ntier_uptime_seconds"),
			"cpu_freq": g("fr0ntier_cpu_frequency_mhz"), "disks": disks, "conntrack": g("fr0ntier_conntrack_entries"), "conntrack_max": g("fr0ntier_conntrack_max"),
			"interfaces": s.ifaceStats(), "gateways": s.Mon.GW.Status(), "alerts": s.Mon.Alerts.Active(), "talkers": hosts, "apps": apps,
			"sessions": sessions, "vpn": map[string]int{"up": vpnUp, "total": vpnTotal}, "dns": dnsRep, "dhcp_leases": g("fr0ntier_dhcp_leases_active"),
			"version": av, "pending": s.Engine.Pending(), "dirty": s.Store.Dirty(),
		})
	}))
	mux.HandleFunc("GET /api/v1/monitor/metrics", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		type m struct {
			Name    string         `json:"name"`
			Labels  monitor.Labels `json:"labels"`
			Value   float64        `json:"value"`
			Counter bool           `json:"counter"`
		}
		out := []m{}
		pre := r.URL.Query().Get("prefix")
		for _, x := range s.Mon.Latest() {
			if strings.HasPrefix(x.Name, pre) {
				out = append(out, m{x.Name, x.Labels, x.Value, x.Counter})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/monitor/series", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Mon.DB.List(r.URL.Query().Get("prefix")))
	}))
	mux.HandleFunc("GET /api/v1/monitor/query", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		d, ok := ranges[q.Get("range")]
		if !ok {
			d = time.Hour
		}
		pts, _ := strconv.Atoi(q.Get("points"))
		if pts <= 0 || pts > 2000 {
			pts = 360
		}
		to := time.Now()
		from := to.Add(-d)
		var keys []string
		keys = append(keys, q["key"]...)
		if n := q.Get("metric"); n != "" {
			keys = append(keys, s.Mon.DB.Matching(n, monitor.ParseLabels(q.Get("labels")))...)
		}
		type ser struct {
			Key    string          `json:"key"`
			Res    int64           `json:"resolution"`
			Points []monitor.Point `json:"points"`
		}
		out := []ser{}
		for _, k := range keys {
			res, p := s.Mon.DB.Query(k, from, to, pts)
			if p == nil {
				p = []monitor.Point{}
			}
			out = append(out, ser{k, res, p})
		}
		writeJSON(w, 200, map[string]any{"from": from.Unix(), "to": to.Unix(), "series": out})
	}))
	mux.HandleFunc("GET /api/v1/monitor/interfaces", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.ifaceStats()) }))
	mux.HandleFunc("GET /api/v1/monitor/sessions", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f := strings.ToLower(q.Get("q"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 5000 {
			limit = 500
		}
		ss := s.Mon.Sessions()
		if len(ss) == 0 && !s.Run.DryRun() {
			ss, _ = monitor.ReadSessions(r.Context())
		}
		out := []monitor.Session{}
		for _, x := range ss {
			if f != "" && !strings.Contains(strings.ToLower(x.Src+" "+x.Dst+" "+x.Proto+" "+strconv.Itoa(x.DPort)+" "+x.State), f) {
				continue
			}
			out = append(out, x)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].TxBytes+out[i].RxBytes > out[j].TxBytes+out[j].RxBytes })
		total := len(out)
		if len(out) > limit {
			out = out[:limit]
		}
		writeJSON(w, 200, map[string]any{"total": total, "sessions": out})
	}))
	mux.HandleFunc("GET /api/v1/monitor/talkers", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		h, a, n := s.Mon.Talk.Snapshot(50)
		writeJSON(w, 200, map[string]any{"hosts": h, "apps": a, "sessions": n})
	}))
	mux.HandleFunc("GET /api/v1/monitor/logs", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		lq := monitor.Query{Stream: q.Get("stream"), Text: q.Get("q"), Fields: map[string]string{}}
		lq.Limit, _ = strconv.Atoi(q.Get("limit"))
		if d, ok := ranges[q.Get("range")]; ok {
			lq.From = time.Now().Add(-d)
		}
		if t, err := time.Parse(time.RFC3339, q.Get("from")); err == nil {
			lq.From = t
		}
		if t, err := time.Parse(time.RFC3339, q.Get("to")); err == nil {
			lq.To = t
		}
		for k, v := range q {
			if strings.HasPrefix(k, "f.") && len(v) > 0 {
				lq.Fields[k[2:]] = v[0]
			}
		}
		if lq.Stream == "audit" && !auth.Can(sessionOf(r).Role, "read") {
			fail(w, 403, errors.New("forbidden"))
			return
		}
		ev, err := s.Mon.Logs.Search(lq)
		if err != nil {
			fail(w, 500, err)
			return
		}
		writeJSON(w, 200, ev)
	}))
	mux.HandleFunc("GET /api/v1/monitor/logs/streams", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Mon.Logs.Streams()) }))
	mux.HandleFunc("GET /api/v1/monitor/dns", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		rep, err := monitor.DNSStats(r.Context(), dnsSock)
		if err != nil {
			fail(w, 503, errors.New("DNS service not reachable"))
			return
		}
		writeJSON(w, 200, rep)
	}))
	mux.HandleFunc("GET /api/v1/monitor/dns/querylog", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		out := []dns.LogEntry{}
		if err := monitor.DNSGet(r.Context(), dnsSock, "/querylog?"+r.URL.RawQuery, &out); err != nil {
			fail(w, 503, errors.New("DNS service not reachable"))
			return
		}
		if out == nil {
			out = []dns.LogEntry{}
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/monitor/dns/check", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var out map[string]any
		if err := monitor.DNSGet(r.Context(), dnsSock, "/check?name="+url.QueryEscape(r.URL.Query().Get("name")), &out); err != nil {
			fail(w, 503, err)
			return
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/monitor/dns/resolve", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		var out map[string]any
		q := r.URL.Query()
		if err := monitor.DNSGet(r.Context(), dnsSock, "/resolve?name="+url.QueryEscape(q.Get("name"))+"&type="+url.QueryEscape(q.Get("type")), &out); err != nil {
			fail(w, 503, err)
			return
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("POST /api/v1/monitor/dns/{action}", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		path := map[string]string{"flush": "/cache/flush", "update-lists": "/lists/update"}[r.PathValue("action")]
		if path == "" {
			fail(w, 404, errors.New("unknown action"))
			return
		}
		var out map[string]any
		if err := monitor.DNSPost(r.Context(), dnsSock, path, &out); err != nil {
			fail(w, 503, err)
			return
		}
		s.audit(r, "dns-"+r.PathValue("action"), nil)
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/v1/monitor/vpn", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		wg, ov, is := s.Mon.Coll.VPNStatus()
		writeJSON(w, 200, map[string]any{"wireguard": wg, "openvpn": ov, "ipsec": is})
	}))
	mux.HandleFunc("GET /api/v1/monitor/dhcp", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Mon.Leases()) }))
	mux.HandleFunc("GET /api/v1/monitor/gateways", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Mon.GW.Status()) }))
	mux.HandleFunc("GET /api/v1/monitor/alerts", s.authed("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"active": s.Mon.Alerts.Active(), "history": s.Mon.Alerts.History()})
	}))
	mux.HandleFunc("GET /api/v1/monitor/exporters", s.authed("read", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.Mon.Exp.Status()) }))
	mux.HandleFunc("POST /api/v1/monitor/notifiers/{name}/test", s.authed("write", func(w http.ResponseWriter, r *http.Request) {
		for _, n := range s.Store.Running().Monitoring.Notifiers {
			if n.Name == r.PathValue("name") {
				al := monitor.ActiveAlert{Rule: "test-notification", Severity: "info", Series: "fr0ntier_test", Value: 1, Threshold: 0, Operator: ">", Since: time.Now()}
				if err := monitor.Notify(n, monitor.SystemMail(s.Store.Running()), s.Store.Running().System.Hostname, al, "firing"); err != nil {
					fail(w, 502, err)
					return
				}
				writeJSON(w, 200, map[string]string{"status": "sent"})
				return
			}
		}
		fail(w, 404, errors.New("notifier not found in running configuration (commit first)"))
	}))
	mux.HandleFunc("GET /api/v1/monitor/live", s.authed("read", s.live))
}

// live streams events over a WebSocket: ?streams=firewall,dns
func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	c, err := ws.Accept(w, r)
	if err != nil {
		return
	}
	defer c.Close()
	streams := strings.Split(r.URL.Query().Get("streams"), ",")
	ch, unsub := s.Mon.Bus.Subscribe(streams, 1024)
	defer unsub()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := c.Read(); err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if c.Write(ws.OpPing, nil) != nil {
				return
			}
		case ev, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(ev)
			if c.Write(ws.OpText, b) != nil {
				return
			}
		}
	}
}

// terminal runs a CLI session over a WebSocket.
func (s *Server) terminal(w http.ResponseWriter, r *http.Request) {
	ss := sessionOf(r)
	c, err := ws.Accept(w, r)
	if err != nil {
		return
	}
	defer c.Close()
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	in := make(chan []byte, 64)
	out := &wsWriter{c: c}
	term := cli.NewTerm(in, out, cols, rows)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer close(in)
		for {
			op, msg, err := c.Read()
			if err != nil {
				cancel()
				return
			}
			if op != ws.OpText {
				continue
			}
			var m struct {
				T    string `json:"t"`
				D    string `json:"d"`
				Cols int    `json:"c"`
				Rows int    `json:"r"`
			}
			if json.Unmarshal(msg, &m) != nil {
				continue
			}
			switch m.T {
			case "in":
				select {
				case in <- []byte(m.D):
				case <-ctx.Done():
					return
				}
			case "resize":
				term.Resize(m.Cols, m.Rows)
			}
		}
	}()
	s.Mon.Publish(newAudit("terminal-open", ss.User, remoteIP(r), "info"))
	sess := cli.NewSession(s.CLIEnv(ss.User, ss.Role), term)
	sess.Run(ctx)
	b, _ := json.Marshal(map[string]string{"t": "exit"})
	_ = c.Write(ws.OpText, b)
}

type wsWriter struct {
	c    *ws.Conn
	tail []byte
}

// Write sends terminal output, never splitting a UTF-8 sequence.
func (w *wsWriter) Write(p []byte) (int, error) {
	data := append(w.tail, p...)
	cut := len(data)
	for i := len(data) - 1; i >= 0 && i >= len(data)-4; i-- {
		b := data[i]
		if b&0xC0 == 0x80 {
			continue
		}
		if b >= 0xC0 {
			need := 2
			if b >= 0xE0 {
				need = 3
			}
			if b >= 0xF0 {
				need = 4
			}
			if len(data)-i < need {
				cut = i
			}
		}
		break
	}
	w.tail = append([]byte{}, data[cut:]...)
	if cut == 0 {
		return len(p), nil
	}
	b, _ := json.Marshal(map[string]string{"t": "out", "d": string(data[:cut])})
	if err := w.c.Write(ws.OpText, b); err != nil {
		return 0, err
	}
	return len(p), nil
}
