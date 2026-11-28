// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/version"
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

// PrometheusText renders samples in the Prometheus exposition format.
func PrometheusText(samples []Sample, w *bytes.Buffer) {
	sort.SliceStable(samples, func(i, j int) bool { return samples[i].Name < samples[j].Name })
	last := ""
	for _, s := range samples {
		if s.Name != last {
			typ := "gauge"
			if s.Counter {
				typ = "counter"
			}
			fmt.Fprintf(w, "# TYPE %s %s\n", s.Name, typ)
			last = s.Name
		}
		w.WriteString(s.Name)
		if len(s.Labels) > 0 {
			var k []string
			for a := range s.Labels {
				k = append(k, a)
			}
			sort.Strings(k)
			w.WriteByte('{')
			for i, a := range k {
				if i > 0 {
					w.WriteByte(',')
				}
				fmt.Fprintf(w, "%s=%q", a, s.Labels[a])
			}
			w.WriteByte('}')
		}
		fmt.Fprintf(w, " %s\n", strconv.FormatFloat(s.Value, 'g', -1, 64))
	}
	fmt.Fprintf(w, "# TYPE fr0ntier_build_info gauge\nfr0ntier_build_info{version=%q} 1\n", version.Version)
}

func (x *Exporters) runPrometheus(ctx context.Context, e *exporter) {
	allow := []netip.Prefix{}
	for _, a := range e.cfg.AllowFrom {
		if it, err := config.ParseAddrValue(a); err == nil && !it.IsRange {
			allow = append(allow, it.Prefix)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if len(allow) > 0 {
			ap, err := netip.ParseAddrPort(r.RemoteAddr)
			ok := false
			for _, p := range allow {
				if err == nil && p.Contains(ap.Addr().Unmap()) {
					ok = true
				}
			}
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if e.cfg.Token != "" && r.Header.Get("Authorization") != "Bearer "+e.cfg.Token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var b bytes.Buffer
		PrometheusText(x.snapshot(), &b)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.Write(b.Bytes())
		e.ok(1)
	})
	srv := &http.Server{Addr: e.cfg.Address, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		e.fail(err)
		x.log.Error("prometheus exporter", "err", err)
	}
}

// ---------------------------------------------------------------- metrics push

func influxEscape(s string) string {
	return strings.NewReplacer(",", `\,`, " ", `\ `, "=", `\=`).Replace(s)
}

func (x *Exporters) runMetricsPush(ctx context.Context, e *exporter) {
	iv := time.Duration(nzi(e.cfg.IntervalSec, 30)) * time.Second
	t := time.NewTicker(iv)
	defer t.Stop()
	client := httpClient(e.cfg.TLSInsecure)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		samples := x.snapshot()
		ts := time.Now().Unix()
		var b bytes.Buffer
		switch e.cfg.Type {
		case "influxdb":
			for _, s := range samples {
				b.WriteString(influxEscape(strings.TrimPrefix(s.Name, "fr0ntier_")))
				fmt.Fprintf(&b, ",host=%s", influxEscape(x.host))
				var k []string
				for a := range s.Labels {
					k = append(k, a)
				}
				sort.Strings(k)
				for _, a := range k {
					fmt.Fprintf(&b, ",%s=%s", influxEscape(a), influxEscape(s.Labels[a]))
				}
				fmt.Fprintf(&b, " value=%s %d\n", strconv.FormatFloat(s.Value, 'f', -1, 64), ts)
			}
			u, err := url.Parse(e.cfg.URL)
			if err != nil {
				e.fail(err)
				continue
			}
			q := u.Query()
			q.Set("precision", "s")
			if e.cfg.Bucket != "" {
				u.Path = strings.TrimSuffix(u.Path, "/") + "/api/v2/write"
				q.Set("org", e.cfg.Org)
				q.Set("bucket", e.cfg.Bucket)
			} else {
				u.Path = strings.TrimSuffix(u.Path, "/") + "/write"
				q.Set("db", e.cfg.Database)
			}
			u.RawQuery = q.Encode()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), &b)
			if e.cfg.Token != "" {
				req.Header.Set("Authorization", "Token "+e.cfg.Token)
			} else if e.cfg.Username != "" {
				req.SetBasicAuth(e.cfg.Username, e.cfg.Password)
			}
			resp, err := client.Do(req)
			if err != nil {
				e.fail(err)
				continue
			}
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				e.fail(fmt.Errorf("HTTP %d", resp.StatusCode))
				continue
			}
			e.ok(len(samples))
		case "graphite":
			prefix := e.cfg.Prefix
			if prefix == "" {
				prefix = "fr0ntier." + strings.ReplaceAll(x.host, ".", "_")
			}
			for _, s := range samples {
				path := prefix + "." + strings.TrimPrefix(s.Name, "fr0ntier_")
				var k []string
				for a := range s.Labels {
					k = append(k, a)
				}
				sort.Strings(k)
				for _, a := range k {
					path += "." + strings.NewReplacer(".", "_", " ", "_", "/", "_").Replace(s.Labels[a])
				}
				fmt.Fprintf(&b, "%s %s %d\n", path, strconv.FormatFloat(s.Value, 'f', -1, 64), ts)
			}
			conn, err := net.DialTimeout("tcp", e.cfg.Address, 5*time.Second)
			if err != nil {
				e.fail(err)
				continue
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, err = conn.Write(b.Bytes())
			conn.Close()
			if err != nil {
				e.fail(err)
				continue
			}
			e.ok(len(samples))
		}
	}
}

func httpClient(insecure bool) *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, Proxy: http.ProxyFromEnvironment}}
}

// ---------------------------------------------------------------- events

// SyslogLine formats an event for syslog in rfc5424, rfc3164, cef or json.
func SyslogLine(format, host string, e Event) string {
	sev := 6
	switch e.Str("severity") {
	case "critical":
		sev = 2
	case "warning":
		sev = 4
	}
	pri := 16*8 + sev // local0
	ts := e.Time()
	if ts.IsZero() {
		ts = time.Now()
	}
	stream := e.Stream()
	switch format {
	case "rfc3164":
		return fmt.Sprintf("<%d>%s %s fr0ntier[%s]: %s", pri, ts.Format(time.Stamp), host, stream, kv(e))
	case "cef":
		name := stream
		sig := stream
		switch stream {
		case "firewall":
			sig = "fw-" + e.Str("action")
			name = "Firewall " + e.Str("action")
		case "dns":
			sig = "dns-" + e.Str("status")
			name = "DNS query " + e.Str("status")
		case "alert":
			sig = "alert-" + e.Str("state")
			name = "Alert " + e.Str("rule")
		}
		cefSev := map[int]int{2: 9, 4: 6, 6: 3}[sev]
		ext := []string{"rt=" + strconv.FormatInt(ts.UnixMilli(), 10)}
		m := map[string]string{"src": "src", "dst": "dst", "sport": "spt", "dport": "dpt", "proto": "proto", "action": "act",
			"in": "deviceInboundInterface", "out": "deviceOutboundInterface", "client": "src", "name": "request", "user": "suser"}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := e.Str(k); v != "" {
				ext = append(ext, m[k]+"="+cefEscape(v))
			}
		}
		if v := e.Str("policy_id"); v != "" {
			ext = append(ext, "cs1Label=PolicyID", "cs1="+v)
		}
		return fmt.Sprintf("<%d>%s %s CEF:0|fr0ntier|fr0ntier Firewall|%s|%s|%s|%d|%s", pri, ts.Format(time.RFC3339), host, version.Version, sig, name, cefSev, strings.Join(ext, " "))
	case "json":
		b, _ := json.Marshal(e)
		return fmt.Sprintf("<%d>1 %s %s fr0ntier - %s - %s", pri, ts.Format(time.RFC3339Nano), host, stream, b)
	default:
		return fmt.Sprintf("<%d>1 %s %s fr0ntier - %s - %s", pri, ts.Format(time.RFC3339Nano), host, stream, kv(e))
	}
}

func cefEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "=", `\=`, "\n", " ").Replace(s)
}

func kv(e Event) string {
	var k []string
	for a := range e {
		if a != "ts" && a != "stream" {
			k = append(k, a)
		}
	}
	sort.Strings(k)
	var p []string
	for _, a := range k {
		v := e.Str(a)
		if strings.ContainsAny(v, " =\"") {
			v = strconv.Quote(v)
		}
		p = append(p, a+"="+v)
	}
	return strings.Join(p, " ")
}

func (x *Exporters) runEvents(ctx context.Context, e *exporter) {
	var streams []string
	for _, s := range e.cfg.Streams {
		if s != "metrics" {
			streams = append(streams, s)
		}
	}
	ch, unsub := x.bus.Subscribe(streams, 8192)
	defer unsub()
	var metricsTick <-chan time.Time
	if hasStream(e.cfg, "metrics") {
		t := time.NewTicker(time.Duration(nzi(e.cfg.IntervalSec, 30)) * time.Second)
		defer t.Stop()
		metricsTick = t.C
	}
	flush := time.NewTicker(3 * time.Second)
	defer flush.Stop()
	var batch []Event
	var conn net.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	client := httpClient(e.cfg.TLSInsecure)
	send := func() {
		if len(batch) == 0 {
			return
		}
		var err error
		switch e.cfg.Type {
		case "syslog":
			conn, err = x.sendSyslog(conn, e, batch)
		case "http":
			err = x.sendHTTP(ctx, client, e, batch)
		case "file":
			err = writeFileExport(e.cfg, batch)
		}
		if err != nil {
			e.fail(err)
			if len(batch) > 5000 { // give up on very old data
				e.dropped.Add(uint64(len(batch)))
				batch = nil
			}
			return
		}
		e.ok(len(batch))
		batch = nil
	}
	for {
		select {
		case <-ctx.Done():
			send()
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			batch = append(batch, ev)
			if len(batch) >= 500 {
				send()
			}
		case <-metricsTick:
			ev := NewEvent("metrics", map[string]any{"host": x.host})
			m := map[string]float64{}
			for _, s := range x.snapshot() {
				if !s.Counter && !math.IsNaN(s.Value) {
					m[SeriesKey(s.Name, s.Labels)] = s.Value
				}
			}
			ev["metrics"] = m
			batch = append(batch, ev)
		case <-flush.C:
			send()
		}
	}
}

func (x *Exporters) sendSyslog(conn net.Conn, e *exporter, batch []Event) (net.Conn, error) {
	var err error
	if conn == nil {
		switch e.cfg.Protocol {
		case "tls":
			conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", e.cfg.Address, &tls.Config{InsecureSkipVerify: e.cfg.TLSInsecure})
		case "tcp":
			conn, err = net.DialTimeout("tcp", e.cfg.Address, 5*time.Second)
		default:
			conn, err = net.DialTimeout("udp", e.cfg.Address, 5*time.Second)
		}
		if err != nil {
			return nil, err
		}
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	w := bufio.NewWriter(conn)
	for _, ev := range batch {
		line := SyslogLine(e.cfg.Format, x.host, ev)
		if e.cfg.Protocol == "udp" || e.cfg.Protocol == "" {
			if _, err := conn.Write([]byte(line)); err != nil {
				conn.Close()
				return nil, err
			}
			continue
		}
		fmt.Fprintf(w, "%d %s", len(line), line) // RFC 6587 octet counting
	}
	if err := w.Flush(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (x *Exporters) sendHTTP(ctx context.Context, client *http.Client, e *exporter, batch []Event) error {
	var b bytes.Buffer
	ct := "application/json"
	auth := ""
	if e.cfg.Token != "" {
		auth = "Bearer " + e.cfg.Token
	}
	switch e.cfg.Format {
	case "ndjson":
		ct = "application/x-ndjson"
		for _, ev := range batch {
			j, _ := json.Marshal(ev)
			b.Write(j)
			b.WriteByte('\n')
		}
	case "splunk-hec":
		if e.cfg.Token != "" {
			auth = "Splunk " + e.cfg.Token
		}
		for _, ev := range batch {
			j, _ := json.Marshal(map[string]any{"time": float64(ev.Time().UnixMilli()) / 1000, "host": x.host, "source": "fr0ntier",
				"sourcetype": "fr0ntier:" + ev.Stream(), "event": ev})
			b.Write(j)
			b.WriteByte('\n')
		}
	case "elastic":
		ct = "application/x-ndjson"
		if e.cfg.Token != "" {
			auth = "ApiKey " + e.cfg.Token
		}
		prefix := e.cfg.Prefix
		if prefix == "" {
			prefix = "fr0ntier"
		}
		for _, ev := range batch {
			idx := fmt.Sprintf("%s-%s-%s", prefix, ev.Stream(), ev.Time().Format("2006.01.02"))
			j, _ := json.Marshal(map[string]any{"index": map[string]string{"_index": idx}})
			b.Write(j)
			b.WriteByte('\n')
			doc := Event{}
			for k, v := range ev {
				doc[k] = v
			}
			doc["@timestamp"] = doc["ts"]
			doc["host"] = x.host
			j, _ = json.Marshal(doc)
			b.Write(j)
			b.WriteByte('\n')
		}
	case "loki":
		streams := map[string][][2]string{}
		for _, ev := range batch {
			j, _ := json.Marshal(ev)
			streams[ev.Stream()] = append(streams[ev.Stream()], [2]string{strconv.FormatInt(ev.Time().UnixNano(), 10), string(j)})
		}
		var out []map[string]any
		for s, v := range streams {
			out = append(out, map[string]any{"stream": map[string]string{"job": "fr0ntier", "host": x.host, "stream": s}, "values": v})
		}
		j, _ := json.Marshal(map[string]any{"streams": out})
		b.Write(j)
	default:
		j, _ := json.Marshal(batch)
		b.Write(j)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.URL, &b)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ct)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	} else if e.cfg.Username != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(e.cfg.Username+":"+e.cfg.Password)))
	}
	if h := strings.SplitN(e.cfg.Header, ":", 2); len(h) == 2 {
		req.Header.Set(strings.TrimSpace(h[0]), strings.TrimSpace(h[1]))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// writeFileExport appends JSONL per stream per day into a directory (NAS mount).
func writeFileExport(cfg config.Exporter, batch []Event) error {
	if err := os.MkdirAll(cfg.Path, 0o750); err != nil {
		return err
	}
	files := map[string]*os.File{}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for _, ev := range batch {
		name := filepath.Join(cfg.Path, fmt.Sprintf("fr0ntier-%s-%s.jsonl", ev.Stream(), ev.Time().Format("2006-01-02")))
		f, ok := files[name]
		if !ok {
			var err error
			f, err = os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
			if err != nil {
				return err
			}
			files[name] = f
		}
		j, _ := json.Marshal(ev)
		f.Write(append(j, '\n'))
	}
	if cfg.KeepDays > 0 {
		cut := time.Now().AddDate(0, 0, -cfg.KeepDays).Format("2006-01-02")
		ents, _ := os.ReadDir(cfg.Path)
		for _, e := range ents {
			n := e.Name()
			if strings.HasPrefix(n, "fr0ntier-") && strings.HasSuffix(n, ".jsonl") && len(n) > 17 && n[len(n)-16:len(n)-6] < cut {
				os.Remove(filepath.Join(cfg.Path, n))
			}
		}
	}
	return nil
}
