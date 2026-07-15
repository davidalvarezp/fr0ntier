// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/davidalvarezp/vixia/internal/analyze"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/dns"
	"github.com/davidalvarezp/vixia/internal/hw"
)

// Sample is a single metric value.
type Sample struct {
	Name    string
	Labels  Labels
	Value   float64
	Counter bool
}

type Collector struct {
	mu       sync.Mutex
	prev     map[string]prevVal
	cpuPrev  [][2]uint64
	cfg      *config.Config
	gw       *GatewayMonitor
	dnsSock  string
	smartAt  time.Time
	smart    []Sample
	hits     map[int]analyze.HitInfo
	started  time.Time
	ovpn     map[string][]VPNClient
	wgPeers  []WGPeerStat
	ipsecSAs map[string]string
}

type prevVal struct {
	v float64
	t time.Time
}

func NewCollector(gw *GatewayMonitor, dnsSock string) *Collector {
	return &Collector{prev: map[string]prevVal{}, gw: gw, dnsSock: dnsSock, hits: map[int]analyze.HitInfo{}, started: time.Now(), ipsecSAs: map[string]string{}}
}

func (c *Collector) SetConfig(cfg *config.Config) {
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
}

// rate converts a monotonically increasing counter to a per-second rate.
func (c *Collector) rate(key string, v float64, now time.Time) (float64, bool) {
	p, ok := c.prev[key]
	c.prev[key] = prevVal{v, now}
	if !ok || v < p.v {
		return 0, false
	}
	dt := now.Sub(p.t).Seconds()
	if dt <= 0 {
		return 0, false
	}
	return (v - p.v) / dt, true
}

func readUint(p string) (uint64, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// Collect gathers every metric. It is called by the scheduler every interval.
func (c *Collector) Collect(ctx context.Context, now time.Time) []Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []Sample{}
	g := func(name string, v float64, kv ...string) {
		l := Labels{}
		for i := 0; i+1 < len(kv); i += 2 {
			l[kv[i]] = kv[i+1]
		}
		out = append(out, Sample{Name: name, Labels: l, Value: v})
	}
	cnt := func(name string, v float64, kv ...string) {
		l := Labels{}
		for i := 0; i+1 < len(kv); i += 2 {
			l[kv[i]] = kv[i+1]
		}
		out = append(out, Sample{Name: name, Labels: l, Value: v, Counter: true})
	}
	// rateOf emits both the counter and its derived rate gauge
	rateOf := func(counter, gauge string, v, mult float64, kv ...string) {
		cnt(counter, v, kv...)
		if r, ok := c.rate(SeriesKey(counter, labelsOf(kv)), v, now); ok {
			g(gauge, r*mult, kv...)
		}
	}

	// ---------------- CPU
	if fh, err := os.Open("/proc/stat"); err == nil {
		sc := bufio.NewScanner(fh)
		idx := 0
		var cur [][2]uint64
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
				if len(f) > 1 && f[0] == "procs_running" {
					v, _ := strconv.ParseFloat(f[1], 64)
					g("vixia_processes_running", v)
				}
				if len(f) > 1 && f[0] == "ctxt" {
					v, _ := strconv.ParseFloat(f[1], 64)
					rateOf("vixia_context_switches_total", "vixia_context_switches_per_second", v, 1)
				}
				continue
			}
			var total, idle uint64
			for i, x := range f[1:] {
				n, _ := strconv.ParseUint(x, 10, 64)
				if i < 8 { // exclude guest time (already in user)
					total += n
				}
				if i == 3 || i == 4 {
					idle += n
				}
			}
			cur = append(cur, [2]uint64{total, idle})
			if idx < len(c.cpuPrev) {
				dt := float64(total - c.cpuPrev[idx][0])
				di := float64(idle - c.cpuPrev[idx][1])
				if dt > 0 {
					u := (1 - di/dt) * 100
					if f[0] == "cpu" {
						g("vixia_cpu_usage_percent", u)
					} else {
						g("vixia_cpu_core_usage_percent", u, "core", strings.TrimPrefix(f[0], "cpu"))
					}
				}
			}
			idx++
		}
		fh.Close()
		c.cpuPrev = cur
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			for i, n := range []string{"vixia_load1", "vixia_load5", "vixia_load15"} {
				v, _ := strconv.ParseFloat(f[i], 64)
				g(n, v)
			}
		}
	}
	if v, ok := readUint("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"); ok {
		g("vixia_cpu_frequency_mhz", float64(v)/1000)
	}
	// ---------------- memory
	if fh, err := os.Open("/proc/meminfo"); err == nil {
		m := map[string]float64{}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) >= 2 {
				v, _ := strconv.ParseFloat(f[1], 64)
				m[strings.TrimSuffix(f[0], ":")] = v * 1024
			}
		}
		fh.Close()
		if m["MemTotal"] > 0 {
			used := m["MemTotal"] - m["MemAvailable"]
			g("vixia_memory_total_bytes", m["MemTotal"])
			g("vixia_memory_available_bytes", m["MemAvailable"])
			g("vixia_memory_used_bytes", used)
			g("vixia_memory_used_percent", used*100/m["MemTotal"])
			g("vixia_memory_cached_bytes", m["Cached"]+m["Buffers"])
			g("vixia_swap_used_bytes", m["SwapTotal"]-m["SwapFree"])
		}
	}
	// ---------------- thermal & throttling
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	maxT := math.Inf(-1)
	for _, z := range zones {
		if v, ok := readUint(z); ok {
			t := float64(v) / 1000
			name := filepath.Base(filepath.Dir(z))
			if typ := strings.TrimSpace(readStr(filepath.Join(filepath.Dir(z), "type"))); typ != "" {
				name = typ
			}
			g("vixia_temperature_celsius", t, "zone", name)
			maxT = math.Max(maxT, t)
		}
	}
	if !math.IsInf(maxT, -1) {
		g("vixia_temperature_max_celsius", maxT)
	}
	if th := hw.Throttled(); th >= 0 {
		g("vixia_throttled_now", float64(th&0xf))
		g("vixia_throttled_since_boot", float64((th>>16)&0xf))
		g("vixia_undervoltage_now", float64(th&1))
	}
	// ---------------- uptime / self
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			v, _ := strconv.ParseFloat(f[0], 64)
			g("vixia_uptime_seconds", v)
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	g("vixia_process_memory_bytes", float64(ms.Sys))
	g("vixia_goroutines", float64(runtime.NumGoroutine()))
	// ---------------- filesystems
	if fh, err := os.Open("/proc/mounts"); err == nil {
		sc := bufio.NewScanner(fh)
		seen := map[string]bool{}
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 3 || !strings.HasPrefix(f[0], "/dev/") || seen[f[0]] {
				continue
			}
			switch f[2] {
			case "ext4", "ext3", "xfs", "btrfs", "vfat", "f2fs", "exfat":
			default:
				continue
			}
			seen[f[0]] = true
			var st syscall.Statfs_t
			if syscall.Statfs(f[1], &st) == nil && st.Blocks > 0 {
				total := float64(st.Blocks) * float64(st.Bsize)
				free := float64(st.Bavail) * float64(st.Bsize)
				g("vixia_disk_size_bytes", total, "mount", f[1])
				g("vixia_disk_used_bytes", total-free, "mount", f[1])
				g("vixia_disk_used_percent", (total-free)*100/total, "mount", f[1])
			}
		}
		fh.Close()
	}
	if fh, err := os.Open("/proc/diskstats"); err == nil {
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 14 {
				continue
			}
			dev := f[2]
			if strings.HasPrefix(dev, "loop") || strings.HasPrefix(dev, "ram") || strings.HasPrefix(dev, "zram") || strings.HasPrefix(dev, "dm-") {
				continue
			}
			if _, err := os.Stat("/sys/block/" + dev); err != nil {
				continue // partitions
			}
			rd, _ := strconv.ParseFloat(f[5], 64)
			wr, _ := strconv.ParseFloat(f[9], 64)
			rateOf("vixia_disk_read_bytes_total", "vixia_disk_read_bytes_per_second", rd*512, 1, "device", dev)
			rateOf("vixia_disk_written_bytes_total", "vixia_disk_write_bytes_per_second", wr*512, 1, "device", dev)
		}
		fh.Close()
	}
	// ---------------- network interfaces
	ifs, _ := os.ReadDir("/sys/class/net")
	for _, e := range ifs {
		n := e.Name()
		if n == "lo" {
			continue
		}
		base := "/sys/class/net/" + n
		st := base + "/statistics/"
		up := 0.0
		if s := readStr(base + "/operstate"); s == "up" || s == "unknown" {
			if carrier, ok := readUint(base + "/carrier"); !ok || carrier == 1 {
				up = 1
			}
		}
		g("vixia_iface_up", up, "iface", n)
		if sp, err := strconv.Atoi(readStr(base + "/speed")); err == nil && sp > 0 {
			g("vixia_iface_speed_mbps", float64(sp), "iface", n)
		}
		for _, m := range [][3]string{
			{"rx_bytes", "vixia_iface_rx_bytes_total", "vixia_iface_rx_bps"},
			{"tx_bytes", "vixia_iface_tx_bytes_total", "vixia_iface_tx_bps"},
			{"rx_packets", "vixia_iface_rx_packets_total", "vixia_iface_rx_pps"},
			{"tx_packets", "vixia_iface_tx_packets_total", "vixia_iface_tx_pps"},
			{"rx_errors", "vixia_iface_rx_errors_total", "vixia_iface_rx_errors_per_second"},
			{"tx_errors", "vixia_iface_tx_errors_total", "vixia_iface_tx_errors_per_second"},
			{"rx_dropped", "vixia_iface_rx_dropped_total", "vixia_iface_rx_drops_per_second"},
			{"tx_dropped", "vixia_iface_tx_dropped_total", "vixia_iface_tx_drops_per_second"},
		} {
			if v, ok := readUint(st + m[0]); ok {
				mult := 1.0
				if strings.HasSuffix(m[0], "bytes") {
					mult = 8
				}
				rateOf(m[1], m[2], float64(v), mult, "iface", n)
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/wireless"); err == nil {
		for _, l := range strings.Split(string(b), "\n")[2:] {
			f := strings.Fields(l)
			if len(f) >= 4 {
				v, _ := strconv.ParseFloat(strings.TrimSuffix(f[3], "."), 64)
				g("vixia_wifi_signal_dbm", v, "iface", strings.TrimSuffix(f[0], ":"))
			}
		}
	}
	if c.cfg != nil {
		for _, it := range c.cfg.Interfaces {
			if it.Type == config.IfWiFi && it.Enabled && it.WiFi.Mode == "ap" {
				if out, err := cmdOut(ctx, "iw", "dev", it.Name, "station", "dump"); err == nil {
					g("vixia_wifi_clients", float64(strings.Count(out, "Station ")), "iface", it.Name)
				}
			}
		}
	}
	// ---------------- conntrack
	if v, ok := readUint("/proc/sys/net/netfilter/nf_conntrack_count"); ok {
		g("vixia_conntrack_entries", float64(v))
		if m, ok := readUint("/proc/sys/net/netfilter/nf_conntrack_max"); ok && m > 0 {
			g("vixia_conntrack_max", float64(m))
			g("vixia_conntrack_used_percent", float64(v)*100/float64(m))
		}
	}
	// ---------------- firewall rule counters
	if out, err := cmdOut(ctx, "nft", "-j", "list", "table", "inet", "vixia"); err == nil {
		pk, by := nftCounters(out)
		for rule, p := range pk {
			rateOf("vixia_rule_packets_total", "vixia_rule_packets_per_second", p, 1, "rule", rule)
			rateOf("vixia_rule_bytes_total", "vixia_rule_bps", by[rule], 8, "rule", rule)
			if strings.HasPrefix(rule, "pol:") {
				id, _ := strconv.Atoi(rule[4:])
				h := c.hits[id]
				if h.Since.IsZero() {
					h.Since = c.started
				}
				if p > float64(h.Packets) {
					h.LastHit = now
				}
				h.Packets = uint64(p)
				c.hits[id] = h
			}
		}
	}
	if out, err := cmdOut(ctx, "nft", "-j", "list", "table", "inet", "vixia_nat"); err == nil {
		pk, _ := nftCounters(out)
		for rule, p := range pk {
			cnt("vixia_nat_packets_total", p, "rule", rule)
		}
	}
	// ---------------- gateways
	if c.gw != nil {
		for _, s := range c.gw.Status() {
			up := 0.0
			if s.Up {
				up = 1
			}
			g("vixia_gateway_up", up, "iface", s.Iface, "target", s.Target)
			g("vixia_gateway_loss_percent", s.Loss, "iface", s.Iface)
			if s.RTT >= 0 {
				g("vixia_gateway_rtt_ms", s.RTT, "iface", s.Iface)
			}
		}
	}
	// ---------------- VPN
	c.wgPeers = c.wgPeers[:0]
	if out, err := cmdOut(ctx, "wg", "show", "all", "dump"); err == nil {
		names := map[string]string{}
		if c.cfg != nil {
			for _, t := range c.cfg.WireGuard {
				for _, p := range t.Peers {
					names[t.Name+"/"+p.PublicKey] = p.Name
				}
			}
		}
		for _, l := range strings.Split(out, "\n") {
			f := strings.Split(l, "\t")
			if len(f) != 9 {
				continue
			}
			peer := names[f[0]+"/"+f[1]]
			if peer == "" {
				peer = f[1][:8]
			}
			hs, _ := strconv.ParseInt(f[5], 10, 64)
			rx, _ := strconv.ParseFloat(f[6], 64)
			tx, _ := strconv.ParseFloat(f[7], 64)
			age := -1.0
			if hs > 0 {
				age = now.Sub(time.Unix(hs, 0)).Seconds()
			}
			upv := 0.0
			if hs > 0 && age < 180 {
				upv = 1
			}
			g("vixia_wg_peer_up", upv, "tunnel", f[0], "peer", peer)
			g("vixia_wg_peer_handshake_age_seconds", age, "tunnel", f[0], "peer", peer)
			rateOf("vixia_wg_peer_rx_bytes_total", "vixia_wg_peer_rx_bps", rx, 8, "tunnel", f[0], "peer", peer)
			rateOf("vixia_wg_peer_tx_bytes_total", "vixia_wg_peer_tx_bps", tx, 8, "tunnel", f[0], "peer", peer)
			c.wgPeers = append(c.wgPeers, WGPeerStat{Tunnel: f[0], Peer: peer, Endpoint: f[3], AllowedIPs: f[4], Handshake: hs, RxBytes: uint64(rx), TxBytes: uint64(tx), Up: upv == 1})
		}
	}
	c.ovpn = map[string][]VPNClient{}
	if c.cfg != nil {
		for _, o := range c.cfg.OpenVPN {
			if !o.Enabled {
				continue
			}
			cl := readOVPNStatus("/run/vixia/openvpn/" + o.Name + ".status")
			c.ovpn[o.Name] = cl
			if o.Mode == "server" {
				g("vixia_openvpn_clients", float64(len(cl)), "instance", o.Name)
			}
		}
		if len(c.cfg.IPsec) > 0 {
			c.ipsecSAs = map[string]string{}
			if out, err := cmdOut(ctx, "swanctl", "--list-sas", "--noprompt"); err == nil {
				for _, m := range reSA.FindAllStringSubmatch(out, -1) {
					c.ipsecSAs[m[1]] = m[2]
				}
			}
			for _, s := range c.cfg.IPsec {
				v := 0.0
				if c.ipsecSAs[s.Name] == "ESTABLISHED" {
					v = 1
				}
				g("vixia_ipsec_up", v, "tunnel", s.Name)
			}
		}
	}
	// ---------------- DHCP
	if b, err := os.ReadFile("/var/lib/vixia/dhcp/dnsmasq.leases"); err == nil {
		n := 0
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 3 {
				if exp, _ := strconv.ParseInt(f[0], 10, 64); exp == 0 || exp > now.Unix() {
					n++
				}
			}
		}
		g("vixia_dhcp_leases_active", float64(n))
	}
	// ---------------- DNS
	if r, err := DNSStats(ctx, c.dnsSock); err == nil {
		rateOf("vixia_dns_queries_total", "vixia_dns_queries_per_second", float64(r.Total), 1)
		rateOf("vixia_dns_blocked_total", "vixia_dns_blocked_per_second", float64(r.Blocked), 1)
		rateOf("vixia_dns_cached_total", "vixia_dns_cached_per_second", float64(r.Cached), 1)
		cnt("vixia_dns_failed_total", float64(r.Failed))
		g("vixia_dns_cache_entries", float64(r.CacheSize))
		g("vixia_dns_cache_hit_percent", r.CacheHitPct)
		g("vixia_dns_blocked_percent_24h", r.BlockedPct)
		g("vixia_dns_blocklist_domains", float64(r.ListDomains))
		for _, u := range r.Upstreams {
			g("vixia_dns_upstream_latency_ms", u.LatencyMs, "upstream", u.Spec)
			hv := 0.0
			if u.Healthy {
				hv = 1
			}
			g("vixia_dns_upstream_up", hv, "upstream", u.Spec)
		}
	}
	// ---------------- SMART (every 10 minutes)
	if c.cfg != nil && c.cfg.Monitoring.SMART && time.Since(c.smartAt) > 10*time.Minute {
		c.smartAt = now
		c.smart = collectSMART(ctx)
	}
	out = append(out, c.smart...)
	return out
}

var reSA = regexp.MustCompile(`(?m)^(\S+): #\d+, (\w+)`)

func labelsOf(kv []string) Labels {
	l := Labels{}
	for i := 0; i+1 < len(kv); i += 2 {
		l[kv[i]] = kv[i+1]
	}
	return l
}

func readStr(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

func cmdOut(ctx context.Context, name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(cctx, name, args...).Output()
	return string(b), err
}

// nftCounters sums rule counters by their "vx:" comment.
func nftCounters(js string) (packets, bytes map[string]float64) {
	packets, bytes = map[string]float64{}, map[string]float64{}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(js), &doc) != nil {
		return
	}
	for _, o := range doc.Nftables {
		raw, ok := o["rule"]
		if !ok {
			continue
		}
		var r struct {
			Comment string            `json:"comment"`
			Expr    []json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil || !strings.HasPrefix(r.Comment, "vx:") {
			continue
		}
		key := strings.TrimPrefix(r.Comment, "vx:")
		for _, e := range r.Expr {
			var ce struct {
				Counter *struct {
					Packets float64 `json:"packets"`
					Bytes   float64 `json:"bytes"`
				} `json:"counter"`
			}
			if json.Unmarshal(e, &ce) == nil && ce.Counter != nil {
				packets[key] += ce.Counter.Packets
				bytes[key] += ce.Counter.Bytes
			}
		}
	}
	return
}

// PolicyHits returns per-policy hit information for the analyzer.
func (c *Collector) PolicyHits() map[int]analyze.HitInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[int]analyze.HitInfo{}
	for k, v := range c.hits {
		out[k] = v
	}
	return out
}

// VPNClient is a connected OpenVPN client.
type VPNClient struct {
	Name    string `json:"name"`
	Real    string `json:"real_address"`
	Virtual string `json:"virtual_address"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	Since   int64  `json:"since"`
}

type WGPeerStat struct {
	Tunnel     string `json:"tunnel"`
	Peer       string `json:"peer"`
	Endpoint   string `json:"endpoint"`
	AllowedIPs string `json:"allowed_ips"`
	Handshake  int64  `json:"latest_handshake"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	Up         bool   `json:"up"`
}

// VPNStatus returns the last collected VPN state.
func (c *Collector) VPNStatus() (wg []WGPeerStat, ovpn map[string][]VPNClient, ipsec map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := map[string][]VPNClient{}
	for k, v := range c.ovpn {
		o[k] = append([]VPNClient(nil), v...)
	}
	is := map[string]string{}
	for k, v := range c.ipsecSAs {
		is[k] = v
	}
	return append([]WGPeerStat{}, c.wgPeers...), o, is
}

func readOVPNStatus(p string) []VPNClient {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	out := []VPNClient{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ",")
		if len(f) >= 9 && f[0] == "CLIENT_LIST" {
			rx, _ := strconv.ParseUint(f[5], 10, 64)
			tx, _ := strconv.ParseUint(f[6], 10, 64)
			since, _ := strconv.ParseInt(f[8], 10, 64)
			out = append(out, VPNClient{Name: f[1], Real: f[2], Virtual: f[3], RxBytes: rx, TxBytes: tx, Since: since})
		}
	}
	return out
}

func collectSMART(ctx context.Context) []Sample {
	out := []Sample{}
	if _, err := exec.LookPath("smartctl"); err != nil {
		return nil
	}
	ents, _ := os.ReadDir("/sys/block")
	for _, e := range ents {
		d := e.Name()
		if !(strings.HasPrefix(d, "nvme") || strings.HasPrefix(d, "sd")) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		b, _ := exec.CommandContext(cctx, "smartctl", "-j", "-a", "/dev/"+d).Output()
		cancel()
		var s struct {
			Temperature struct {
				Current float64 `json:"current"`
			} `json:"temperature"`
			PowerOn struct {
				Hours float64 `json:"hours"`
			} `json:"power_on_time"`
			Status struct {
				Passed *bool `json:"passed"`
			} `json:"smart_status"`
			NVMe struct {
				PercentageUsed float64 `json:"percentage_used"`
				MediaErrors    float64 `json:"media_errors"`
				DataWritten    float64 `json:"data_units_written"`
			} `json:"nvme_smart_health_information_log"`
		}
		if json.Unmarshal(b, &s) != nil {
			continue
		}
		l := Labels{"device": d}
		if s.Temperature.Current > 0 {
			out = append(out, Sample{Name: "vixia_disk_temperature_celsius", Labels: l, Value: s.Temperature.Current})
		}
		if s.PowerOn.Hours > 0 {
			out = append(out, Sample{Name: "vixia_disk_power_on_hours", Labels: l, Value: s.PowerOn.Hours})
		}
		if s.Status.Passed != nil {
			v := 0.0
			if *s.Status.Passed {
				v = 1
			}
			out = append(out, Sample{Name: "vixia_disk_smart_passed", Labels: l, Value: v})
		}
		if strings.HasPrefix(d, "nvme") {
			out = append(out, Sample{Name: "vixia_disk_wear_percent", Labels: l, Value: s.NVMe.PercentageUsed},
				Sample{Name: "vixia_disk_media_errors", Labels: l, Value: s.NVMe.MediaErrors},
				Sample{Name: "vixia_disk_written_tb", Labels: l, Value: s.NVMe.DataWritten * 512000 / 1e12})
		}
	}
	return out
}

// DNSStats queries vixia-dns over its unix socket.
func DNSStats(ctx context.Context, sock string) (*dns.Report, error) {
	var r dns.Report
	err := DNSGet(ctx, sock, "/stats?top=15", &r)
	return &r, err
}

// DNSGet performs a GET on the vixia-dns control socket.
func DNSGet(ctx context.Context, sock, path string, v any) error {
	return dnsDo(ctx, sock, http.MethodGet, path, v)
}

// DNSPost performs a POST on the vixia-dns control socket.
func DNSPost(ctx context.Context, sock, path string, v any) error {
	return dnsDo(ctx, sock, http.MethodPost, path, v)
}

func dnsDo(ctx context.Context, sock, method, path string, v any) error {
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	req, err := http.NewRequestWithContext(ctx, method, "http://dns"+path, nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}
