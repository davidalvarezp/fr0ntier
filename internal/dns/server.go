// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// LogEntry is one query log line (also the format exported to SIEMs).
type LogEntry struct {
	TS       time.Time `json:"ts"`
	Stream   string    `json:"stream"`
	Client   string    `json:"client"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Status   string    `json:"status"` // forwarded cached local blocked refused failed
	Reason   string    `json:"reason,omitempty"`
	Rcode    string    `json:"rcode"`
	Upstream string    `json:"upstream,omitempty"`
	Ms       float64   `json:"ms"`
	Answer   string    `json:"answer,omitempty"`
	Proto    string    `json:"proto"`
}

var rcodeNames = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

type localRR struct {
	typ  uint16
	data string
	ttl  uint32
}

type zone struct {
	exact map[string][]localRR
	wild  map[string][]localRR // suffix -> records for *.suffix
}

func (z *zone) add(name string, r localRR) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if strings.HasPrefix(name, "*.") {
		z.wild[name[2:]] = append(z.wild[name[2:]], r)
		return
	}
	z.exact[name] = append(z.exact[name], r)
}

func (z *zone) lookup(name string) ([]localRR, bool) {
	if r, ok := z.exact[name]; ok {
		return r, true
	}
	n := name
	for {
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return nil, false
		}
		n = n[i+1:]
		if r, ok := z.wild[n]; ok {
			return r, true
		}
	}
}

type Server struct {
	cfgPath string
	log     *slog.Logger

	mu        sync.RWMutex
	cfg       ServerConfig
	pool      *Pool
	fwd       map[string]*Pool
	zone      *zone
	allowNets []netip.Prefix
	bypass    []netip.Prefix

	leaseMu    sync.RWMutex
	leaseZone  *zone
	leaseMtime time.Time

	filter *Filter
	cache  *Cache
	stats  *Stats

	ring    []LogEntry
	ringPos int
	ringMu  sync.Mutex
	logCh   chan LogEntry
	dropped atomic.Uint64

	rlMu sync.Mutex
	rl   map[netip.Addr]*bucketRL

	listsUpdated time.Time
	updateNow    chan struct{}
}

type bucketRL struct {
	tokens float64
	last   time.Time
}

func NewServer(cfgPath string, log *slog.Logger) *Server {
	return &Server{cfgPath: cfgPath, log: log, filter: NewFilter(), stats: NewStats(), cache: NewCache(0, 0, 0),
		ring: make([]LogEntry, 2000), logCh: make(chan LogEntry, 8192), rl: map[netip.Addr]*bucketRL{}, updateNow: make(chan struct{}, 1),
		leaseZone: &zone{exact: map[string][]localRR{}, wild: map[string][]localRR{}}}
}

func parsePrefixes(xs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range xs {
		if p, err := netip.ParsePrefix(x); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(x); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func inPrefixes(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func fqdn(name, domain string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !strings.Contains(name, ".") && domain != "" {
		return name + "." + domain
	}
	return name
}

// Reload reads the configuration file and rebuilds all state.
func (s *Server) Reload() error {
	b, err := os.ReadFile(s.cfgPath)
	if err != nil {
		return err
	}
	var c ServerConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	pool := &Pool{Strategy: c.Strategy}
	for _, u := range c.Upstreams {
		up, err := NewUpstream(u, c.Bootstrap)
		if err != nil {
			s.log.Warn("bad upstream", "spec", u, "err", err)
			continue
		}
		pool.Ups = append(pool.Ups, up)
	}
	fwd := map[string]*Pool{}
	for dom, servers := range c.Forwarders {
		p := &Pool{Strategy: "failover"}
		for _, sv := range servers {
			if up, err := NewUpstream(sv, c.Bootstrap); err == nil {
				p.Ups = append(p.Ups, up)
			}
		}
		fwd[dom] = p
	}
	z := &zone{exact: map[string][]localRR{}, wild: map[string][]localRR{}}
	dom := strings.ToLower(c.LocalDomain)
	for _, ip := range c.HostIPs {
		if a, err := netip.ParseAddr(ip); err == nil {
			t := uint16(TypeA)
			if a.Is6() {
				t = TypeAAAA
			}
			for _, n := range []string{fqdn(c.Hostname, dom), fqdn("vixia", dom)} {
				z.add(n, localRR{t, ip, 60})
			}
			z.add(ReverseName(a), localRR{TypePTR, fqdn(c.Hostname, dom), 60})
		}
	}
	for _, r := range c.Records {
		t := TypeFromString(r.Type)
		ttl := uint32(r.TTL)
		if ttl == 0 {
			ttl = 300
		}
		name := fqdn(r.Name, dom)
		z.add(name, localRR{t, r.Value, ttl})
		if t == TypeA || t == TypeAAAA {
			if a, err := netip.ParseAddr(r.Value); err == nil {
				z.add(ReverseName(a), localRR{TypePTR, name, ttl})
			}
		}
	}
	s.filter.SetCustom(c.Allow, c.Deny)
	s.mu.Lock()
	old := s.pool
	oldF := s.fwd
	s.cfg, s.pool, s.fwd, s.zone = c, pool, fwd, z
	s.allowNets, s.bypass = parsePrefixes(c.AllowNets), parsePrefixes(c.Bypass)
	s.cache = NewCache(c.CacheSize, c.MinTTL, c.MaxTTL)
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
	for _, p := range oldF {
		p.Close()
	}
	s.leaseMtime = time.Time{}
	s.loadLeases()
	go s.filter.Load(context.Background(), c.Lists, filepath.Join(c.StateDir, "lists"), false, s.httpClient(), s.log)
	s.log.Info("configuration loaded", "upstreams", len(pool.Ups), "records", len(c.Records), "forwarders", len(fwd))
	return nil
}

// httpClient downloads blocklists using our own upstreams (no system resolver).
func (s *Server) httpClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(host); err == nil {
				return d.DialContext(ctx, network, addr)
			}
			ips := s.resolveA(ctx, host)
			if len(ips) == 0 {
				return nil, fmt.Errorf("cannot resolve %s", host)
			}
			return d.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
		},
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second}
}

func (s *Server) resolveA(ctx context.Context, host string) []string {
	q := NewQuery(randID(), host, TypeA, true)
	s.mu.RLock()
	pool := s.pool
	s.mu.RUnlock()
	resp, _, err := pool.Exchange(ctx, q)
	if err != nil {
		return nil
	}
	m, err := Parse(resp)
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range m.Answers {
		if a.Type == TypeA && a.Data != "" {
			out = append(out, a.Data)
		}
	}
	return out
}

func (s *Server) loadLeases() {
	s.mu.RLock()
	path, reg, dom := s.cfg.LeasesFile, s.cfg.RegisterDHCP, strings.ToLower(s.cfg.LocalDomain)
	s.mu.RUnlock()
	z := &zone{exact: map[string][]localRR{}, wild: map[string][]localRR{}}
	if reg && path != "" {
		st, err := os.Stat(path)
		if err == nil && st.ModTime().Equal(s.leaseMtime) {
			return
		}
		if fh, err := os.Open(path); err == nil {
			sc := bufio.NewScanner(fh)
			for sc.Scan() {
				f := strings.Fields(sc.Text())
				// expiry mac ip hostname clientid
				if len(f) < 4 || f[3] == "*" {
					continue
				}
				a, err := netip.ParseAddr(f[2])
				if err != nil {
					continue
				}
				t := uint16(TypeA)
				if a.Is6() {
					t = TypeAAAA
				}
				name := fqdn(f[3], dom)
				z.add(name, localRR{t, a.String(), 60})
				z.add(ReverseName(a), localRR{TypePTR, name, 60})
			}
			fh.Close()
			if st != nil {
				s.leaseMtime = st.ModTime()
			}
		}
	}
	s.leaseMu.Lock()
	s.leaseZone = z
	s.leaseMu.Unlock()
}

func (s *Server) allowRate(ip netip.Addr, qps int) bool {
	if qps <= 0 {
		return true
	}
	now := time.Now()
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	b, ok := s.rl[ip]
	if !ok {
		if len(s.rl) > 50000 {
			s.rl = map[netip.Addr]*bucketRL{}
		}
		b = &bucketRL{tokens: float64(qps * 2), last: now}
		s.rl[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * float64(qps)
	if b.tokens > float64(qps*2) {
		b.tokens = float64(qps * 2)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

var privateNets = parsePrefixes([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128", "::/128"})

func isPrivateReverse(name string) bool {
	if strings.HasSuffix(name, ".ip6.arpa") {
		return strings.HasSuffix(name, ".d.f.ip6.arpa") || strings.HasSuffix(name, ".c.f.ip6.arpa") || strings.HasSuffix(name, ".8.e.f.ip6.arpa")
	}
	if !strings.HasSuffix(name, ".in-addr.arpa") {
		return false
	}
	p := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
	if len(p) == 0 {
		return false
	}
	first := p[len(p)-1]
	if first == "10" || first == "127" {
		return true
	}
	if len(p) >= 2 {
		second, _ := strconv.Atoi(p[len(p)-2])
		if first == "192" && second == 168 || first == "172" && second >= 16 && second <= 31 || first == "169" && second == 254 {
			return true
		}
	}
	return false
}

func (s *Server) anon(ip netip.Addr) string {
	s.mu.RLock()
	a := s.cfg.Anonymize
	s.mu.RUnlock()
	if !a {
		return ip.String()
	}
	h := sha256.Sum256(ip.AsSlice())
	return "anon-" + hex.EncodeToString(h[:4])
}
