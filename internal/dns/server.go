// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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
			for _, n := range []string{fqdn(c.Hostname, dom), fqdn("fr0ntier", dom)} {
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

// Handle processes one query. Exported for tests and the /resolve endpoint.
func (s *Server) Handle(ctx context.Context, req []byte, client netip.Addr, proto string) []byte {
	start := time.Now()
	q, err := Parse(req)
	if err != nil {
		if len(req) >= 12 {
			return Reply(&Msg{ID: binary.BigEndian.Uint16(req)}, RcodeFormErr, nil, nil)
		}
		return nil
	}
	if q.IsResponse() {
		return nil
	}
	s.mu.RLock()
	cfg := s.cfg
	pool, fwd, z, cache := s.pool, s.fwd, s.zone, s.cache
	allowNets, bypass := s.allowNets, s.bypass
	s.mu.RUnlock()

	entry := LogEntry{TS: start.UTC(), Stream: "dns", Client: s.anon(client), Name: q.QName, Type: TypeString(q.QType), Proto: proto}
	finish := func(resp []byte, status, reason string) []byte {
		entry.Status, entry.Reason = status, reason
		entry.Ms = float64(time.Since(start).Microseconds()) / 1000
		if m, err := Parse(resp); err == nil {
			entry.Rcode = rcodeNames[m.Rcode()]
			for _, a := range m.Answers {
				if a.Data != "" {
					entry.Answer = a.Data
					break
				}
			}
		}
		s.record(entry, cfg.QueryLog)
		if proto == "udp" {
			limit := 512
			if q.EDNS > 512 {
				limit = int(q.EDNS)
			}
			if len(resp) > limit {
				return Truncate(resp, q)
			}
		}
		return resp
	}
	if len(allowNets) > 0 && !inPrefixes(allowNets, client) {
		s.stats.Refused.Add(1)
		return finish(Reply(q, RcodeRefused, nil, nil), "refused", "acl")
	}
	if !s.allowRate(client, cfg.RateLimitQPS) {
		s.stats.Refused.Add(1)
		return finish(Reply(q, RcodeRefused, nil, nil), "refused", "rate-limit")
	}
	if (q.Flags>>11)&0xf != 0 {
		return finish(Reply(q, RcodeNotImpl, nil, nil), "refused", "opcode")
	}
	if q.QD != 1 {
		return finish(Reply(q, RcodeFormErr, nil, nil), "refused", "qdcount")
	}
	name := q.QName
	// --- local data
	if name == "use-application-dns.net" {
		s.stats.Local.Add(1)
		return finish(Reply(q, RcodeNXDomain, nil, nil), "local", "doh-canary")
	}
	s.leaseMu.RLock()
	lz := s.leaseZone
	s.leaseMu.RUnlock()
	for _, zz := range []*zone{z, lz} {
		if zz == nil {
			continue
		}
		if rrs, ok := zz.lookup(name); ok {
			s.stats.Local.Add(1)
			return finish(Reply(q, RcodeSuccess, localAnswers(name, q.QType, rrs, []*zone{z, lz}), nil), "local", "")
		}
	}
	dom := strings.ToLower(cfg.LocalDomain)
	if dom != "" && (name == dom || strings.HasSuffix(name, "."+dom)) && !hasForwarder(fwd, name) {
		s.stats.Local.Add(1)
		return finish(Reply(q, RcodeNXDomain, nil, []Answer{soa(dom)}), "local", "local-domain")
	}
	if isPrivateReverse(name) && !hasForwarder(fwd, name) {
		s.stats.Local.Add(1)
		return finish(Reply(q, RcodeNXDomain, nil, nil), "local", "private-reverse")
	}
	if !strings.Contains(name, ".") && name != "" {
		s.stats.Local.Add(1)
		return finish(Reply(q, RcodeNXDomain, nil, nil), "local", "single-label")
	}
	filtering := cfg.Blocking && !inPrefixes(bypass, client)
	if filtering {
		if blocked, reason := s.filter.Check(name); blocked {
			s.stats.Blocked.Add(1)
			return finish(s.blockReply(q, cfg.BlockMode), "blocked", reason)
		}
	}
	// --- cache
	if r := cache.Get(q); r != nil {
		s.stats.Cached.Add(1)
		return finish(r, "cached", "")
	}
	// --- forward
	p := pool
	conditional := false
	best := -1
	for d, fp := range fwd {
		if (name == d || strings.HasSuffix(name, "."+d)) && len(d) > best {
			p, best, conditional = fp, len(d), true
		}
	}
	out := append([]byte{}, req...)
	id := randID()
	binary.BigEndian.PutUint16(out, id)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	resp, up, err := p.Exchange(cctx, out)
	cancel()
	if err != nil {
		s.stats.Failed.Add(1)
		entry.Reason = err.Error()
		return finish(Reply(q, RcodeServFail, nil, nil), "failed", trimErr(err))
	}
	rm, err := Parse(resp)
	if err != nil {
		s.stats.Failed.Add(1)
		return finish(Reply(q, RcodeServFail, nil, nil), "failed", "bad upstream response")
	}
	rm.SetID(q.ID)
	entry.Upstream = up.Spec
	if filtering {
		for _, a := range rm.Answers {
			if a.Type == TypeCNAME && a.Data != "" {
				if blocked, reason := s.filter.Check(a.Data); blocked {
					s.stats.Blocked.Add(1)
					return finish(s.blockReply(q, cfg.BlockMode), "blocked", "cname:"+a.Data+" "+reason)
				}
			}
		}
	}
	if cfg.RebindProtection && !conditional {
		for _, a := range rm.Answers {
			if a.Type == TypeA || a.Type == TypeAAAA {
				if ip, err := netip.ParseAddr(a.Data); err == nil && inPrefixes(privateNets, ip) {
					s.stats.Blocked.Add(1)
					return finish(Reply(q, RcodeNXDomain, nil, nil), "blocked", "rebind-protection")
				}
			}
		}
	}
	cache.Put(q, rm)
	s.stats.Forward.Add(1)
	return finish(rm.Raw, "forwarded", "")
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func hasForwarder(f map[string]*Pool, name string) bool {
	for d := range f {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func soa(dom string) Answer {
	return Answer{Name: dom, Type: TypeSOA, TTL: 60, Data: fmt.Sprintf("ns.%s hostmaster.%s 1 3600 600 86400 60", dom, dom)}
}

func localAnswers(name string, qtype uint16, rrs []localRR, zones []*zone) []Answer {
	var out []Answer
	for _, r := range rrs {
		if r.typ == qtype || qtype == TypeANY {
			out = append(out, Answer{Name: name, Type: r.typ, TTL: r.ttl, Data: r.data})
		}
	}
	if len(out) == 0 {
		for _, r := range rrs {
			if r.typ == TypeCNAME {
				out = append(out, Answer{Name: name, Type: TypeCNAME, TTL: r.ttl, Data: r.data})
				target := strings.ToLower(strings.TrimSuffix(r.data, "."))
				for _, z := range zones {
					if z == nil {
						continue
					}
					if t, ok := z.lookup(target); ok {
						for _, tr := range t {
							if tr.typ == qtype {
								out = append(out, Answer{Name: target, Type: tr.typ, TTL: tr.ttl, Data: tr.data})
							}
						}
					}
				}
				break
			}
		}
	}
	return out
}

func (s *Server) blockReply(q *Msg, mode string) []byte {
	switch mode {
	case "nxdomain":
		return Reply(q, RcodeNXDomain, nil, nil)
	case "refused":
		return Reply(q, RcodeRefused, nil, nil)
	}
	switch q.QType {
	case TypeA:
		return Reply(q, RcodeSuccess, []Answer{{Name: q.QName, Type: TypeA, TTL: 10, Data: "0.0.0.0"}}, nil)
	case TypeAAAA:
		return Reply(q, RcodeSuccess, []Answer{{Name: q.QName, Type: TypeAAAA, TTL: 10, Data: "::"}}, nil)
	}
	return Reply(q, RcodeSuccess, nil, nil)
}

func (s *Server) record(e LogEntry, persist bool) {
	s.stats.Record(e.Name, e.Type, e.Client, e.Status)
	s.ringMu.Lock()
	s.ring[s.ringPos%len(s.ring)] = e
	s.ringPos++
	s.ringMu.Unlock()
	if persist {
		select {
		case s.logCh <- e:
		default:
			s.dropped.Add(1)
		}
	}
}

// Recent returns the newest entries matching a filter.
func (s *Server) Recent(limit int, match func(LogEntry) bool) []LogEntry {
	s.ringMu.Lock()
	defer s.ringMu.Unlock()
	var out []LogEntry
	n := len(s.ring)
	for i := 1; i <= n && len(out) < limit; i++ {
		idx := s.ringPos - i
		if idx < 0 {
			break
		}
		e := s.ring[idx%n]
		if e.TS.IsZero() {
			continue
		}
		if match == nil || match(e) {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) logWriter(ctx context.Context) {
	var fh *os.File
	var w *bufio.Writer
	day := ""
	flush := time.NewTicker(2 * time.Second)
	defer flush.Stop()
	closeF := func() {
		if w != nil {
			w.Flush()
			fh.Close()
			w, fh = nil, nil
		}
	}
	defer closeF()
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			if w != nil {
				w.Flush()
			}
		case e := <-s.logCh:
			s.mu.RLock()
			dir := s.cfg.QueryLogDir
			s.mu.RUnlock()
			d := e.TS.Format("2006-01-02")
			if d != day || w == nil {
				closeF()
				_ = os.MkdirAll(dir, 0o750)
				f, err := os.OpenFile(filepath.Join(dir, d+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
				if err != nil {
					continue
				}
				fh, w, day = f, bufio.NewWriterSize(f, 64*1024), d
			}
			b, _ := json.Marshal(e)
			w.Write(b)
			w.WriteByte('\n')
		}
	}
}

func (s *Server) housekeeping(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	lastClean := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.updateNow:
			s.updateLists(ctx)
		case <-t.C:
			s.loadLeases()
			s.mu.RLock()
			cfg := s.cfg
			s.mu.RUnlock()
			if cfg.Blocking && len(cfg.Lists) > 0 && cfg.UpdateHours > 0 {
				missing := false
				for _, li := range s.filter.Info() {
					if li.Updated.IsZero() {
						missing = true
					}
				}
				if (missing && time.Since(s.listsUpdated) > 10*time.Minute) || time.Since(s.listsUpdated) > time.Duration(cfg.UpdateHours)*time.Hour {
					s.updateLists(ctx)
				}
			}
			if time.Since(lastClean) > time.Hour {
				lastClean = time.Now()
				cleanOld(cfg.QueryLogDir, cfg.QueryLogDays)
			}
		}
	}
}

func (s *Server) updateLists(ctx context.Context) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	s.listsUpdated = time.Now()
	s.filter.Load(ctx, cfg.Lists, filepath.Join(cfg.StateDir, "lists"), true, s.httpClient(), s.log)
}

func cleanOld(dir string, days int) {
	if days <= 0 || dir == "" {
		return
	}
	cut := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		n := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".gz"), ".jsonl")
		if len(n) == 10 && n < cut {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// ---------------------------------------------------------------- listeners

func (s *Server) serveUDP(ctx context.Context, c *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		req := append([]byte{}, buf[:n]...)
		go func() {
			if resp := s.Handle(ctx, req, addr.Addr().Unmap(), "udp"); resp != nil {
				_, _ = c.WriteToUDPAddrPort(resp, addr)
			}
		}()
	}
}

func (s *Server) serveTCP(ctx context.Context, l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
			for i := 0; i < 100; i++ {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := readStream(c)
				if err != nil {
					return
				}
				resp := s.Handle(ctx, req, ap.Addr().Unmap(), "tcp")
				if resp == nil || writeStream(c, resp) != nil {
					return
				}
			}
		}()
	}
}

// Run starts the server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Reload(); err != nil {
		return err
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	var closers []func()
	for _, addr := range cfg.Listen {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			return fmt.Errorf("listen udp %s: %w", addr, err)
		}
		tl, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", addr, err)
		}
		closers = append(closers, func() { uc.Close(); tl.Close() })
		go s.serveUDP(ctx, uc)
		go s.serveTCP(ctx, tl)
	}
	go s.logWriter(ctx)
	go s.housekeeping(ctx)
	if cfg.StatsSocket != "" {
		_ = os.MkdirAll(filepath.Dir(cfg.StatsSocket), 0o750)
		_ = os.Remove(cfg.StatsSocket)
		ul, err := net.Listen("unix", cfg.StatsSocket)
		if err == nil {
			_ = os.Chmod(cfg.StatsSocket, 0o660)
			srv := &http.Server{Handler: s.apiHandler(), ReadHeaderTimeout: 5 * time.Second}
			go srv.Serve(ul)
			closers = append(closers, func() { srv.Close() })
		} else {
			s.log.Warn("stats socket", "err", err)
		}
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	s.log.Info("fr0ntier-dns listening", "addrs", cfg.Listen)
	for {
		select {
		case <-ctx.Done():
			for _, c := range closers {
				c()
			}
			return nil
		case <-hup:
			if err := s.Reload(); err != nil {
				s.log.Error("reload failed", "err", err)
			}
		}
	}
}

func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { j(w, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("top"))
		if n <= 0 {
			n = 10
		}
		rep := s.stats.Report(n)
		s.mu.RLock()
		cache, pool := s.cache, s.pool
		s.mu.RUnlock()
		rep.CacheSize = cache.Len()
		h, m := cache.Hits.Load(), cache.Misses.Load()
		if h+m > 0 {
			rep.CacheHitPct = float64(h) * 100 / float64(h+m)
		}
		rep.ListDomains = s.filter.Size()
		rep.Lists = s.filter.Info()
		rep.LogDropped = s.dropped.Load()
		for _, u := range pool.Ups {
			rep.Upstreams = append(rep.Upstreams, UpStat{u.Spec, u.Queries.Load(), u.Errors.Load(), u.LatencyMs(), u.Healthy()})
		}
		j(w, rep)
	})
	mux.HandleFunc("GET /querylog", func(w http.ResponseWriter, r *http.Request) {
		qv := r.URL.Query()
		limit, _ := strconv.Atoi(qv.Get("limit"))
		if limit <= 0 || limit > 2000 {
			limit = 200
		}
		text, client, status := strings.ToLower(qv.Get("q")), qv.Get("client"), qv.Get("status")
		j(w, s.Recent(limit, func(e LogEntry) bool {
			return (text == "" || strings.Contains(e.Name, text)) && (client == "" || e.Client == client) && (status == "" || e.Status == status)
		}))
	})
	mux.HandleFunc("POST /cache/flush", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		s.cache.Flush()
		s.mu.RUnlock()
		j(w, map[string]string{"status": "flushed"})
	})
	mux.HandleFunc("POST /lists/update", func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.updateNow <- struct{}{}:
		default:
		}
		j(w, map[string]string{"status": "scheduled"})
	})
	mux.HandleFunc("GET /lists", func(w http.ResponseWriter, r *http.Request) { j(w, s.filter.Info()) })
	mux.HandleFunc("GET /check", func(w http.ResponseWriter, r *http.Request) {
		b, reason := s.filter.Check(strings.ToLower(strings.TrimSuffix(r.URL.Query().Get("name"), ".")))
		j(w, map[string]any{"blocked": b, "reason": reason})
	})
	mux.HandleFunc("GET /resolve", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		t := TypeFromString(r.URL.Query().Get("type"))
		if t == 0 {
			t = TypeA
		}
		resp := s.Handle(r.Context(), NewQuery(randID(), name, t, true), netip.MustParseAddr("127.0.0.1"), "api")
		m, err := Parse(resp)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		j(w, map[string]any{"rcode": rcodeNames[m.Rcode()], "answers": m.Answers})
	})
	return mux
}

// Main is the entry point of `fr0ntier dns`.
func Main(ctx context.Context, cfgPath string, log *slog.Logger) error {
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("config %s not found", cfgPath)
	}
	return NewServer(cfgPath, log).Run(ctx)
}
