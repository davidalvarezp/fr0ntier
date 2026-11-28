// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package dns

import (
	"container/list"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type cacheEntry struct {
	key     string
	raw     []byte
	stored  time.Time
	expires time.Time
}

// Cache is a size-bounded LRU of complete DNS responses.
type Cache struct {
	mu     sync.Mutex
	max    int
	minTTL uint32
	maxTTL uint32
	ll     *list.List
	m      map[string]*list.Element
	Hits   atomic.Uint64
	Misses atomic.Uint64
}

func NewCache(size, minTTL, maxTTL int) *Cache {
	if maxTTL <= 0 {
		maxTTL = 86400
	}
	return &Cache{max: size, minTTL: uint32(minTTL), maxTTL: uint32(maxTTL), ll: list.New(), m: map[string]*list.Element{}}
}

func cacheKey(m *Msg) string {
	k := m.QName + "/" + TypeString(m.QType)
	if m.DO {
		k += "/do"
	}
	return k
}

// Get returns a response adjusted for age with the query ID, or nil.
func (c *Cache) Get(q *Msg) []byte {
	if c.max <= 0 {
		return nil
	}
	k := cacheKey(q)
	c.mu.Lock()
	el, ok := c.m[k]
	if !ok {
		c.mu.Unlock()
		c.Misses.Add(1)
		return nil
	}
	e := el.Value.(*cacheEntry)
	now := time.Now()
	if now.After(e.expires) {
		c.ll.Remove(el)
		delete(c.m, k)
		c.mu.Unlock()
		c.Misses.Add(1)
		return nil
	}
	c.ll.MoveToFront(el)
	raw := append([]byte{}, e.raw...)
	age := uint32(now.Sub(e.stored).Seconds())
	c.mu.Unlock()
	m, err := Parse(raw)
	if err != nil {
		return nil
	}
	m.AdjustTTLs(age)
	m.SetID(q.ID)
	c.Hits.Add(1)
	return m.Raw
}

// Put stores a response if cacheable.
func (c *Cache) Put(q *Msg, resp *Msg) {
	if c.max <= 0 || resp.Truncated() {
		return
	}
	rc := resp.Rcode()
	if rc != RcodeSuccess && rc != RcodeNXDomain {
		return
	}
	ttl := resp.MinTTL
	if resp.AN == 0 { // negative answer
		if ttl == 0 || ttl > 300 {
			ttl = 60
		}
	}
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl == 0 {
		return
	}
	if c.minTTL > 0 && resp.MinTTL < c.minTTL {
		resp.SetTTLs(ttl)
	}
	k := cacheKey(q)
	now := time.Now()
	e := &cacheEntry{key: k, raw: append([]byte{}, resp.Raw...), stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[k]; ok {
		el.Value = e
		c.ll.MoveToFront(el)
		return
	}
	c.m[k] = c.ll.PushFront(e)
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*cacheEntry).key)
	}
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *Cache) Flush() {
	c.mu.Lock()
	c.ll.Init()
	c.m = map[string]*list.Element{}
	c.mu.Unlock()
}

// ---------------------------------------------------------------- statistics

const topCap = 20000

type bucket struct {
	hour     int64
	queries  uint64
	blocked  uint64
	cached   uint64
	domains  map[string]uint64
	bdomains map[string]uint64
	clients  map[string]uint64
	types    map[string]uint64
}

func newBucket(h int64) *bucket {
	return &bucket{hour: h, domains: map[string]uint64{}, bdomains: map[string]uint64{}, clients: map[string]uint64{}, types: map[string]uint64{}}
}

func inc(m map[string]uint64, k string) {
	if _, ok := m[k]; ok || len(m) < topCap {
		m[k]++
	}
}

// Stats keeps totals and 24 hourly buckets for top-N reports.
type Stats struct {
	mu      sync.Mutex
	start   time.Time
	buckets [24]*bucket
	Total   atomic.Uint64
	Blocked atomic.Uint64
	Cached  atomic.Uint64
	Local   atomic.Uint64
	Forward atomic.Uint64
	Failed  atomic.Uint64
	Refused atomic.Uint64
	qps     atomic.Uint64 // queries in current second window
	lastQPS atomic.Uint64
}

func NewStats() *Stats {
	s := &Stats{start: time.Now()}
	go func() {
		t := time.NewTicker(10 * time.Second)
		for range t.C {
			s.lastQPS.Store(s.qps.Swap(0) / 10)
		}
	}()
	return s
}

func (s *Stats) Record(name, qtype, client, status string) {
	s.Total.Add(1)
	s.qps.Add(1)
	h := time.Now().Unix() / 3600
	s.mu.Lock()
	b := s.buckets[h%24]
	if b == nil || b.hour != h {
		b = newBucket(h)
		s.buckets[h%24] = b
	}
	b.queries++
	inc(b.types, qtype)
	inc(b.clients, client)
	switch status {
	case "blocked":
		b.blocked++
		inc(b.bdomains, name)
	case "cached":
		b.cached++
		inc(b.domains, name)
	default:
		inc(b.domains, name)
	}
	s.mu.Unlock()
}

type Count struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

type HourPoint struct {
	Time    int64  `json:"time"`
	Queries uint64 `json:"queries"`
	Blocked uint64 `json:"blocked"`
	Cached  uint64 `json:"cached"`
}

type Report struct {
	Since       time.Time   `json:"since"`
	Total       uint64      `json:"total"`
	Blocked     uint64      `json:"blocked"`
	Cached      uint64      `json:"cached"`
	Local       uint64      `json:"local"`
	Forwarded   uint64      `json:"forwarded"`
	Failed      uint64      `json:"failed"`
	Refused     uint64      `json:"refused"`
	QPS         uint64      `json:"qps"`
	Queries24h  uint64      `json:"queries_24h"`
	Blocked24h  uint64      `json:"blocked_24h"`
	BlockedPct  float64     `json:"blocked_percent_24h"`
	TopDomains  []Count     `json:"top_domains"`
	TopBlocked  []Count     `json:"top_blocked"`
	TopClients  []Count     `json:"top_clients"`
	Types       []Count     `json:"types"`
	Hours       []HourPoint `json:"hours"`
	CacheSize   int         `json:"cache_size"`
	CacheHitPct float64     `json:"cache_hit_percent"`
	ListDomains int         `json:"blocklist_domains"`
	Lists       []ListInfo  `json:"lists"`
	Upstreams   []UpStat    `json:"upstreams"`
	LogDropped  uint64      `json:"log_dropped"`
}

type UpStat struct {
	Spec      string  `json:"spec"`
	Queries   uint64  `json:"queries"`
	Errors    uint64  `json:"errors"`
	LatencyMs float64 `json:"latency_ms"`
	Healthy   bool    `json:"healthy"`
}

func top(m map[string]uint64, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Stats) Report(n int) Report {
	r := Report{Since: s.start, Total: s.Total.Load(), Blocked: s.Blocked.Load(), Cached: s.Cached.Load(), Local: s.Local.Load(),
		Forwarded: s.Forward.Load(), Failed: s.Failed.Load(), Refused: s.Refused.Load(), QPS: s.lastQPS.Load()}
	d, bd, cl, ty := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	now := time.Now().Unix() / 3600
	s.mu.Lock()
	for i := int64(23); i >= 0; i-- {
		h := now - i
		b := s.buckets[h%24]
		p := HourPoint{Time: h * 3600}
		if b != nil && b.hour == h {
			p.Queries, p.Blocked, p.Cached = b.queries, b.blocked, b.cached
			r.Queries24h += b.queries
			r.Blocked24h += b.blocked
			for k, v := range b.domains {
				d[k] += v
			}
			for k, v := range b.bdomains {
				bd[k] += v
			}
			for k, v := range b.clients {
				cl[k] += v
			}
			for k, v := range b.types {
				ty[k] += v
			}
		}
		r.Hours = append(r.Hours, p)
	}
	s.mu.Unlock()
	if r.Queries24h > 0 {
		r.BlockedPct = float64(r.Blocked24h) * 100 / float64(r.Queries24h)
	}
	r.TopDomains, r.TopBlocked, r.TopClients, r.Types = top(d, n), top(bd, n), top(cl, n), top(ty, 12)
	return r
}
