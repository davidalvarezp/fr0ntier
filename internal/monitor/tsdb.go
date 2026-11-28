// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package monitor implements fr0ntier's local observability stack: metric
// collectors, an embedded multi-resolution time-series store, firewall and
// flow logging, alerting and exporters to external systems.
package monitor

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// Labels are metric dimensions.
type Labels map[string]string

func (l Labels) String() string {
	if len(l) == 0 {
		return ""
	}
	var k []string
	for x := range l {
		k = append(k, x)
	}
	sort.Strings(k)
	var p []string
	for _, x := range k {
		p = append(p, x+"="+l[x])
	}
	return strings.Join(p, ",")
}

// SeriesKey identifies a series: name{k=v,...}
func SeriesKey(name string, l Labels) string {
	if len(l) == 0 {
		return name
	}
	return name + "{" + l.String() + "}"
}

// ParseLabels parses "k=v,k2=v2".
func ParseLabels(s string) Labels {
	l := Labels{}
	for _, p := range strings.Split(s, ",") {
		if kv := strings.SplitN(strings.TrimSpace(p), "=", 2); len(kv) == 2 {
			l[kv[0]] = kv[1]
		}
	}
	return l
}

// tier is a fixed-resolution ring buffer. Gaps are stored as NaN.
type tier struct {
	Res  int64 // seconds per point
	Size int
	Last int64 // last slot written
	vals []float32
	acc  float64
	cnt  int
}

func newTier(res int64, size int) *tier {
	t := &tier{Res: res, Size: size, vals: make([]float32, size)}
	for i := range t.vals {
		t.vals[i] = float32(math.NaN())
	}
	return t
}

func (t *tier) add(ts int64, v float64) {
	slot := ts / t.Res
	switch {
	case slot == t.Last:
		t.acc += v
		t.cnt++
	case slot > t.Last:
		gap := slot - t.Last
		if t.Last > 0 && gap > 1 {
			n := gap - 1
			if n > int64(t.Size) {
				n = int64(t.Size)
			}
			for i := int64(1); i <= n; i++ {
				t.vals[(t.Last+i)%int64(t.Size)] = float32(math.NaN())
			}
		}
		t.Last, t.acc, t.cnt = slot, v, 1
	default:
		return // out of order, ignore
	}
	t.vals[slot%int64(t.Size)] = float32(t.acc / float64(t.cnt))
}

func (t *tier) span() int64 { return t.Res * int64(t.Size) }

type Point struct {
	T int64    `json:"t"`
	V *float64 `json:"v"`
}

func (t *tier) query(from, to int64) []Point {
	out := []Point{}
	first := t.Last - int64(t.Size) + 1
	for slot := from / t.Res; slot <= to/t.Res; slot++ {
		p := Point{T: slot * t.Res}
		if slot >= first && slot <= t.Last {
			v := float64(t.vals[slot%int64(t.Size)])
			if !math.IsNaN(v) {
				p.V = &v
			}
		}
		out = append(out, p)
	}
	return out
}

type Series struct {
	Name   string `json:"name"`
	Labels Labels `json:"labels"`
	tiers  []*tier
	lastV  float64
	lastT  int64
	dirty  bool
}

// Retention defines the tiers.
type Retention struct {
	RawRes      int64
	RawHours    int
	MinuteDays  int
	FiveMinDays int
	HourDays    int
}

func (r Retention) tiers() []*tier {
	if r.RawRes <= 0 {
		r.RawRes = 10
	}
	return []*tier{
		newTier(r.RawRes, int(int64(r.RawHours)*3600/r.RawRes)),
		newTier(60, r.MinuteDays*1440),
		newTier(300, r.FiveMinDays*288),
		newTier(3600, r.HourDays*24),
	}
}

type DB struct {
	mu     sync.RWMutex
	dir    string
	ret    Retention
	series map[string]*Series
}

func OpenDB(dir string, ret Retention) *DB {
	db := &DB{dir: dir, ret: ret, series: map[string]*Series{}}
	_ = os.MkdirAll(dir, 0o750)
	db.load()
	return db
}

func (db *DB) Add(name string, l Labels, ts time.Time, v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	k := SeriesKey(name, l)
	db.mu.Lock()
	s, ok := db.series[k]
	if !ok {
		cp := Labels{}
		for a, b := range l {
			cp[a] = b
		}
		s = &Series{Name: name, Labels: cp, tiers: db.ret.tiers()}
		db.series[k] = s
	}
	t := ts.Unix()
	for _, tr := range s.tiers {
		tr.add(t, v)
	}
	s.lastV, s.lastT, s.dirty = v, t, true
	db.mu.Unlock()
}

// SeriesInfo describes a stored series.
type SeriesInfo struct {
	Key    string  `json:"key"`
	Name   string  `json:"name"`
	Labels Labels  `json:"labels"`
	Last   float64 `json:"last"`
	LastT  int64   `json:"last_t"`
}

// List returns series whose name has the given prefix.
func (db *DB) List(prefix string) []SeriesInfo {
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := []SeriesInfo{}
	for k, s := range db.series {
		if strings.HasPrefix(s.Name, prefix) {
			out = append(out, SeriesInfo{k, s.Name, s.Labels, s.lastV, s.lastT})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Query returns points between from and to using the finest tier that both
// covers the range and keeps the result under maxPoints.
func (db *DB) Query(key string, from, to time.Time, maxPoints int) (int64, []Point) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	s, ok := db.series[key]
	if !ok {
		return 0, nil
	}
	if maxPoints <= 0 {
		maxPoints = 600
	}
	now := time.Now().Unix()
	f, t := from.Unix(), to.Unix()
	for i, tr := range s.tiers {
		last := i == len(s.tiers)-1
		if (now-f <= tr.span() && (t-f)/tr.Res <= int64(maxPoints)) || last {
			return tr.Res, tr.query(f, t)
		}
	}
	return 0, nil
}

// Matching returns series keys for a name and label filter (subset match).
func (db *DB) Matching(name string, filter Labels) []string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := []string{}
	for k, s := range db.series {
		if s.Name != name {
			continue
		}
		ok := true
		for a, b := range filter {
			if s.Labels[a] != b {
				ok = false
			}
		}
		if ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Prune removes series not updated for a long time (e.g. deleted interfaces).
func (db *DB) Prune(maxAge time.Duration) {
	cut := time.Now().Add(-maxAge).Unix()
	db.mu.Lock()
	defer db.mu.Unlock()
	for k, s := range db.series {
		if s.lastT < cut {
			delete(db.series, k)
			_ = os.Remove(db.file(k))
		}
	}
}

func (db *DB) file(key string) string {
	h := sha1.Sum([]byte(key))
	return filepath.Join(db.dir, hex.EncodeToString(h[:8])+".vts")
}

type fileHeader struct {
	Name   string     `json:"name"`
	Labels Labels     `json:"labels"`
	Tiers  [][3]int64 `json:"tiers"` // res,size,last
	LastV  float64    `json:"last_v"`
	LastT  int64      `json:"last_t"`
}

// Save persists dirty series (atomic per file).
func (db *DB) Save() error {
	db.mu.Lock()
	type job struct {
		path string
		data []byte
	}
	var jobs []job
	for k, s := range db.series {
		if !s.dirty {
			continue
		}
		s.dirty = false
		h := fileHeader{Name: s.Name, Labels: s.Labels, LastV: s.lastV, LastT: s.lastT}
		for _, t := range s.tiers {
			h.Tiers = append(h.Tiers, [3]int64{t.Res, int64(t.Size), t.Last})
		}
		hb, _ := json.Marshal(h)
		var buf bytes.Buffer
		buf.WriteString("VXTS1")
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(hb)))
		buf.Write(hb)
		for _, t := range s.tiers {
			_ = binary.Write(&buf, binary.LittleEndian, t.vals)
		}
		jobs = append(jobs, job{db.file(k), buf.Bytes()})
	}
	db.mu.Unlock()
	for _, j := range jobs {
		if err := sysx.WriteAtomic(j.path, j.data, 0o640); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) load() {
	ents, _ := os.ReadDir(db.dir)
	want := db.ret.tiers()
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".vts") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(db.dir, e.Name()))
		if err != nil || len(b) < 9 || string(b[:5]) != "VXTS1" {
			continue
		}
		r := bytes.NewReader(b[5:])
		var hl uint32
		if binary.Read(r, binary.LittleEndian, &hl) != nil {
			continue
		}
		hb := make([]byte, hl)
		if _, err := io.ReadFull(r, hb); err != nil {
			continue
		}
		var h fileHeader
		if json.Unmarshal(hb, &h) != nil || len(h.Tiers) != len(want) {
			continue
		}
		s := &Series{Name: h.Name, Labels: h.Labels, lastV: h.LastV, lastT: h.LastT}
		ok := true
		for i, th := range h.Tiers {
			vals := make([]float32, th[1])
			if binary.Read(r, binary.LittleEndian, vals) != nil {
				ok = false
				break
			}
			t := want[i]
			nt := newTier(t.Res, t.Size)
			if th[0] == t.Res && int(th[1]) == t.Size {
				nt.vals, nt.Last = vals, th[2]
			} else if th[0] == t.Res { // retention changed: copy what fits
				nt.Last = th[2]
				for slot := th[2] - th[1] + 1; slot <= th[2]; slot++ {
					if slot > th[2]-int64(t.Size) {
						nt.vals[slot%int64(t.Size)] = vals[slot%th[1]]
					}
				}
			}
			s.tiers = append(s.tiers, nt)
		}
		if ok {
			db.series[SeriesKey(s.Name, s.Labels)] = s
		}
	}
}

// DiskUsage returns the bytes used by the store.
func (db *DB) DiskUsage() int64 {
	var n int64
	ents, _ := os.ReadDir(db.dir)
	for _, e := range ents {
		if i, err := e.Info(); err == nil {
			n += i.Size()
		}
	}
	return n
}

func (db *DB) Count() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return len(db.series)
}
