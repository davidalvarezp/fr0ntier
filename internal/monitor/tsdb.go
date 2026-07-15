// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package monitor implements Vixia's local observability stack: metric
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

	"github.com/davidalvarezp/vixia/internal/sysx"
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
