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
