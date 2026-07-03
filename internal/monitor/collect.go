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
