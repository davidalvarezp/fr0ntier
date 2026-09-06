// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/cli"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/dns"
	"github.com/davidalvarezp/vixia/internal/monitor"
	"github.com/davidalvarezp/vixia/internal/ws"
)

const dnsSock = "/run/vixia-dns/dns.sock"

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
		if n := x.Labels["iface"]; n != "" && strings.HasPrefix(x.Name, "vixia_iface_") {
			if m[n] == nil {
				m[n] = map[string]float64{}
			}
			m[n][x.Name] = x.Value
		}
	}
	out := []ifaceStat{}
	for _, ii := range s.Store.Running().AllInterfaces() {
		v := m[ii.Name]
		out = append(out, ifaceStat{IfaceInfo: ii, Up: v["vixia_iface_up"] == 1, Speed: v["vixia_iface_speed_mbps"],
			RxBps: v["vixia_iface_rx_bps"], TxBps: v["vixia_iface_tx_bps"], RxPps: v["vixia_iface_rx_pps"], TxPps: v["vixia_iface_tx_pps"],
			Err: v["vixia_iface_rx_errors_per_second"] + v["vixia_iface_tx_errors_per_second"], Drop: v["vixia_iface_rx_drops_per_second"] + v["vixia_iface_tx_drops_per_second"],
			RxTot: v["vixia_iface_rx_bytes_total"], TxTot: v["vixia_iface_tx_bytes_total"]})
	}
	return out
}
