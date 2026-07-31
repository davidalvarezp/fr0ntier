// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session is one conntrack entry.
type Session struct {
	Family  string `json:"family"`
	Proto   string `json:"proto"`
	State   string `json:"state"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SPort   int    `json:"sport"`
	DPort   int    `json:"dport"`
	RSrc    string `json:"reply_src"`
	RDst    string `json:"reply_dst"`
	TxBytes uint64 `json:"tx_bytes"`
	RxBytes uint64 `json:"rx_bytes"`
	TxPkts  uint64 `json:"tx_packets"`
	RxPkts  uint64 `json:"rx_packets"`
	Timeout int    `json:"timeout"`
	Assured bool   `json:"assured"`
	SNAT    bool   `json:"snat"`
	DNAT    bool   `json:"dnat"`
	Mark    string `json:"mark,omitempty"`
}

func (s Session) key() string {
	return s.Proto + "|" + s.Src + "|" + strconv.Itoa(s.SPort) + "|" + s.Dst + "|" + strconv.Itoa(s.DPort)
}

var l4names = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmpv6": true, "sctp": true, "gre": true, "udplite": true, "dccp": true, "unknown": true}

// ParseConntrack parses /proc/net/nf_conntrack or `conntrack -L -o extended` lines.
func ParseConntrack(line string) (Session, bool) {
	var s Session
	f := strings.Fields(line)
	if len(f) < 5 {
		return s, false
	}
	i := 0
	if f[0] == "ipv4" || f[0] == "ipv6" {
		s.Family = f[0]
		i = 2
	}
	if i >= len(f) || !l4names[f[i]] {
		return s, false
	}
	s.Proto = f[i]
	i += 2 // proto name + number
	if i < len(f) {
		s.Timeout, _ = strconv.Atoi(f[i])
		i++
	}
	set := 0
	for ; i < len(f); i++ {
		t := f[i]
		if t == "[ASSURED]" {
			s.Assured = true
			continue
		}
		kv := strings.SplitN(t, "=", 2)
		if len(kv) != 2 {
			if strings.ToUpper(t) == t && !strings.HasPrefix(t, "[") {
				s.State = t
			}
			continue
		}
		k, v := kv[0], kv[1]
		switch k {
		case "src":
			set++
			if set == 1 {
				s.Src = v
			} else {
				s.RSrc = v
			}
		case "dst":
			if set <= 1 {
				s.Dst = v
			} else {
				s.RDst = v
			}
		case "sport":
			if set <= 1 {
				s.SPort, _ = strconv.Atoi(v)
			}
		case "dport":
			if set <= 1 {
				s.DPort, _ = strconv.Atoi(v)
			}
		case "packets":
			n, _ := strconv.ParseUint(v, 10, 64)
			if set <= 1 {
				s.TxPkts = n
			} else {
				s.RxPkts = n
			}
		case "bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			if set <= 1 {
				s.TxBytes = n
			} else {
				s.RxBytes = n
			}
		case "mark":
			if v != "0" {
				s.Mark = v
			}
		}
	}
	if s.Family == "" {
		if a, err := netip.ParseAddr(s.Src); err == nil && a.Is6() {
			s.Family = "ipv6"
		} else {
			s.Family = "ipv4"
		}
	}
	s.SNAT = s.RDst != "" && s.RDst != s.Src
	s.DNAT = s.RSrc != "" && s.RSrc != s.Dst
	return s, s.Src != ""
}
