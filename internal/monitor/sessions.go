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
