// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package analyze contains the policy lookup simulator and the rule-base
// analyzer (shadowed, redundant, overly permissive and unused rules/objects).
package analyze

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
)

// ---------------------------------------------------------------- lookup

type Query struct {
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip"`
	Proto   string    `json:"proto"` // tcp udp icmp icmpv6 or number
	DstPort int       `json:"dst_port"`
	InIntf  string    `json:"in_intf"`
	Time    time.Time `json:"time"`
}

type Step struct {
	PolicyID int    `json:"policy_id"`
	Name     string `json:"name"`
	Match    bool   `json:"match"`
	Reason   string `json:"reason"`
}
