// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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
