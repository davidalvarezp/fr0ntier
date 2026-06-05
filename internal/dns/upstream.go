// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Upstream is a resolver we forward to.
type Upstream struct {
	Spec    string
	kind    string // udp tcp tls https
	addr    string // host:port
	sni     string
	url     string
	client  *http.Client
	mu      sync.Mutex
	idle    []net.Conn
	Queries atomic.Uint64
	Errors  atomic.Uint64
	latency atomic.Int64 // EWMA microseconds
	downTil atomic.Int64 // unix nano
}

func randID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}
