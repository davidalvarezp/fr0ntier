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

// NewUpstream parses an upstream specification:
//
//	9.9.9.9 | udp://9.9.9.9:53 | tcp://1.1.1.1 | tls://9.9.9.9#dns.quad9.net | https://dns.quad9.net/dns-query
func NewUpstream(spec string, bootstrap []string) (*Upstream, error) {
	u := &Upstream{Spec: spec}
	hostPort := func(s, port string) string {
		if _, _, err := net.SplitHostPort(s); err == nil {
			return s
		}
		return net.JoinHostPort(strings.Trim(s, "[]"), port)
	}
	switch {
	case strings.HasPrefix(spec, "https://"):
		pu, err := url.Parse(spec)
		if err != nil {
			return nil, err
		}
		u.kind, u.url = "https", spec
		host := pu.Hostname()
		port := pu.Port()
		if port == "" {
			port = "443"
		}
		var fixed string
		if _, err := netip.ParseAddr(host); err == nil {
			fixed = net.JoinHostPort(host, port)
		}
		var once sync.Mutex
		var cached string
		dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
			TLSClientConfig:     &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if fixed != "" {
					return dialer.DialContext(ctx, network, fixed)
				}
				once.Lock()
				addr := cached
				once.Unlock()
				if addr == "" {
					ip, err := bootstrapResolve(ctx, host, bootstrap)
					if err != nil {
						return nil, err
					}
					addr = net.JoinHostPort(ip, port)
					once.Lock()
					cached = addr
					once.Unlock()
				}
				c, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					once.Lock()
					cached = ""
					once.Unlock()
				}
				return c, err
			},
		}
		u.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	case strings.HasPrefix(spec, "tls://"):
		rest := spec[6:]
		parts := strings.SplitN(rest, "#", 2)
		u.kind, u.addr = "tls", hostPort(parts[0], "853")
		if len(parts) == 2 {
			u.sni = parts[1]
		} else {
			h, _, _ := net.SplitHostPort(u.addr)
			u.sni = h
		}
	case strings.HasPrefix(spec, "tcp://"):
		u.kind, u.addr = "tcp", hostPort(spec[6:], "53")
	case strings.HasPrefix(spec, "udp://"):
		u.kind, u.addr = "udp", hostPort(spec[6:], "53")
	default:
		u.kind, u.addr = "udp", hostPort(spec, "53")
	}
	return u, nil
}
