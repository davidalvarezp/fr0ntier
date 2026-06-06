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

func bootstrapResolve(ctx context.Context, host string, servers []string) (string, error) {
	if len(servers) == 0 {
		servers = []string{"9.9.9.9", "1.1.1.1"}
	}
	for _, s := range servers {
		q := NewQuery(randID(), host, TypeA, false)
		resp, err := exchangeUDP(ctx, net.JoinHostPort(s, "53"), q)
		if err != nil {
			continue
		}
		m, err := Parse(resp)
		if err != nil {
			continue
		}
		for _, a := range m.Answers {
			if a.Type == TypeA && a.Data != "" {
				return a.Data, nil
			}
		}
	}
	return "", fmt.Errorf("bootstrap: cannot resolve %s", host)
}

func exchangeUDP(ctx context.Context, addr string, q []byte) ([]byte, error) {
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(2 * time.Second)
	}
	_ = c.SetDeadline(dl)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	id := binary.BigEndian.Uint16(q)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && binary.BigEndian.Uint16(buf) == id {
			return append([]byte{}, buf[:n]...), nil
		}
	}
}

func writeStream(c net.Conn, q []byte) error {
	b := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(b, uint16(len(q)))
	copy(b[2:], q)
	_, err := c.Write(b)
	return err
}

func readStream(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func (u *Upstream) dialStream(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if u.kind == "tls" {
		return (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: u.sni, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", u.addr)
	}
	return d.DialContext(ctx, "tcp", u.addr)
}
