// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeUpstream answers every A query with 93.184.216.34, and "rebind.test" with 192.168.1.1.
func fakeUpstream(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := Parse(buf[:n])
			if err != nil {
				continue
			}
			ip := "93.184.216.34"
			if q.QName == "rebind.test" {
				ip = "192.168.1.1"
			}
			var ans []Answer
			if q.QName == "cloak.example" {
				ans = append(ans, Answer{Name: q.QName, Type: TypeCNAME, TTL: 60, Data: "tracker.ads.example"})
			}
			if q.QType == TypeA {
				ans = append(ans, Answer{Name: q.QName, Type: TypeA, TTL: 120, Data: ip})
			}
			r := Reply(q, RcodeSuccess, ans, nil)
			c.WriteTo(r, a)
		}
	}()
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}
