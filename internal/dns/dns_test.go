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

func newTestServer(t *testing.T) *Server {
	dir := t.TempDir()
	up := fakeUpstream(t)
	lists := filepath.Join(dir, "lists")
	os.MkdirAll(lists, 0o755)
	os.WriteFile(filepath.Join(lists, "test.txt"), []byte("# hosts\n0.0.0.0 ads.example\n||doubleclick.example^\nplain.tracker.example\n"), 0o644)
	leases := filepath.Join(dir, "leases")
	os.WriteFile(leases, []byte("1700000000 aa:bb:cc:dd:ee:ff 192.168.10.150 laptop 01:aa\n"), 0o644)
	cfg := ServerConfig{Listen: []string{"127.0.0.1:0"}, Upstreams: []string{"udp://" + up}, Strategy: "failover", CacheSize: 100, MaxTTL: 3600,
		LocalDomain: "lan", Hostname: "vixia", HostIPs: []string{"192.168.10.1"},
		Records:  []Record{{Name: "nas", Type: "A", Value: "192.168.10.5"}, {Name: "*.apps.lan", Type: "A", Value: "192.168.10.6"}, {Name: "www", Type: "CNAME", Value: "nas.lan"}},
		Blocking: true, BlockMode: "null", Lists: []List{{Name: "test", URL: "file:///nonexistent"}}, Deny: []string{"*.evil.example"}, Allow: []string{"ok.ads.example"},
		AllowNets: []string{"127.0.0.0/8"}, LeasesFile: leases, RegisterDHCP: true, RebindProtection: true, StateDir: dir, QueryLogDir: filepath.Join(dir, "log")}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(dir, "dns.json")
	os.WriteFile(p, b, 0o644)
	s := NewServer(p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	s.filter.Load(context.Background(), cfg.Lists, lists, false, nil, s.log)
	return s
}

func ask(t *testing.T, s *Server, name string, qt uint16, client string) *Msg {
	t.Helper()
	resp := s.Handle(context.Background(), NewQuery(1234, name, qt, true), netip.MustParseAddr(client), "udp")
	m, err := Parse(resp)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if m.ID != 1234 {
		t.Fatalf("id mismatch")
	}
	return m
}
