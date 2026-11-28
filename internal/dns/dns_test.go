// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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
		LocalDomain: "lan", Hostname: "fr0ntier", HostIPs: []string{"192.168.10.1"},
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

func first(m *Msg) string {
	for _, a := range m.Answers {
		if a.Type == TypeA || a.Type == TypeAAAA {
			return a.Data
		}
	}
	return ""
}

func TestServer(t *testing.T) {
	s := newTestServer(t)
	cases := []struct {
		name  string
		qt    uint16
		want  string
		rcode int
	}{
		{"nas.lan", TypeA, "192.168.10.5", 0},
		{"nas", TypeA, "", RcodeNXDomain}, // single label
		{"x.apps.lan", TypeA, "192.168.10.6", 0},
		{"www.lan", TypeA, "192.168.10.5", 0},
		{"fr0ntier.lan", TypeA, "192.168.10.1", 0},
		{"laptop.lan", TypeA, "192.168.10.150", 0},
		{"missing.lan", TypeA, "", RcodeNXDomain},
		{"example.com", TypeA, "93.184.216.34", 0},
		{"ads.example", TypeA, "0.0.0.0", 0},
		{"sub.ads.example", TypeA, "0.0.0.0", 0},
		{"ok.ads.example", TypeA, "93.184.216.34", 0},
		{"doubleclick.example", TypeA, "0.0.0.0", 0},
		{"a.evil.example", TypeA, "0.0.0.0", 0},
		{"rebind.test", TypeA, "", RcodeNXDomain},
		{"cloak.example", TypeA, "0.0.0.0", 0},
		{"5.10.168.192.in-addr.arpa", TypePTR, "", 0},
		{"9.9.168.192.in-addr.arpa", TypePTR, "", RcodeNXDomain},
	}
	for _, c := range cases {
		m := ask(t, s, c.name, c.qt, "127.0.0.1")
		if m.Rcode() != c.rcode || first(m) != c.want {
			t.Errorf("%s: rcode=%d answer=%q want rcode=%d %q", c.name, m.Rcode(), first(m), c.rcode, c.want)
		}
	}
	ptr := ask(t, s, "5.10.168.192.in-addr.arpa", TypePTR, "127.0.0.1")
	if len(ptr.Answers) != 1 || ptr.Answers[0].Data != "nas.lan" {
		t.Errorf("ptr: %+v", ptr.Answers)
	}
	// cache
	ask(t, s, "cached.example", TypeA, "127.0.0.1")
	ask(t, s, "cached.example", TypeA, "127.0.0.1")
	if s.stats.Cached.Load() < 1 {
		t.Errorf("expected cache hit")
	}
	// ACL
	if m := ask(t, s, "example.com", TypeA, "10.1.1.1"); m.Rcode() != RcodeRefused {
		t.Errorf("acl not enforced")
	}
	r := s.stats.Report(5)
	if r.Total == 0 || len(r.TopBlocked) == 0 {
		t.Errorf("stats empty: %+v", r)
	}
	if !strings.Contains(r.TopBlocked[0].Key, "example") {
		t.Errorf("top blocked %+v", r.TopBlocked)
	}
}

func TestParseList(t *testing.T) {
	in := "127.0.0.1 localhost\n0.0.0.0 a.com # c\n||b.com^\n||c.com^$third-party\nd.com\n*.e.com\n! comment\n@@||f.com^\n"
	var got []string
	ParseList(strings.NewReader(in), func(d string) { got = append(got, d) })
	if strings.Join(got, ",") != "a.com,b.com,d.com,e.com" {
		t.Fatalf("got %v", got)
	}
}

func TestReverse(t *testing.T) {
	if ReverseName(netip.MustParseAddr("192.168.1.2")) != "2.1.168.192.in-addr.arpa" {
		t.Fatal("v4 reverse")
	}
	if !isPrivateReverse("1.0.168.192.in-addr.arpa") || isPrivateReverse("8.8.8.8.in-addr.arpa") {
		t.Fatal("private reverse")
	}
}
