// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"strings"
	"testing"

	"github.com/davidalvarezp/fr0ntier/internal/paths"
)

func routerCfg(t *testing.T) *Config {
	t.Helper()
	c, err := Init(InitOptions{Preset: "router", NICs: []NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}}})
	if err != nil {
		t.Fatal(err)
	}
	if errs := Validate(c); len(errs) > 0 {
		t.Fatalf("preset invalid: %v", errs)
	}
	return c
}

func TestPresetsValid(t *testing.T) {
	nics := []NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}, {Name: "wifi1", MAC: "dc:a6:32:00:00:03", WiFi: true}}
	for _, p := range []string{"mgmt", "router", "wifi-lan", "wg-wan"} {
		c, err := Init(InitOptions{Preset: p, NICs: nics, MgmtMode: "static", MgmtAddr: "192.168.1.2/24", MgmtGW: "192.168.1.1"})
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if errs := Validate(c); len(errs) > 0 {
			t.Fatalf("%s invalid: %v", p, errs)
		}
	}
}

func TestValidationCatchesErrors(t *testing.T) {
	c := routerCfg(t)
	c.Policies[0].SrcAddr = []string{"does-not-exist"}
	c.DHCP.Servers[0].RangeEnd = "10.0.0.1"
	c.Interfaces[0].MTU = 20
	errs := Validate(c)
	c2 := routerCfg(t)
	c2.Interfaces[1].Addresses = []string{"300.1.1.1/24"}
	errs = append(errs, Validate(c2)...)
	joined := errs.Error()
	for _, want := range []string{"unknown address object", "expected CIDR", "range must be inside", "must be 576-9216"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing error %q in %s", want, joined)
		}
	}
}

func TestApplyOps(t *testing.T) {
	c := routerCfg(t)
	nc, key, err := Apply(c, Op{Kind: "create", Path: "policies", Item: map[string]any{"name": "second", "src_intf": []any{"LAN"}}})
	if err != nil || key != "2" {
		t.Fatalf("create: %v key=%s", err, key)
	}
	if nc.Policies[1].Action != "accept" || nc.Policies[1].Schedule != "always" {
		t.Fatalf("template defaults not applied: %+v", nc.Policies[1])
	}
	nc, _, err = Apply(nc, Op{Kind: "move", Path: "policies", Key: "2", Before: "1"})
	if err != nil || nc.Policies[0].ID != 2 {
		t.Fatalf("move: %v", err)
	}
	nc, _, err = Apply(nc, Op{Kind: "update", Path: "dns", Item: map[string]any{"cache_size": 5}})
	if err != nil || nc.DNS.CacheSize != 5 || len(nc.DNS.Upstreams) == 0 {
		t.Fatalf("object update: %v", err)
	}
	if _, _, err := Apply(nc, Op{Kind: "create", Path: "interfaces", Item: map[string]any{"name": "x", "bogus": 1}}); err == nil {
		t.Fatal("unknown field accepted")
	}
	d := Diff(c, nc)
	if len(d) < 2 {
		t.Fatalf("diff too small: %+v", d)
	}
}

func TestStoreVersionsAndLock(t *testing.T) {
	p := paths.New(t.TempDir())
	c := routerCfg(t)
	if err := Initialise(p, c, "test"); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		_, errs, err := s.Mutate("admin", Op{Kind: "create", Path: "addresses", Item: map[string]any{"name": "h" + string(rune('a'+i)), "type": "subnet", "value": "10.0.0.1"}})
		if err != nil || len(errs) > 0 {
			t.Fatal(err, errs)
		}
		if _, err := s.Promote(s.Candidate(), "admin", "c", "commit", "active", true); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Versions()); n != 10 {
		t.Fatalf("expected 10 versions, got %d", n)
	}
	if err := s.AcquireLock("alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Mutate("bob", Op{Kind: "delete", Path: "addresses", Key: "ha"}); err == nil {
		t.Fatal("lock not enforced")
	}
}

func TestUnifiedDiff(t *testing.T) {
	d := UnifiedDiff("a", "b", "one\ntwo\nthree\n", "one\n2\nthree\nfour\n", 1)
	for _, want := range []string{"-two", "+2", "+four"} {
		if !strings.Contains(d, want) {
			t.Fatalf("diff missing %q:\n%s", want, d)
		}
	}
}
