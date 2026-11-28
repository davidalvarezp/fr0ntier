// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package analyze

import (
	"testing"

	"github.com/davidalvarezp/fr0ntier/internal/config"
)

func router(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Init(config.InitOptions{Preset: "router", NICs: []config.NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLookupLANToInternet(t *testing.T) {
	c := router(t)
	r, err := Lookup(c, Query{SrcIP: "192.168.10.50", DstIP: "1.1.1.1", Proto: "tcp", DstPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if r.InIntf != "port2" || r.Action != "accept" || r.Policy == nil || r.Policy.ID != 1 {
		t.Fatalf("unexpected result: %+v", r)
	}
}

func TestLookupImplicitDeny(t *testing.T) {
	c := router(t)
	r, err := Lookup(c, Query{SrcIP: "8.8.8.8", DstIP: "192.168.10.50", Proto: "tcp", DstPort: 22, InIntf: "port1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Action == "accept" {
		t.Fatalf("WAN to LAN must not be accepted: %+v", r)
	}
}

func TestAnalyzeShadowed(t *testing.T) {
	c := router(t)
	p := c.Policies[0]
	p.ID, p.Name, p.Service = 2, "LAN-web", []string{"HTTPS"}
	c.Policies = append(c.Policies, p)
	found := false
	for _, f := range Analyze(c, nil) {
		if f.Policy == 2 && (f.Code == "shadowed" || f.Code == "redundant") && f.Related == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy 2 should be reported as shadowed by policy 1: %+v", Analyze(c, nil))
	}
}
