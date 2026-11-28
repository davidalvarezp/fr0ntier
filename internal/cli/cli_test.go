// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

func env(t *testing.T) Env {
	t.Helper()
	p := paths.New(t.TempDir())
	c, _ := config.Init(config.InitOptions{Preset: "router", NICs: []config.NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}}})
	if err := config.Initialise(p, c, "test"); err != nil {
		t.Fatal(err)
	}
	st, _ := config.Open(p)
	e := engine.New(st, p, &sysx.Dry{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return Env{Store: st, Engine: e, User: "admin", Role: "superadmin"}
}

func TestConfigEditingFlow(t *testing.T) {
	ev := env(t)
	s := &Session{env: ev}
	var out bytes.Buffer
	for _, l := range []string{
		"config firewall address",
		`edit "web-server"`,
		"set type subnet",
		"set value 192.168.10.20",
		"set description \"internal web\"",
		"next",
		"end",
	} {
		s.Exec(context.Background(), l, &out)
	}
	c := ev.Store.Candidate()
	if len(c.Addresses) != 1 || c.Addresses[0].Name != "web-server" || c.Addresses[0].Value != "192.168.10.20" || c.Addresses[0].Description != "internal web" {
		t.Fatalf("candidate addresses: %+v\noutput:\n%s", c.Addresses, out.String())
	}
	if len(ev.Store.Running().Addresses) != 0 {
		t.Fatal("running config must not change before commit")
	}
	got := RunOnce(context.Background(), ev, "show firewall address")
	if !strings.Contains(got, `edit "web-server"`) || !strings.Contains(got, "192.168.10.20") {
		t.Fatalf("show output:\n%s", got)
	}
}

func TestConfigRejectsInvalid(t *testing.T) {
	ev := env(t)
	s := &Session{env: ev}
	var out bytes.Buffer
	for _, l := range []string{"config firewall address", `edit "bad"`, "set type subnet", "set value 999.1.1.1", "next", "end"} {
		s.Exec(context.Background(), l, &out)
	}
	if len(ev.Store.Candidate().Addresses) != 0 {
		t.Fatalf("invalid object reached the candidate:\n%s", out.String())
	}
}

func TestRunOnceRefusesInteractive(t *testing.T) {
	ev := env(t)
	if !strings.Contains(RunOnce(context.Background(), ev, "config firewall policy"), "interactive") {
		t.Fatal("config must be refused in one-shot mode")
	}
	if !strings.Contains(RunOnce(context.Background(), ev, "diagnose firewall policy-lookup 192.168.10.5 1.1.1.1 tcp 443"), "result: ACCEPT") {
		t.Fatalf("policy lookup output: %s", RunOnce(context.Background(), ev, "diagnose firewall policy-lookup 192.168.10.5 1.1.1.1 tcp 443"))
	}
}
