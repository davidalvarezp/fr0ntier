// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package engine

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

func setup(t *testing.T) (*Engine, *sysx.Dry) {
	t.Helper()
	p := paths.New(t.TempDir())
	c, _ := config.Init(config.InitOptions{Preset: "router", NICs: []config.NIC{{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:00:00:02"}}})
	if err := config.Initialise(p, c, "test"); err != nil {
		t.Fatal(err)
	}
	st, err := config.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	dry := &sysx.Dry{}
	e := New(st, p, dry, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.ConfirmUnit = 200 * time.Millisecond
	if err := e.Boot(); err != nil {
		t.Fatal(err)
	}
	return e, dry
}

func addAddress(t *testing.T, e *Engine, name string) {
	if _, errs, err := e.Store.Mutate("admin", config.Op{Kind: "create", Path: "addresses", Item: map[string]any{"name": name, "type": "subnet", "value": "192.168.10.9"}}); err != nil || len(errs) > 0 {
		t.Fatal(err, errs)
	}
}

func TestCommitAppliesOnlyChangedGroups(t *testing.T) {
	e, dry := setup(t)
	if _, err := os.Stat(e.P.Real("/etc/fr0ntier/nftables.nft")); err != nil {
		t.Fatal("boot did not render nftables")
	}
	dry.Cmd = nil
	// change DNS only -> no nft reload, dns reload
	if _, errs, err := e.Store.Mutate("admin", config.Op{Kind: "update", Path: "dns", Item: map[string]any{"cache_size": 1234}}); err != nil || len(errs) > 0 {
		t.Fatal(err, errs)
	}
	pv, _ := e.Preview()
	if !pv.Valid || len(pv.Files) != 1 || pv.Files[0].Path != "/etc/fr0ntier/dns.json" {
		t.Fatalf("preview files: %+v", pv.Files)
	}
	if _, err := e.Commit(CommitOptions{User: "admin", Comment: "dns"}); err != nil {
		t.Fatal(err)
	}
	cmds := strings.Join(dry.Cmd, "\n")
	if strings.Contains(cmds, "nft -f /etc/fr0ntier/nftables.nft") || !strings.Contains(cmds, "reload-or-restart fr0ntier-dns.service") {
		t.Fatalf("unexpected commands:\n%s", cmds)
	}
}

func TestCommitConfirmedAutoRollback(t *testing.T) {
	e, _ := setup(t)
	before := e.Store.Running()
	addAddress(t, e, "rollme")
	res, err := e.Commit(CommitOptions{User: "admin", ConfirmMin: 1})
	if err != nil || res.Pending == nil {
		t.Fatalf("commit: %v", err)
	}
	if _, err := e.Commit(CommitOptions{User: "admin"}); err != ErrPending {
		t.Fatalf("second commit should be refused while pending, got %v", err)
	}
	time.Sleep(600 * time.Millisecond)
	if e.Pending() != nil {
		t.Fatal("still pending after deadline")
	}
	if config.Hash(e.Store.Running()) != config.Hash(before) {
		t.Fatal("running config was not rolled back")
	}
	vs := e.Store.Versions()
	if vs[0].Kind != "auto-rollback" || vs[1].Status != "rolled-back" {
		t.Fatalf("versions: %+v", vs[:2])
	}
	// the candidate keeps the failed change so the admin can fix it
	if len(e.Store.Candidate().Addresses) != 1 {
		t.Fatal("candidate lost after auto-rollback")
	}
}

func TestCommitConfirmedConfirm(t *testing.T) {
	e, _ := setup(t)
	addAddress(t, e, "keep")
	if _, err := e.Commit(CommitOptions{User: "admin", ConfirmMin: 2}); err != nil {
		t.Fatal(err)
	}
	if err := e.Confirm("admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if len(e.Store.Running().Addresses) != 1 {
		t.Fatal("confirmed commit was rolled back")
	}
}

func TestPendingSurvivesRestart(t *testing.T) {
	e, _ := setup(t)
	addAddress(t, e, "x")
	if _, err := e.Commit(CommitOptions{User: "admin", ConfirmMin: 1}); err != nil {
		t.Fatal(err)
	}
	e.timer.Stop() // simulate a crash before the deadline
	time.Sleep(300 * time.Millisecond)
	st, _ := config.Open(e.P)
	e2 := New(st, e.P, &sysx.Dry{}, e.Log)
	if err := e2.Boot(); err != nil {
		t.Fatal(err)
	}
	if len(e2.Store.Running().Addresses) != 0 {
		t.Fatal("expired pending commit not rolled back at boot")
	}
}

func TestManualRollback(t *testing.T) {
	e, _ := setup(t)
	addAddress(t, e, "a1")
	if _, err := e.Commit(CommitOptions{User: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Rollback("admin", 1); err != nil {
		t.Fatal(err)
	}
	if len(e.Store.Running().Addresses) != 0 || len(e.Store.Candidate().Addresses) != 0 {
		t.Fatal("rollback to v1 failed")
	}
}
