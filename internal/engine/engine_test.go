// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package engine

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/sysx"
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
