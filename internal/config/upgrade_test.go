// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"encoding/json"
	"testing"
)

// A configuration written by 1.0.1 (schema 2, no update settings) is upgraded
// to schema 3 with the default updater settings.
func TestUpgradeSchema2AddsUpdateSettings(t *testing.T) {
	c := Default()
	var m map[string]any
	b, _ := json.Marshal(c)
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["meta"].(map[string]any)["schema"] = 2
	delete(m["system"].(map[string]any), "update")
	b, _ = json.Marshal(m)
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Meta.Schema != SchemaVersion || got.System.Update != DefaultUpdateSettings() {
		t.Fatalf("schema %d, update %+v", got.Meta.Schema, got.System.Update)
	}
	if errs := Validate(got); len(errs) > 0 {
		t.Fatal(errs)
	}
	got.System.Update.Channel = "nightly"
	if errs := Validate(got); len(errs) == 0 {
		t.Fatal("invalid channel accepted")
	}
}
