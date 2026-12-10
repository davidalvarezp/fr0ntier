// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"encoding/json"
	"fmt"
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

// A new installation only trusts private networks (plus explicit sources)
// for administration, and images can keep the WAN closed.
func TestInitTrustsPrivateNetworksOnly(t *testing.T) {
	nics := []NIC{{Name: "port1", MAC: "02:00:00:00:00:01"}, {Name: "port2", MAC: "02:00:00:00:00:02"}}
	c, err := Init(InitOptions{Preset: "router", NICs: nics, MgmtIf: "port1", Trusted: []string{"203.0.113.7/32", "", "10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	want := append(PrivateNetworks(), "203.0.113.7/32")
	if fmt.Sprint(c.System.Admin.TrustedHosts) != fmt.Sprint(want) {
		t.Fatalf("trusted hosts %v", c.System.Admin.TrustedHosts)
	}
	if errs := Validate(c); len(errs) > 0 {
		t.Fatal(errs)
	}
	if fmt.Sprint(c.Interfaces[0].AllowAccess) != "[https ssh ping]" {
		t.Fatalf("script install keeps WAN admin (the installer may run through it): %v", c.Interfaces[0].AllowAccess)
	}
	c, _ = Init(InitOptions{Preset: "router", NICs: nics, MgmtIf: "port1", NoWANAdmin: true})
	if fmt.Sprint(c.Interfaces[0].AllowAccess) != "[ping]" || c.Interfaces[1].Role != "lan" {
		t.Fatalf("image WAN access %v", c.Interfaces[0].AllowAccess)
	}
}
