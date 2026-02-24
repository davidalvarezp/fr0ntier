// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"strings"
	"testing"

	"github.com/davidalvarezp/vixia/internal/paths"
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
