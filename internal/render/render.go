// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package render turns a Vixia configuration into the native configuration
// files of every Linux subsystem (nftables, systemd-networkd, dnsmasq,
// hostapd, wpa_supplicant, WireGuard, OpenVPN, strongSwan, chrony, sysctl).
//
// Rendering is pure: it produces a Bundle that the engine diffs against the
// files on disk and applies atomically.
package render

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/paths"
)

type File struct {
	Path    string      `json:"path"`
	Content []byte      `json:"-"`
	Mode    os.FileMode `json:"mode"`
	Owner   string      `json:"owner,omitempty"` // "user:group"
	Group   string      `json:"group"`
}

// Unit is a desired systemd unit state.
type Unit struct {
	Name   string `json:"name"`
	Group  string `json:"group"`
	Active bool   `json:"active"`
	Reload bool   `json:"reload"` // prefer reload over restart
}
