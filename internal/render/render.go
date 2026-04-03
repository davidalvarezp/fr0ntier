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

type Bundle struct {
	Files   []File    `json:"files"`
	Units   []Unit    `json:"units"`
	Netdevs []string  `json:"netdevs"` // virtual devices managed by networkd
	Notes   []string  `json:"notes"`
	FQDN    []FQDNSet `json:"fqdn_sets"`
}

// FQDNSet is a dynamic nftables set kept up to date by the daemon resolver.
type FQDNSet struct {
	Set      string   `json:"set"`
	Family   int      `json:"family"`
	Literals []string `json:"literals"`
	FQDNs    []string `json:"fqdns"`
}

func (b *Bundle) add(group, path string, mode os.FileMode, content string) {
	b.Files = append(b.Files, File{Path: path, Content: []byte(content), Mode: mode, Group: group})
}

func (b *Bundle) addOwned(group, path string, mode os.FileMode, owner, content string) {
	b.Files = append(b.Files, File{Path: path, Content: []byte(content), Mode: mode, Group: group, Owner: owner})
}

func (b *Bundle) unit(group, name string, active, reload bool) {
	b.Units = append(b.Units, Unit{Name: name, Group: group, Active: active, Reload: reload})
}

func (b *Bundle) note(f string, a ...any) { b.Notes = append(b.Notes, fmt.Sprintf(f, a...)) }

// Env carries runtime facts needed while rendering.
type Env struct {
	P          *paths.Paths
	LinkExists func(name string) bool
	LookupHost func(host string) []netip.Addr
	PKI        *PKI
}
