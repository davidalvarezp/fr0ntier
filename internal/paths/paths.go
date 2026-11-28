// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package paths centralises every filesystem location used by fr0ntier.
// A non-empty Root prefixes all paths, which is how dry-run / development
// mode renders a complete system into a sandbox directory.
package paths

import (
	"os"
	"path/filepath"
)

type Paths struct {
	Root  string // "" on a real system
	Etc   string // /etc/fr0ntier
	State string // /var/lib/fr0ntier
	Run   string // /run/fr0ntier
}

func New(root string) *Paths {
	return &Paths{Root: root, Etc: "/etc/fr0ntier", State: "/var/lib/fr0ntier", Run: "/run/fr0ntier"}
}

// Real maps an absolute system path to the path actually used on disk.
func (p *Paths) Real(abs string) string {
	if p.Root == "" {
		return abs
	}
	return filepath.Join(p.Root, abs)
}

func (p *Paths) EtcFile(name ...string) string {
	return p.Real(filepath.Join(append([]string{p.Etc}, name...)...))
}
func (p *Paths) StateFile(name ...string) string {
	return p.Real(filepath.Join(append([]string{p.State}, name...)...))
}
func (p *Paths) RunFile(name ...string) string {
	return p.Real(filepath.Join(append([]string{p.Run}, name...)...))
}

// Ensure creates the base directories.
func (p *Paths) Ensure() error {
	for _, d := range []string{
		p.EtcFile(), p.EtcFile("versions"), p.EtcFile("tls"), p.EtcFile("wireguard"),
		p.StateFile(), p.StateFile("tsdb"), p.StateFile("logs"), p.StateFile("dns"),
		p.StateFile("pki"), p.StateFile("dhcp"), p.StateFile("backups"), p.RunFile(),
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	return nil
}
