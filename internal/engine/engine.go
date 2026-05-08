// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package engine implements the transactional commit model:
// validate -> render -> pre-check -> apply -> (confirm | auto-rollback).
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/render"
	"github.com/davidalvarezp/vixia/internal/sysx"
)

// Pending describes a commit awaiting confirmation.
type Pending struct {
	Version  int       `json:"version"`
	Previous int       `json:"previous"`
	Deadline time.Time `json:"deadline"`
	User     string    `json:"user"`
}

type manifest struct {
	Files   map[string]string `json:"files"` // path -> group
	Units   map[string]bool   `json:"units"` // unit -> active
	Netdevs []string          `json:"netdevs"`
}

// FileDiff is the per-file preview of a commit.
type FileDiff struct {
	Path   string `json:"path"`
	Group  string `json:"group"`
	Status string `json:"status"` // added, modified, removed, unchanged
	Diff   string `json:"diff,omitempty"`
}

// Preview is what an administrator reviews before committing.
type Preview struct {
	Valid   bool               `json:"valid"`
	Errors  config.Errors      `json:"errors"`
	Changes []config.DiffEntry `json:"changes"`
	Files   []FileDiff         `json:"files"`
	Notes   []string           `json:"notes"`
	Journal []config.Change    `json:"journal"`
}

type CommitOptions struct {
	User       string
	Comment    string
	ConfirmMin int // 0 = no confirmation
}

type Engine struct {
	mu      sync.Mutex
	Store   *config.Store
	P       *paths.Paths
	Run     sysx.Runner
	PKI     *render.PKI
	Log     *slog.Logger
	pending *Pending
	timer   *time.Timer
	last    *render.Bundle
	hooks   []func(*config.Config)
	events  func(kind string, fields map[string]any)
	// ConfirmUnit is the unit of CommitOptions.ConfirmMin (minutes; shorter in tests).
	ConfirmUnit time.Duration
}

func New(store *config.Store, p *paths.Paths, run sysx.Runner, log *slog.Logger) *Engine {
	return &Engine{Store: store, P: p, Run: run, Log: log, PKI: &render.PKI{Dir: p.StateFile("pki")}, ConfirmUnit: time.Minute}
}

// OnApply registers a hook executed after every successful apply.
func (e *Engine) OnApply(f func(*config.Config)) { e.hooks = append(e.hooks, f) }

// OnEvent registers the audit/event sink.
func (e *Engine) OnEvent(f func(kind string, fields map[string]any)) { e.events = f }

func (e *Engine) event(kind string, f map[string]any) {
	if e.events != nil {
		e.events(kind, f)
	}
}

func (e *Engine) env() render.Env {
	return render.Env{
		P:   e.P,
		PKI: e.PKI,
		LinkExists: func(n string) bool {
			if e.Run.DryRun() {
				return true
			}
			_, err := os.Stat("/sys/class/net/" + n)
			return err == nil
		},
		LookupHost: func(h string) []netip.Addr {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
			return ips
		},
	}
}

// Render renders a configuration without applying it.
func (e *Engine) Render(c *config.Config) (*render.Bundle, error) { return render.All(c, e.env()) }

func (e *Engine) manifestPath() string { return e.P.StateFile("manifest.json") }

func (e *Engine) loadManifest() manifest {
	m := manifest{Files: map[string]string{}, Units: map[string]bool{}}
	if b, err := os.ReadFile(e.manifestPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	if m.Files == nil {
		m.Files = map[string]string{}
	}
	if m.Units == nil {
		m.Units = map[string]bool{}
	}
	return m
}

// Preview validates and renders the candidate and diffs it against the system.
func (e *Engine) Preview() (*Preview, error) {
	cand := e.Store.Candidate()
	pv := &Preview{Changes: config.Diff(e.Store.Running(), cand), Journal: e.Store.Journal(), Errors: config.Errors{}, Files: []FileDiff{}, Notes: []string{}}
	if pv.Changes == nil {
		pv.Changes = []config.DiffEntry{}
	}
	pv.Errors = append(pv.Errors, config.Validate(cand)...)
	pv.Valid = len(pv.Errors) == 0
	if !pv.Valid {
		return pv, nil
	}
	// render without side effects on the PKI
	env := e.env()
	env.PKI = nil
	b, err := render.All(cand, env)
	if err != nil {
		pv.Valid = false
		pv.Errors = append(pv.Errors, config.FieldError{Path: "render", Msg: err.Error()})
		return pv, nil
	}
	pv.Notes = append(pv.Notes, b.Notes...)
	old := e.loadManifest()
	seen := map[string]bool{}
	for _, f := range b.Files {
		seen[f.Path] = true
		cur, err := os.ReadFile(e.P.Real(f.Path))
		switch {
		case err != nil:
			pv.Files = append(pv.Files, FileDiff{Path: f.Path, Group: f.Group, Status: "added", Diff: config.UnifiedDiff("/dev/null", f.Path, "", redact(f), 3)})
		case !bytes.Equal(cur, f.Content):
			pv.Files = append(pv.Files, FileDiff{Path: f.Path, Group: f.Group, Status: "modified", Diff: config.UnifiedDiff(f.Path, f.Path, redactBytes(f.Path, cur), redact(f), 3)})
		}
	}
	for p, g := range old.Files {
		if !seen[p] {
			pv.Files = append(pv.Files, FileDiff{Path: p, Group: g, Status: "removed"})
		}
	}
	sort.Slice(pv.Files, func(i, j int) bool { return pv.Files[i].Path < pv.Files[j].Path })
	return pv, nil
}

var secretLine = []string{"PrivateKey", "PresharedKey", "wpa_passphrase", "sae_password", "psk=", "secret ="}

func redactBytes(path string, b []byte) string {
	if strings.HasSuffix(path, ".key") {
		return "<secret key material>\n"
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		for _, s := range secretLine {
			if strings.Contains(l, s) {
				if j := strings.IndexAny(l, "=\""); j > 0 {
					lines[i] = l[:j+1] + "******"
				}
			}
		}
	}
	return strings.Join(lines, "\n")
}

func redact(f render.File) string { return redactBytes(f.Path, f.Content) }

// ---------------------------------------------------------------- apply

func (e *Engine) run(name string, args ...string) error {
	_, err := e.Run.Run(context.Background(), name, args...)
	if err != nil {
		e.Log.Warn("command failed", "cmd", name, "args", args, "err", err)
	}
	return err
}

func chown(path, owner string) {
	if owner == "" {
		return
	}
	parts := strings.SplitN(owner, ":", 2)
	uid, gid := -1, -1
	if u, err := user.Lookup(parts[0]); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
	}
	if len(parts) == 2 {
		if g, err := user.LookupGroup(parts[1]); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		}
	}
	if uid >= 0 || gid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
}

// precheck validates generated files with their native tools.
func (e *Engine) precheck(b *render.Bundle) error {
	if e.Run.DryRun() {
		return nil
	}
	tmp, err := os.MkdirTemp(e.P.RunFile(), "precheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range b.Files {
		switch f.Path {
		case "/etc/vixia/nftables.nft":
			if sysx.Has("nft") {
				t := filepath.Join(tmp, "nftables.nft")
				_ = os.WriteFile(t, f.Content, 0o600)
				if out, err := e.Run.Run(context.Background(), "nft", "-c", "-f", t); err != nil {
					return fmt.Errorf("nftables rejected the ruleset: %s", strings.TrimSpace(string(out)))
				}
			}
		case "/etc/vixia/dnsmasq.conf":
			if sysx.Has("dnsmasq") {
				t := filepath.Join(tmp, "dnsmasq.conf")
				_ = os.WriteFile(t, f.Content, 0o600)
				if out, err := e.Run.Run(context.Background(), "dnsmasq", "--test", "--conf-file="+t); err != nil {
					return fmt.Errorf("dnsmasq rejected the configuration: %s", strings.TrimSpace(string(out)))
				}
			}
		}
	}
	return nil
}
