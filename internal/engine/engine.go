// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/render"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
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
	Certs   *render.ProxyCerts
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
	return &Engine{Store: store, P: p, Run: run, Log: log, PKI: &render.PKI{Dir: p.StateFile("pki")},
		Certs:       &render.ProxyCerts{Dir: p.Real(render.ProxyCertDir), ACMEDir: p.Real(render.ACMEDir + "/certs")},
		ConfirmUnit: time.Minute}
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
		P:     e.P,
		PKI:   e.PKI,
		Certs: e.Certs,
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
		case "/etc/fr0ntier/nftables.nft":
			if sysx.Has("nft") {
				t := filepath.Join(tmp, "nftables.nft")
				_ = os.WriteFile(t, f.Content, 0o600)
				if out, err := e.Run.Run(context.Background(), "nft", "-c", "-f", t); err != nil {
					return fmt.Errorf("nftables rejected the ruleset: %s", strings.TrimSpace(string(out)))
				}
			}
		case render.NginxConf:
			if sysx.Has("nginx") {
				t := filepath.Join(tmp, "nginx.conf")
				// htpasswd files are referenced by absolute path: test against the new ones
				conf := string(f.Content)
				for _, x := range b.Files {
					if strings.HasPrefix(x.Path, "/etc/fr0ntier/nginx/htpasswd-") {
						hp := filepath.Join(tmp, filepath.Base(x.Path))
						_ = os.WriteFile(hp, x.Content, 0o644)
						conf = strings.ReplaceAll(conf, x.Path, hp)
					}
				}
				_ = os.WriteFile(t, []byte(conf), 0o600)
				if out, err := e.Run.Run(context.Background(), "nginx", "-t", "-q", "-c", t); err != nil {
					return fmt.Errorf("nginx rejected the reverse proxy configuration: %s", strings.TrimSpace(string(out)))
				}
			}
		case "/etc/fr0ntier/dnsmasq.conf":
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

var groupOrder = []string{"sysctl", "links", "nftables", "networkd", "fastpath", "dhcp", "dns", "wifi:", "openvpn:", "ipsec", "proxy", "acme", "chrony", "ssh", "system"}

func groupRank(g string) int {
	for i, p := range groupOrder {
		if g == p || (strings.HasSuffix(p, ":") && strings.HasPrefix(g, p)) {
			return i
		}
	}
	return len(groupOrder)
}

// apply writes the bundle and reloads changed subsystems.
func (e *Engine) apply(c *config.Config, force bool) (*render.Bundle, []string, error) {
	b, err := render.All(c, e.env())
	if err != nil {
		return nil, nil, err
	}
	if err := e.precheck(b); err != nil {
		return nil, nil, err
	}
	old := e.loadManifest()
	changed := map[string]bool{}
	changedFiles := map[string]bool{}
	nm := manifest{Files: map[string]string{}, Units: map[string]bool{}, Netdevs: b.Netdevs}
	for _, f := range b.Files {
		nm.Files[f.Path] = f.Group
		real := e.P.Real(f.Path)
		cur, err := os.ReadFile(real)
		if err == nil && bytes.Equal(cur, f.Content) && !force {
			continue
		}
		if err := sysx.WriteAtomic(real, f.Content, f.Mode); err != nil {
			return nil, nil, fmt.Errorf("write %s: %w", f.Path, err)
		}
		if !e.Run.DryRun() {
			chown(real, f.Owner)
		}
		changed[f.Group] = true
		changedFiles[f.Path] = true
	}
	for p, g := range old.Files {
		if _, ok := nm.Files[p]; !ok {
			_ = os.Remove(e.P.Real(p))
			changed[g] = true
			changedFiles[p] = true
		}
	}
	// virtual devices: delete removed ones and recreate changed netdevs
	want := map[string]bool{}
	for _, n := range b.Netdevs {
		want[n] = true
	}
	for _, n := range old.Netdevs {
		if !want[n] {
			_ = e.run("ip", "link", "delete", "dev", n)
		}
	}
	for p := range changedFiles {
		if strings.HasSuffix(p, ".netdev") || strings.HasPrefix(p, "/etc/fr0ntier/wireguard/") {
			name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "15-fr0ntier-"), ".netdev")
			name = strings.TrimSuffix(name, ".key")
			if _, err := os.Stat("/sys/class/net/" + name); err == nil || e.Run.DryRun() {
				_ = e.run("ip", "link", "delete", "dev", name)
			}
		}
	}
	groups := map[string]bool{}
	for g := range changed {
		groups[g] = true
	}
	for _, u := range b.Units {
		nm.Units[u.Name] = u.Active
		if prev, ok := old.Units[u.Name]; !ok || prev != u.Active {
			groups[u.Group] = true
		}
	}
	var gl []string
	for g := range groups {
		gl = append(gl, g)
	}
	sort.Slice(gl, func(i, j int) bool {
		ri, rj := groupRank(gl[i]), groupRank(gl[j])
		if ri != rj {
			return ri < rj
		}
		return gl[i] < gl[j]
	})
	notes := []string{}
	for _, g := range gl {
		switch {
		case g == "sysctl":
			_ = e.run("sysctl", "-q", "-p", "/etc/sysctl.d/90-fr0ntier.conf")
		case g == "links":
			notes = append(notes, "Port naming (.link files) changed: a reboot is required for new interface names.")
			_ = e.run("udevadm", "control", "--reload")
		case g == "nftables":
			if err := e.run("nft", "-f", "/etc/fr0ntier/nftables.nft"); err != nil {
				return nil, nil, fmt.Errorf("loading nftables: %w", err)
			}
		case g == "networkd":
			if err := e.run("networkctl", "reload"); err != nil {
				return nil, nil, fmt.Errorf("networkd reload: %w", err)
			}
			var ifs []string
			for p := range changedFiles {
				if strings.HasSuffix(p, ".network") {
					ifs = append(ifs, strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "20-fr0ntier-"), ".network"))
				}
			}
			sort.Strings(ifs)
			for _, i := range ifs {
				_ = e.run("networkctl", "reconfigure", i)
			}
		case g == "fastpath":
			_ = e.run("nft", "-f", "/etc/fr0ntier/fastpath.nft")
		case g == "system":
			_ = e.run("hostnamectl", "set-hostname", c.System.Hostname)
			_ = e.run("timedatectl", "set-timezone", c.System.Timezone)
		case g == "ipsec":
			e.units(b, g)
			_ = e.run("swanctl", "--load-all", "--noprompt")
			continue
		case g == "acme":
			e.units(b, g)
			// request new or changed certificates right away (the timer renews)
			for _, u := range b.Units {
				if u.Name == "fr0ntier-acme.timer" && u.Active {
					_ = e.run("systemctl", "start", "--no-block", "fr0ntier-acme.service")
				}
			}
			continue
		}
		e.units(b, g)
	}
	for u, active := range old.Units {
		if _, ok := nm.Units[u]; !ok && active {
			_ = e.run("systemctl", "disable", "--now", u)
		}
	}
	mb, _ := json.MarshalIndent(nm, "", "  ")
	_ = sysx.WriteAtomic(e.manifestPath(), mb, 0o600)
	e.last = b
	go e.refreshFQDN()
	return b, append(notes, b.Notes...), nil
}

func (e *Engine) units(b *render.Bundle, group string) {
	for _, u := range b.Units {
		if u.Group != group {
			continue
		}
		if u.Active {
			_ = e.run("systemctl", "enable", u.Name)
			if u.Reload {
				_ = e.run("systemctl", "reload-or-restart", u.Name)
			} else {
				_ = e.run("systemctl", "restart", u.Name)
			}
		} else {
			_ = e.run("systemctl", "disable", "--now", u.Name)
		}
	}
}

// ---------------------------------------------------------------- commit

var ErrPending = errors.New("a previous commit is awaiting confirmation - confirm it or roll back first")

// CommitResult is returned to the administrator.
type CommitResult struct {
	Version config.Version `json:"version"`
	Pending *Pending       `json:"pending,omitempty"`
	Notes   []string       `json:"notes"`
}

func (e *Engine) Commit(o CommitOptions) (*CommitResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending != nil {
		return nil, ErrPending
	}
	if l := e.Store.Lock(); l != nil && l.User != o.User {
		return nil, config.ErrLocked
	}
	cand := e.Store.Candidate()
	if errs := config.Validate(cand); len(errs) > 0 {
		return nil, errs
	}
	prev, _ := e.Store.ActiveVersion()
	prevCfg := e.Store.Running()
	_, notes, err := e.apply(cand, false)
	if err != nil {
		e.Log.Error("commit failed, restoring running configuration", "err", err)
		if _, _, rerr := e.apply(prevCfg, true); rerr != nil {
			e.Log.Error("restore after failed commit also failed", "err", rerr)
		}
		e.event("commit-failed", map[string]any{"user": o.User, "error": err.Error()})
		return nil, err
	}
	status := "active"
	if o.ConfirmMin > 0 {
		status = "pending-confirm"
	}
	v, err := e.Store.Promote(cand, o.User, o.Comment, "commit", status, true)
	if err != nil {
		return nil, err
	}
	res := &CommitResult{Version: v, Notes: notes}
	if o.ConfirmMin > 0 {
		e.pending = &Pending{Version: v.ID, Previous: prev.ID, Deadline: time.Now().Add(time.Duration(o.ConfirmMin) * e.ConfirmUnit).UTC(), User: o.User}
		e.savePending()
		e.armTimer()
		res.Pending = e.pending
	}
	e.event("commit", map[string]any{"user": o.User, "version": v.ID, "comment": o.Comment, "confirm_min": o.ConfirmMin})
	e.runHooks(cand)
	return res, nil
}

func (e *Engine) runHooks(c *config.Config) {
	for _, h := range e.hooks {
		func() {
			defer func() {
				if r := recover(); r != nil {
					e.Log.Error("apply hook panic", "err", r)
				}
			}()
			h(c)
		}()
	}
}

func (e *Engine) savePending() {
	p := e.P.StateFile("pending.json")
	if e.pending == nil {
		_ = os.Remove(p)
		return
	}
	b, _ := json.Marshal(e.pending)
	_ = sysx.WriteAtomic(p, b, 0o600)
}

func (e *Engine) armTimer() {
	if e.timer != nil {
		e.timer.Stop()
	}
	d := time.Until(e.pending.Deadline)
	if d < 0 {
		d = 0
	}
	e.timer = time.AfterFunc(d, func() {
		e.mu.Lock()
		p := e.pending
		e.mu.Unlock()
		if p == nil {
			return
		}
		e.Log.Warn("commit not confirmed in time, rolling back", "version", p.Version, "to", p.Previous)
		if _, err := e.rollback("system", p.Previous, "auto-rollback", false); err != nil {
			e.Log.Error("auto-rollback failed", "err", err)
		}
	})
}

// Pending returns the commit awaiting confirmation, if any.
func (e *Engine) Pending() *Pending {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		return nil
	}
	p := *e.pending
	return &p
}

// Confirm makes a pending commit permanent.
func (e *Engine) Confirm(userName string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		return errors.New("nothing to confirm")
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.Store.SetVersionStatus(e.pending.Version, "active")
	e.event("commit-confirmed", map[string]any{"user": userName, "version": e.pending.Version})
	e.pending = nil
	e.savePending()
	return nil
}

// Rollback restores a stored version immediately.
func (e *Engine) Rollback(userName string, version int) (*CommitResult, error) {
	return e.rollback(userName, version, "rollback", true)
}

func (e *Engine) rollback(userName string, version int, kind string, resetCandidate bool) (*CommitResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg, _, err := e.Store.Version(version)
	if err != nil {
		return nil, err
	}
	failed := 0
	if e.pending != nil {
		failed = e.pending.Version
		if e.timer != nil {
			e.timer.Stop()
		}
	}
	_, notes, err := e.apply(cfg, true)
	if err != nil {
		return nil, err
	}
	if failed > 0 {
		e.Store.SetVersionStatus(failed, "rolled-back")
	}
	v, err := e.Store.Promote(cfg, userName, fmt.Sprintf("%s to v%d", kind, version), kind, "active", resetCandidate)
	if err != nil {
		return nil, err
	}
	e.pending = nil
	e.savePending()
	e.event(kind, map[string]any{"user": userName, "to": version, "version": v.ID})
	e.runHooks(cfg)
	return &CommitResult{Version: v, Notes: notes}, nil
}

// Boot re-arms a pending confirmation (or rolls back if it expired) and
// reconciles the system with the running configuration.
func (e *Engine) Boot() error {
	var p Pending
	if b, err := os.ReadFile(e.P.StateFile("pending.json")); err == nil && json.Unmarshal(b, &p) == nil && p.Version > 0 {
		if time.Now().After(p.Deadline) {
			e.pending = &p
			e.Log.Warn("unconfirmed commit found at boot, rolling back", "version", p.Version)
			if _, err := e.rollback("system", p.Previous, "auto-rollback", false); err != nil {
				return err
			}
			return nil
		}
		e.pending = &p
		e.armTimer()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	run := e.Store.Running()
	if _, _, err := e.apply(run, false); err != nil {
		return err
	}
	_ = e.run("nft", "-f", "/etc/fr0ntier/fastpath.nft")
	go e.runHooks(run)
	return nil
}

// WriteOnly renders the running configuration and writes every file without
// running any command (used by the installer before the first reboot).
func (e *Engine) WriteOnly() ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	real := e.Run
	e.Run = &sysx.Dry{}
	defer func() { e.Run = real }()
	_, notes, err := e.apply(e.Store.Running(), true)
	return notes, err
}

// ---------------------------------------------------------------- FQDN objects

// StartFQDN refreshes dynamic FQDN address sets periodically.
func (e *Engine) StartFQDN(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.refreshFQDN()
			}
		}
	}()
}

func (e *Engine) refreshFQDN() {
	e.mu.Lock()
	b := e.last
	e.mu.Unlock()
	if b == nil || len(b.FQDN) == 0 {
		return
	}
	var s strings.Builder
	for _, set := range b.FQDN {
		elems := append([]string{}, set.Literals...)
		net4 := "ip4"
		if set.Family == 6 {
			net4 = "ip6"
		}
		for _, h := range set.FQDNs {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ips, _ := net.DefaultResolver.LookupNetIP(ctx, net4, h)
			cancel()
			for _, ip := range ips {
				elems = append(elems, ip.Unmap().String())
			}
		}
		fmt.Fprintf(&s, "flush set inet fr0ntier %s\n", set.Set)
		if len(elems) > 0 {
			fmt.Fprintf(&s, "add element inet fr0ntier %s { %s }\n", set.Set, strings.Join(render.MergeAddrs(toItems(elems)), ", "))
		}
	}
	p := e.P.RunFile("fqdn.nft")
	if err := sysx.WriteAtomic(p, []byte(s.String()), 0o600); err == nil {
		_ = e.run("nft", "-f", "/run/fr0ntier/fqdn.nft")
	}
}

func toItems(xs []string) []config.AddrItem {
	var out []config.AddrItem
	for _, x := range xs {
		if it, err := config.ParseAddrValue(x); err == nil {
			out = append(out, it)
		}
	}
	return out
}
