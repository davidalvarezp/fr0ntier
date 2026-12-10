// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package update implements the built-in updater: it looks for new releases
// on GitHub, downloads the bundle of this edition, verifies the Ed25519
// signature of checksums.txt and the sha256 of the bundle, and installs it
// with the bundled installer in a separate systemd unit. If the new version
// does not come up healthy, the previous version and its configuration are
// restored automatically.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// Phases of the updater.
const (
	PhaseIdle        = "idle"
	PhaseChecking    = "checking"
	PhaseDownloading = "downloading"
	PhaseDownloaded  = "downloaded"
	PhaseInstalling  = "installing"
)

// Result describes the last installation attempt.
type Result struct {
	From       string    `json:"from"`
	To         string    `json:"to"`
	User       string    `json:"user,omitempty"`
	Started    time.Time `json:"started"`
	Finished   time.Time `json:"finished"`
	OK         bool      `json:"ok"`
	RolledBack bool      `json:"rolled_back"`
	Error      string    `json:"error,omitempty"`
	Log        string    `json:"log,omitempty"` // path of the installer log
	Reported   bool      `json:"reported"`
}

// State is persisted in /var/lib/fr0ntier/update/state.json and shared with
// the `fr0ntier update apply` process.
type State struct {
	Phase      string     `json:"phase"`
	Latest     *Release   `json:"latest,omitempty"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
	CheckError string     `json:"check_error,omitempty"`
	Downloaded string     `json:"downloaded,omitempty"`
	Message    string     `json:"message,omitempty"`
	Notified   string     `json:"notified,omitempty"`
	Last       *Result    `json:"last_install,omitempty"`
}

// Status is what the API, CLI and UI show.
type Status struct {
	State
	Current        string                `json:"current"`
	Edition        string                `json:"edition"`
	Available      bool                  `json:"available"`
	Settings       config.UpdateSettings `json:"settings"`
	SigningKey     bool                  `json:"signing_key"`
	RebootRequired bool                  `json:"reboot_required"`
	DryRun         bool                  `json:"dry_run"`
	Rollback       string                `json:"rollback_version,omitempty"`
}

// Manager drives the updater inside the daemon.
type Manager struct {
	P       *paths.Paths
	Run     sysx.Runner
	Log     *slog.Logger
	API     string
	Client  *http.Client
	PubKey  []byte // PEM, from packaging/keys
	Current string // running version
	Edition string // "arm" | "x64"
	Publish func(fields map[string]any)
	Now     func() time.Time

	mu       sync.Mutex
	st       State
	settings config.UpdateSettings
	busy     bool
}

// New loads the persisted state.
func New(p *paths.Paths, run sysx.Runner, log *slog.Logger, current, edition string, pubKey []byte) *Manager {
	m := &Manager{P: p, Run: run, Log: log, API: DefaultAPI, Client: newClient(), PubKey: pubKey, Current: current,
		Edition: strings.ToLower(edition), Now: time.Now, settings: config.DefaultUpdateSettings()}
	m.st = LoadState(p)
	if m.st.Phase != PhaseInstalling && m.st.Phase != PhaseDownloaded {
		m.st.Phase = PhaseIdle
	}
	return m
}

func (m *Manager) dir(name ...string) string {
	return m.P.StateFile(append([]string{"update"}, name...)...)
}

// LoadState reads the persisted updater state.
func LoadState(p *paths.Paths) State {
	var st State
	if b, err := os.ReadFile(p.StateFile("update", "state.json")); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if st.Phase == "" {
		st.Phase = PhaseIdle
	}
	return st
}

// SaveState writes the updater state atomically.
func SaveState(p *paths.Paths, st State) error {
	if err := os.MkdirAll(p.StateFile("update"), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return sysx.WriteAtomic(p.StateFile("update", "state.json"), b, 0o600)
}

func (m *Manager) saveLocked() {
	if err := SaveState(m.P, m.st); err != nil && m.Log != nil {
		m.Log.Warn("update state", "err", err)
	}
}

func (m *Manager) publish(f map[string]any) {
	if m.Publish != nil {
		m.Publish(f)
	}
}

// Configure applies the update settings of a committed configuration.
func (m *Manager) Configure(c *config.Config) {
	m.mu.Lock()
	m.settings = c.System.Update
	m.mu.Unlock()
}

// Status returns the current state; while an installation runs in its own
// unit the state is re-read from disk.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Phase == PhaseInstalling {
		disk := LoadState(m.P)
		if disk.Phase != PhaseInstalling {
			m.st = disk
		}
	}
	s := Status{State: m.st, Current: m.Current, Edition: m.Edition, Settings: m.settings, DryRun: m.Run.DryRun()}
	if m.st.Latest != nil {
		s.Available = Compare(m.st.Latest.Version, m.Current) > 0
	}
	_, err := ParsePublicKey(m.PubKey)
	s.SigningKey = err == nil
	if _, err := os.Stat(m.P.Real("/run/reboot-required")); err == nil {
		s.RebootRequired = true
	}
	if b, err := os.ReadFile(m.dir("rollback", "VERSION")); err == nil {
		s.Rollback = strings.TrimSpace(string(b))
	}
	return s
}

// ReportLast publishes the outcome of an installation finished by the apply
// process (called once at daemon start).
func (m *Manager) ReportLast() {
	m.mu.Lock()
	defer m.mu.Unlock()
	disk := LoadState(m.P)
	if disk.Last == nil || disk.Last.Reported {
		return
	}
	m.st = disk
	r := m.st.Last
	f := map[string]any{"event": "update", "from": r.From, "to": r.To, "severity": "info", "message": fmt.Sprintf("fr0ntier updated from %s to %s", r.From, r.To)}
	if !r.OK {
		f["severity"] = "critical"
		f["error"] = r.Error
		f["message"] = fmt.Sprintf("update to %s failed: %s", r.To, r.Error)
		if r.RolledBack {
			f["message"] = fmt.Sprintf("update to %s failed and %s was restored: %s", r.To, r.From, r.Error)
		}
	}
	m.publish(f)
	r.Reported = true
	m.saveLocked()
}

func (m *Manager) begin(phase string) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy || m.st.Phase == PhaseInstalling {
		return nil, errors.New("the updater is busy")
	}
	m.busy = true
	prev := m.st.Phase
	m.st.Phase = phase
	return func() {
		m.mu.Lock()
		m.busy = false
		if m.st.Phase == phase {
			m.st.Phase = prev
			if prev == PhaseChecking || prev == PhaseDownloading {
				m.st.Phase = PhaseIdle
			}
		}
		m.saveLocked()
		m.mu.Unlock()
	}, nil
}

func (m *Manager) userAgent() string { return "fr0ntier/" + m.Current + " (" + m.Edition + ")" }

// Check asks GitHub for the newest release of the configured channel.
func (m *Manager) Check(ctx context.Context) (Status, error) {
	done, err := m.begin(PhaseChecking)
	if err != nil {
		return m.Status(), err
	}
	m.mu.Lock()
	channel := m.settings.Channel
	m.mu.Unlock()
	rel, err := Latest(ctx, m.Client, m.API, m.userAgent(), channel)
	now := m.Now()
	var event map[string]any
	m.mu.Lock()
	m.st.CheckedAt = &now
	if err != nil {
		m.st.CheckError = err.Error()
	} else {
		m.st.CheckError = ""
		m.st.Latest = rel
		if m.st.Downloaded != "" && m.st.Downloaded != rel.Version {
			m.st.Downloaded = ""
			if m.st.Phase == PhaseDownloaded {
				m.st.Phase = PhaseIdle
			}
		}
		if Compare(rel.Version, m.Current) > 0 && m.st.Notified != rel.Version {
			m.st.Notified = rel.Version
			event = map[string]any{"event": "update-available", "version": rel.Version, "severity": "info",
				"message": fmt.Sprintf("fr0ntier %s is available (running %s)", rel.Version, m.Current)}
		}
	}
	m.mu.Unlock()
	done()
	if event != nil {
		m.publish(event)
	}
	return m.Status(), err
}

// Download fetches, verifies and unpacks the bundle of the latest release.
func (m *Manager) Download(ctx context.Context) (Status, error) {
	m.mu.Lock()
	rel := m.st.Latest
	m.mu.Unlock()
	if rel == nil {
		return m.Status(), errors.New("check for updates first")
	}
	if Compare(rel.Version, m.Current) <= 0 {
		return m.Status(), fmt.Errorf("already running %s (latest %s)", m.Current, rel.Version)
	}
	done, err := m.begin(PhaseDownloading)
	if err != nil {
		return m.Status(), err
	}
	err = m.download(ctx, rel)
	m.mu.Lock()
	if err != nil {
		m.st.Message = "download failed: " + err.Error()
	} else {
		m.st.Downloaded = rel.Version
		m.st.Message = fmt.Sprintf("%s downloaded and verified", rel.Version)
		m.st.Phase = PhaseDownloaded
	}
	m.mu.Unlock()
	done()
	return m.Status(), err
}

// BundleName is the release file of an edition.
func BundleName(version, edition string) string {
	return fmt.Sprintf("fr0ntier-v%s-%s.tar.gz", version, edition)
}

func (m *Manager) download(ctx context.Context, rel *Release) error {
	// With a release key built in, the signature is mandatory (a release
	// without it is refused). Without one, the bundle is checked against the
	// SHA-256 published in the release, downloaded over HTTPS from GitHub.
	pub, err := ParsePublicKey(m.PubKey)
	signed := err == nil
	if err != nil && !errors.Is(err, ErrNoKey) {
		return err
	}
	name := BundleName(rel.Version, m.Edition)
	need := []string{name, "checksums.txt"}
	if signed {
		need = append(need, "checksums.txt.sig")
	}
	for _, a := range need {
		if rel.Assets[a] == "" {
			return fmt.Errorf("release %s has no %s", rel.Version, a)
		}
	}
	var sums, sig bytes.Buffer
	if err := fetch(ctx, m.Client, rel.Assets["checksums.txt"], m.userAgent(), 64<<10, &sums); err != nil {
		return err
	}
	if signed {
		if err := fetch(ctx, m.Client, rel.Assets["checksums.txt.sig"], m.userAgent(), 1<<10, &sig); err != nil {
			return err
		}
		if err := VerifyChecksums(pub, sums.Bytes(), sig.Bytes()); err != nil {
			return err
		}
	} else if m.Log != nil {
		m.Log.Warn("update: no release signing key in this build, checking the sha256 only", "version", rel.Version)
	}
	want, err := ChecksumFor(sums.Bytes(), name)
	if err != nil {
		return err
	}
	vdir := m.dir(rel.Version)
	_ = os.RemoveAll(vdir)
	if err := os.MkdirAll(vdir, 0o700); err != nil {
		return err
	}
	tgz := filepath.Join(vdir, name)
	f, err := os.OpenFile(tgz, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	err = fetch(ctx, m.Client, rel.Assets[name], m.userAgent(), 256<<20, io.MultiWriter(f, h))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return fmt.Errorf("sha256 of %s does not match checksums.txt", name)
	}
	_ = os.WriteFile(filepath.Join(vdir, "checksums.txt"), sums.Bytes(), 0o600)
	if signed {
		_ = os.WriteFile(filepath.Join(vdir, "checksums.txt.sig"), sig.Bytes(), 0o600)
	}
	in, err := os.Open(tgz)
	if err != nil {
		return err
	}
	defer in.Close()
	bdir := filepath.Join(vdir, "bundle")
	if err := Extract(in, strings.TrimSuffix(name, ".tar.gz"), bdir); err != nil {
		return err
	}
	return CheckBundle(bdir, rel.Version)
}

// CheckBundle validates an unpacked bundle.
func CheckBundle(dir, version string) error {
	b, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil || strings.TrimSpace(string(b)) != version {
		return fmt.Errorf("bundle VERSION does not match %s", version)
	}
	for _, f := range []string{"fr0ntier", "install.sh", "scripts/lib/common.sh"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("bundle is missing %s", f)
		}
	}
	return nil
}

// Install starts the installation of the downloaded version in its own
// systemd unit (it outlives the restart of fr0ntier.service).
func (m *Manager) Install(ctx context.Context, user string) (Status, error) {
	m.mu.Lock()
	ver := m.st.Downloaded
	m.mu.Unlock()
	if ver == "" || m.Status().Phase != PhaseDownloaded {
		return m.Status(), errors.New("download and verify an update first")
	}
	if err := CheckBundle(m.dir(ver, "bundle"), ver); err != nil {
		return m.Status(), err
	}
	done, err := m.begin(PhaseInstalling)
	if err != nil {
		return m.Status(), err
	}
	m.mu.Lock()
	m.st.Message = "installing " + ver
	m.saveLocked()
	m.mu.Unlock()
	m.publish(map[string]any{"event": "update-start", "version": ver, "user": user, "severity": "warning",
		"message": fmt.Sprintf("installing fr0ntier %s (requested by %s)", ver, user)})
	if m.Run.DryRun() {
		go m.simulate(ver, user)
		m.mu.Lock()
		m.busy = false
		m.mu.Unlock()
		return m.Status(), nil
	}
	_, err = m.Run.Run(ctx, "systemd-run", "--unit=fr0ntier-update", "--collect", "--quiet",
		"--description=fr0ntier update to "+ver, "--setenv=FR0NTIER_UPDATE_USER="+user,
		m.P.Real(BinPath), "update", "apply", "--version", ver)
	m.mu.Lock()
	m.busy = false
	if err != nil {
		m.st.Phase = PhaseDownloaded
		m.st.Message = "could not start the installation: " + err.Error()
	}
	m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		done()
	}
	return m.Status(), err
}

// simulate stands in for the installation in development (dry-run) mode.
func (m *Manager) simulate(ver, user string) {
	time.Sleep(3 * time.Second)
	m.mu.Lock()
	now := m.Now()
	m.st.Last = &Result{From: m.Current, To: ver, User: user, Started: now.Add(-3 * time.Second), Finished: now, OK: true, Reported: true}
	m.st.Phase = PhaseIdle
	m.st.Downloaded = ""
	m.st.Message = "dry-run: installation simulated, nothing was changed"
	m.saveLocked()
	m.mu.Unlock()
}

// Start runs the daily automatic check.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		wait := 3 * time.Minute
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = 24*time.Hour + time.Duration(rand.IntN(3600))*time.Second
			m.mu.Lock()
			auto := m.settings.AutoCheck
			m.mu.Unlock()
			if !auto {
				continue
			}
			if _, err := m.Check(ctx); err != nil && m.Log != nil {
				m.Log.Warn("update check failed", "err", err)
			}
		}
	}()
}
