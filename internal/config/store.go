// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
)

// Version is a committed configuration snapshot.
type Version struct {
	ID      int       `json:"id"`
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Comment string    `json:"comment"`
	Kind    string    `json:"kind"`   // initial, commit, rollback, auto-rollback, restore
	Status  string    `json:"status"` // active, superseded, pending-confirm, rolled-back
	Hash    string    `json:"hash"`
	Changes int       `json:"changes"`
}

// Change is one journal entry of the candidate configuration.
type Change struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Op      string    `json:"op"`
	Section string    `json:"section"`
	Key     string    `json:"key,omitempty"`
}

// Lock is an exclusive candidate configuration lock.
type Lock struct {
	User    string    `json:"user"`
	Since   time.Time `json:"since"`
	Comment string    `json:"comment"`
}

var ErrLocked = errors.New("candidate configuration is locked by another administrator")

type Store struct {
	mu        sync.RWMutex
	p         *paths.Paths
	running   *Config
	candidate *Config
	versions  []Version
	journal   []Change
	lock      *Lock
}

func (s *Store) file(n string) string { return s.p.EtcFile(n) }

// Exists reports whether a running configuration has been initialised.
func Exists(p *paths.Paths) bool {
	_, err := os.Stat(p.EtcFile("running.json"))
	return err == nil
}

// Initialise writes the first running configuration and version 1.
func Initialise(p *paths.Paths, c *Config, user string) error {
	if errs := Validate(c); len(errs) > 0 {
		return errs
	}
	if err := p.Ensure(); err != nil {
		return err
	}
	s := &Store{p: p, running: c, candidate: Clone(c)}
	if err := s.writeJSON("running.json", c); err != nil {
		return err
	}
	if err := s.writeJSON("candidate.json", c); err != nil {
		return err
	}
	_, err := s.addVersionLocked(c, user, "initial configuration", "initial", 10)
	return err
}

func Open(p *paths.Paths) (*Store, error) {
	s := &Store{p: p}
	b, err := os.ReadFile(s.file("running.json"))
	if err != nil {
		return nil, fmt.Errorf("no running configuration (run `fr0ntier init`): %w", err)
	}
	if s.running, err = Parse(b); err != nil {
		return nil, fmt.Errorf("running.json: %w", err)
	}
	if b, err := os.ReadFile(s.file("candidate.json")); err == nil {
		if c, err := Parse(b); err == nil {
			s.candidate = c
		}
	}
	if s.candidate == nil {
		s.candidate = Clone(s.running)
	}
	_ = s.readJSON("versions/index.json", &s.versions)
	_ = s.readJSON("journal.json", &s.journal)
	var l Lock
	if s.readJSON("lock.json", &l) == nil && l.User != "" {
		s.lock = &l
	}
	return s, nil
}

func (s *Store) readJSON(n string, v any) error {
	b, err := os.ReadFile(s.file(n))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s *Store) writeJSON(n string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return sysx.WriteAtomic(s.file(n), append(b, '\n'), 0o600)
}

func Hash(c *Config) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Store) Running() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Clone(s.running)
}

func (s *Store) Candidate() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Clone(s.candidate)
}

func (s *Store) Dirty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, _ := json.Marshal(s.running)
	b, _ := json.Marshal(s.candidate)
	return !bytes.Equal(a, b)
}

func (s *Store) Journal() []Change {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Change{}, s.journal...)
}

func (s *Store) Lock() *Lock {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lock == nil {
		return nil
	}
	l := *s.lock
	return &l
}

func (s *Store) checkLock(user string) error {
	if s.lock != nil && s.lock.User != user {
		return fmt.Errorf("%w (%s)", ErrLocked, s.lock.User)
	}
	return nil
}

// AcquireLock takes the exclusive lock.
func (s *Store) AcquireLock(user, comment string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLock(user); err != nil {
		return err
	}
	s.lock = &Lock{User: user, Since: time.Now().UTC(), Comment: comment}
	return s.writeJSON("lock.json", s.lock)
}

// ReleaseLock frees the lock; force allows a superadmin to break it.
func (s *Store) ReleaseLock(user string, force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	if s.lock.User != user && !force {
		return ErrLocked
	}
	s.lock = nil
	return os.Remove(s.file("lock.json"))
}

// Mutate applies a section operation to the candidate after validation.
func (s *Store) Mutate(user string, op Op) (string, Errors, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLock(user); err != nil {
		return "", nil, err
	}
	nc, key, err := Apply(s.candidate, op)
	if err != nil {
		return "", nil, err
	}
	if errs := Prepare(s.candidate, nc); len(errs) > 0 {
		return "", errs, nil
	}
	if errs := Validate(nc); len(errs) > 0 {
		return "", errs, nil
	}
	if err := s.setCandidateLocked(nc, Change{Time: time.Now().UTC(), User: user, Op: op.Kind, Section: op.Path, Key: key}); err != nil {
		return "", nil, err
	}
	return key, nil, nil
}

// ReplaceCandidate swaps the whole candidate (load version, import, restore).
func (s *Store) ReplaceCandidate(user string, c *Config, op string) (Errors, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLock(user); err != nil {
		return nil, err
	}
	c = Clone(c)
	if errs := Prepare(s.candidate, c); len(errs) > 0 {
		return errs, nil
	}
	if errs := Validate(c); len(errs) > 0 {
		return errs, nil
	}
	return nil, s.setCandidateLocked(c, Change{Time: time.Now().UTC(), User: user, Op: op, Section: "*"})
}

func (s *Store) setCandidateLocked(c *Config, ch Change) error {
	s.candidate = c
	s.journal = append(s.journal, ch)
	if len(s.journal) > 500 {
		s.journal = s.journal[len(s.journal)-500:]
	}
	if err := s.writeJSON("candidate.json", c); err != nil {
		return err
	}
	return s.writeJSON("journal.json", s.journal)
}

// Discard resets the candidate to the running configuration.
func (s *Store) Discard(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLock(user); err != nil {
		return err
	}
	s.candidate = Clone(s.running)
	s.journal = nil
	_ = s.writeJSON("journal.json", []Change{})
	return s.writeJSON("candidate.json", s.candidate)
}

// Promote stores c as the new running configuration and records a version.
// Used by the commit engine after a successful apply.
func (s *Store) Promote(c *Config, user, comment, kind, status string, resetCandidate bool) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	max := c.System.Commit.MaxVersions
	if max <= 0 {
		max = 10
	}
	for i := range s.versions {
		if s.versions[i].Status == "active" || s.versions[i].Status == "pending-confirm" {
			s.versions[i].Status = "superseded"
		}
	}
	changes := len(s.journal)
	v, err := s.addVersionLocked(c, user, comment, kind, max)
	if err != nil {
		return v, err
	}
	if status != "" {
		s.versions[len(s.versions)-1].Status = status
		v.Status = status
	}
	s.versions[len(s.versions)-1].Changes = changes
	v.Changes = changes
	_ = s.writeJSON("versions/index.json", s.versions)
	s.running = Clone(c)
	if err := s.writeJSON("running.json", s.running); err != nil {
		return v, err
	}
	if resetCandidate {
		s.candidate = Clone(c)
		s.journal = nil
		_ = s.writeJSON("journal.json", []Change{})
		_ = s.writeJSON("candidate.json", s.candidate)
	}
	return v, nil
}

func (s *Store) addVersionLocked(c *Config, user, comment, kind string, max int) (Version, error) {
	id := 1
	if n := len(s.versions); n > 0 {
		id = s.versions[n-1].ID + 1
	}
	v := Version{ID: id, Time: time.Now().UTC(), User: user, Comment: comment, Kind: kind, Status: "active", Hash: Hash(c)}
	if err := s.writeJSON(fmt.Sprintf("versions/v%06d.json", id), c); err != nil {
		return v, err
	}
	s.versions = append(s.versions, v)
	for len(s.versions) > max {
		old := s.versions[0]
		os.Remove(s.file(fmt.Sprintf("versions/v%06d.json", old.ID)))
		s.versions = s.versions[1:]
	}
	return v, s.writeJSON("versions/index.json", s.versions)
}

// SetVersionStatus updates the status of a stored version.
func (s *Store) SetVersionStatus(id int, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.versions {
		if s.versions[i].ID == id {
			s.versions[i].Status = status
		}
	}
	_ = s.writeJSON("versions/index.json", s.versions)
}

func (s *Store) Versions() []Version {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]Version(nil), s.versions...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

func (s *Store) Version(id int) (*Config, Version, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.versions {
		if v.ID == id {
			b, err := os.ReadFile(s.file(fmt.Sprintf("versions/v%06d.json", id)))
			if err != nil {
				return nil, v, err
			}
			c, err := Parse(b)
			return c, v, err
		}
	}
	return nil, Version{}, ErrNotFound{"version", fmt.Sprint(id)}
}

// ActiveVersion returns the version currently running.
func (s *Store) ActiveVersion() (Version, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.versions) - 1; i >= 0; i-- {
		if st := s.versions[i].Status; st == "active" || st == "pending-confirm" {
			return s.versions[i], true
		}
	}
	return Version{}, false
}

// Paths returns the configured paths.
func (s *Store) Paths() *paths.Paths { return s.p }

// VersionFile returns the on-disk path of a version.
func (s *Store) VersionFile(id int) string {
	return filepath.Join(s.p.EtcFile("versions"), fmt.Sprintf("v%06d.json", id))
}
