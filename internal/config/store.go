// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/sysx"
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
		return nil, fmt.Errorf("no running configuration (run `vixia init`): %w", err)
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
