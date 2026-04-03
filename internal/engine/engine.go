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
