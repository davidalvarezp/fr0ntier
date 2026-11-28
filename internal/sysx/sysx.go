// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package sysx wraps command execution and atomic file writes so that the
// whole system can run in dry-run mode (development, CI, amd64 VMs).
package sysx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	DryRun() bool
}

// Exec runs real commands.
type Exec struct{}

func (Exec) DryRun() bool { return false }

func (Exec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.Bytes(), nil
}

// Dry records commands instead of running them. Read-only commands that are
// safe to run (listed in Passthrough) are executed when the binary exists.
type Dry struct {
	mu  sync.Mutex
	Log io.Writer
	Cmd []string
}

var Passthrough = map[string]bool{"ip": true, "nft-check": false}

func (d *Dry) DryRun() bool { return true }

func (d *Dry) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	d.mu.Lock()
	line := name + " " + strings.Join(args, " ")
	d.Cmd = append(d.Cmd, line)
	if d.Log != nil {
		fmt.Fprintf(d.Log, "%s DRYRUN %s\n", time.Now().Format(time.RFC3339), line)
	}
	d.mu.Unlock()
	return nil, nil
}

// Commands returns a copy of the recorded commands (safe for concurrent use).
func (d *Dry) Commands() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string{}, d.Cmd...)
}

// Has reports whether a binary is on PATH.
func Has(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// WriteAtomic writes data to path via a temp file + rename.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fr0ntier-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	tmp.Close()
	if err := os.Chmod(name, mode); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// ReadTrim reads a small file and trims whitespace; "" on error.
func ReadTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
