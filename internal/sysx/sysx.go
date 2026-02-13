// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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
