// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package cli implements the FortiOS-style command line of Vixia. The same
// session runs in the web terminal (over WebSocket) and over SSH / console
// (`vixia cli`, through the daemon unix socket).
package cli

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/davidalvarezp/vixia/internal/pty"
)

// Term is the transport: input bytes arrive on In, output is written to Out.
type Term struct {
	In   <-chan []byte
	Out  io.Writer
	mu   sync.Mutex
	cols int
	rows int
	ptyF *os.File
	pend []byte
}

func NewTerm(in <-chan []byte, out io.Writer, cols, rows int) *Term {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return &Term{In: in, Out: out, cols: cols, rows: rows}
}
