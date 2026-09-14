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

func (t *Term) Resize(cols, rows int) {
	t.mu.Lock()
	t.cols, t.rows = cols, rows
	f := t.ptyF
	t.mu.Unlock()
	if f != nil {
		_ = pty.Setsize(f, cols, rows)
	}
}

func (t *Term) Cols() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cols
}

func (t *Term) write(s string) { _, _ = io.WriteString(t.Out, s) }

// crlf converts LF to CRLF for raw terminals.
type crlf struct{ w io.Writer }

func (c crlf) Write(p []byte) (int, error) {
	s := strings.ReplaceAll(strings.ReplaceAll(string(p), "\r\n", "\n"), "\n", "\r\n")
	if _, err := io.WriteString(c.w, s); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Writer returns an output writer suitable for command output.
func (t *Term) Writer() io.Writer { return crlf{t.Out} }

// next returns the next input chunk (blocking).
func (t *Term) next(ctx context.Context) ([]byte, bool) {
	if len(t.pend) > 0 {
		b := t.pend
		t.pend = nil
		return b, true
	}
	select {
	case <-ctx.Done():
		return nil, false
	case b, ok := <-t.In:
		return b, ok
	}
}
