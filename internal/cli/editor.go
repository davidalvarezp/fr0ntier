// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package cli implements the appliance-style command line of fr0ntier. The same
// session runs in the web terminal (over WebSocket) and over SSH / console
// (`fr0ntier cli`, through the daemon unix socket).
package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/davidalvarezp/fr0ntier/internal/pty"
)

// Term is the transport: input bytes arrive on In, output is written to Out.
//
// While a command runs (RunInterruptible) a single goroutine owns In: it turns
// Ctrl-C into a cancellation and hands every other byte to whoever is reading
// inside the command (a y/n question, a password prompt or the system shell)
// through sub. Without that hand-over two goroutines would compete for In and
// every second keystroke would be lost.
type Term struct {
	In   <-chan []byte
	Out  io.Writer
	mu   sync.Mutex
	cols int
	rows int
	ptyF *os.File
	pend []byte

	inRun   atomic.Bool  // a command is running under RunInterruptible
	readers atomic.Int32 // nested readers waiting for input inside that command
	sub     chan []byte  // input handed to nested readers
	amu     sync.Mutex
	ahead   []byte // type-ahead received while nobody was reading
}

func NewTerm(in <-chan []byte, out io.Writer, cols, rows int) *Term {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return &Term{In: in, Out: out, cols: cols, rows: rows, sub: make(chan []byte, 256)}
}

func (t *Term) addAhead(b []byte) {
	t.amu.Lock()
	t.ahead = append(t.ahead, b...)
	t.amu.Unlock()
}

func (t *Term) takeAhead() []byte {
	t.amu.Lock()
	defer t.amu.Unlock()
	b := t.ahead
	t.ahead = nil
	return b
}

// source registers the caller as a reader and returns the channel to read
// from, any buffered type-ahead and a release function.
func (t *Term) source() (<-chan []byte, []byte, func()) {
	if !t.inRun.Load() {
		return t.In, nil, func() {}
	}
	t.readers.Add(1)
	return t.sub, t.takeAhead(), func() { t.readers.Add(-1) }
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
	src, ahead, release := t.source()
	defer release()
	if len(ahead) > 0 {
		return ahead, true
	}
	select {
	case <-ctx.Done():
		return nil, false
	case b, ok := <-src:
		return b, ok
	}
}

// ReadLine is a small emacs-style line editor with history and completion.
func (t *Term) ReadLine(ctx context.Context, prompt string, hist *[]string, complete func(string) (string, []string), help func(string) []string, secret bool) (string, bool) {
	buf := []rune{}
	pos := 0
	hi := len(*hist)
	saved := ""
	redraw := func() {
		shown := string(buf)
		if secret {
			shown = strings.Repeat("*", len(buf))
		}
		t.write("\r\x1b[K" + prompt + shown)
		if back := len(buf) - pos; back > 0 {
			t.write("\x1b[" + strconv.Itoa(back) + "D")
		}
	}
	t.write(prompt)
	for {
		chunk, ok := t.next(ctx)
		if !ok {
			return "", false
		}
		for i := 0; i < len(chunk); i++ {
			c := chunk[i]
			switch {
			case c == '\r' || c == '\n':
				if c == '\r' && i+1 < len(chunk) && chunk[i+1] == '\n' {
					i++
				}
				t.write("\r\n")
				line := string(buf)
				if !secret && strings.TrimSpace(line) != "" && (len(*hist) == 0 || (*hist)[len(*hist)-1] != line) {
					*hist = append(*hist, line)
					if len(*hist) > 500 {
						*hist = (*hist)[1:]
					}
				}
				if i+1 < len(chunk) {
					t.pend = append([]byte{}, chunk[i+1:]...)
				}
				return line, true
			case c == 3: // Ctrl-C
				t.write("^C\r\n")
				buf, pos = buf[:0], 0
				t.write(prompt)
			case c == 4: // Ctrl-D
				if len(buf) == 0 {
					t.write("\r\n")
					return "exit", true
				}
				if pos < len(buf) {
					buf = append(buf[:pos], buf[pos+1:]...)
					redraw()
				}
			case c == 127 || c == 8:
				if pos > 0 {
					buf = append(buf[:pos-1], buf[pos:]...)
					pos--
					redraw()
				}
			case c == 1:
				pos = 0
				redraw()
			case c == 5:
				pos = len(buf)
				redraw()
			case c == 21: // Ctrl-U
				buf, pos = buf[pos:], 0
				redraw()
			case c == 11: // Ctrl-K
				buf = buf[:pos]
				redraw()
			case c == 23: // Ctrl-W
				j := pos
				for j > 0 && buf[j-1] == ' ' {
					j--
				}
				for j > 0 && buf[j-1] != ' ' {
					j--
				}
				buf = append(buf[:j], buf[pos:]...)
				pos = j
				redraw()
			case c == 12: // Ctrl-L
				t.write("\x1b[H\x1b[2J")
				redraw()
			case c == '\t':
				if secret || complete == nil {
					continue
				}
				ins, opts := complete(string(buf[:pos]))
				if ins != "" {
					r := []rune(ins)
					buf = append(buf[:pos], append(r, buf[pos:]...)...)
					pos += len(r)
					redraw()
				} else if len(opts) > 1 {
					t.write("\r\n" + columns(opts, t.Cols()) + "\r\n")
					redraw()
				}
			case c == '?' && !secret && help != nil && !inQuotes(string(buf[:pos])):
				opts := help(string(buf[:pos]))
				t.write("?\r\n")
				if len(opts) == 0 {
					t.write("  <cr>\r\n")
				}
				for _, o := range opts {
					t.write("  " + o + "\r\n")
				}
				redraw()
			case c == 27: // escape sequences
				seq := chunk[i:]
				n, key := parseEsc(seq)
				i += n - 1
				switch key {
				case "up":
					if hi > 0 {
						if hi == len(*hist) {
							saved = string(buf)
						}
						hi--
						buf = []rune((*hist)[hi])
						pos = len(buf)
						redraw()
					}
				case "down":
					if hi < len(*hist) {
						hi++
						if hi == len(*hist) {
							buf = []rune(saved)
						} else {
							buf = []rune((*hist)[hi])
						}
						pos = len(buf)
						redraw()
					}
				case "left":
					if pos > 0 {
						pos--
						t.write("\x1b[D")
					}
				case "right":
					if pos < len(buf) {
						pos++
						t.write("\x1b[C")
					}
				case "home":
					pos = 0
					redraw()
				case "end":
					pos = len(buf)
					redraw()
				case "del":
					if pos < len(buf) {
						buf = append(buf[:pos], buf[pos+1:]...)
						redraw()
					}
				}
			case c >= 32:
				r, size := utf8.DecodeRune(chunk[i:])
				if r == utf8.RuneError && size <= 1 {
					r = rune(c)
					size = 1
				}
				i += size - 1
				buf = append(buf[:pos], append([]rune{r}, buf[pos:]...)...)
				pos++
				if pos == len(buf) && !secret {
					t.write(string(r))
				} else {
					redraw()
				}
			}
		}
	}
}

func inQuotes(s string) bool { return strings.Count(s, `"`)%2 == 1 }

func parseEsc(b []byte) (int, string) {
	if len(b) < 2 {
		return 1, ""
	}
	if b[1] == '[' || b[1] == 'O' {
		j := 2
		for j < len(b) && (b[j] < 0x40 || b[j] > 0x7e) {
			j++
		}
		if j >= len(b) {
			return len(b), ""
		}
		body := string(b[2:j])
		switch b[j] {
		case 'A':
			return j + 1, "up"
		case 'B':
			return j + 1, "down"
		case 'C':
			return j + 1, "right"
		case 'D':
			return j + 1, "left"
		case 'H':
			return j + 1, "home"
		case 'F':
			return j + 1, "end"
		case '~':
			switch body {
			case "1", "7":
				return j + 1, "home"
			case "4", "8":
				return j + 1, "end"
			case "3":
				return j + 1, "del"
			}
		}
		return j + 1, ""
	}
	return 2, ""
}

func columns(opts []string, width int) string {
	w := 0
	for _, o := range opts {
		if len(o) > w {
			w = len(o)
		}
	}
	w += 2
	per := width / w
	if per < 1 {
		per = 1
	}
	var sb strings.Builder
	for i, o := range opts {
		sb.WriteString(o + strings.Repeat(" ", w-len(o)))
		if (i+1)%per == 0 && i+1 < len(opts) {
			sb.WriteString("\r\n")
		}
	}
	return sb.String()
}

// Confirm asks a y/n question.
func (t *Term) Confirm(ctx context.Context, q string) bool {
	t.write(q + " (y/n) ")
	for {
		b, ok := t.next(ctx)
		if !ok {
			return false
		}
		for _, c := range b {
			switch c {
			case 'y', 'Y':
				t.write("y\r\n")
				return true
			case 'n', 'N', 3, '\r':
				t.write("n\r\n")
				return false
			}
		}
	}
}

// RunInterruptible runs fn and cancels it when Ctrl-C is received. Input read
// by fn itself (prompts, the system shell) is forwarded untouched.
func (t *Term) RunInterruptible(ctx context.Context, fn func(context.Context)) {
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t.inRun.Store(true)
	defer func() {
		t.inRun.Store(false)
		// keep unread input as type-ahead for the next prompt
		for {
			select {
			case b := <-t.sub:
				t.addAhead(b)
				continue
			default:
			}
			break
		}
		t.pend = append(t.pend, t.takeAhead()...)
	}()
	go func() {
		defer close(done)
		fn(cctx)
	}()
	for {
		select {
		case <-done:
			cancel()
			return
		case b, ok := <-t.In:
			if !ok {
				cancel()
				<-done
				return
			}
			if t.readers.Load() > 0 {
				select {
				case t.sub <- b:
				case <-done:
					t.addAhead(b)
				}
				continue
			}
			if bytes.IndexByte(b, 3) >= 0 {
				cancel()
				continue
			}
			t.addAhead(b)
		}
	}
}

// Shell attaches the terminal to an interactive login shell on a pty.
func (t *Term) Shell(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "FR0NTIER_SHELL=1")
	cmd.Dir = shellDir()
	t.mu.Lock()
	cols, rows := t.cols, t.rows
	t.mu.Unlock()
	f, err := pty.Start(cmd, cols, rows)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.ptyF = f
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.ptyF = nil
		t.mu.Unlock()
		f.Close()
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				_, _ = t.Out.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	src, ahead, release := t.source()
	defer release()
	if len(t.pend) > 0 {
		ahead = append(t.pend, ahead...)
		t.pend = nil
	}
	if len(ahead) > 0 {
		_, _ = f.Write(ahead)
	}
	for {
		select {
		case <-done:
			<-waitErr
			return nil
		case err := <-waitErr:
			<-done
			return err
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			<-done
			return nil
		case b, ok := <-src:
			if !ok {
				_ = cmd.Process.Kill()
				return nil
			}
			_, _ = f.Write(b)
		}
	}
}

// shellDir is the working directory of the system shell: the home directory of
// the user running fr0ntier (/root for the daemon) when it can be entered,
// otherwise "/".
func shellDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "/"
	}
	if f, err := os.Open(home); err == nil {
		f.Close()
		return home
	}
	return "/"
}
