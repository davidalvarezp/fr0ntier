// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package cli

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Every keystroke typed while a command reads input must reach that command
// (regression: the command runner and the prompt used to compete for input).
func TestNestedReadDoesNotLoseKeys(t *testing.T) {
	in := make(chan []byte, 16)
	out := &syncBuf{}
	term := NewTerm(in, out, 80, 24)
	var line string
	go func() {
		for _, c := range "secret\r" {
			in <- []byte(string(c))
			time.Sleep(5 * time.Millisecond)
		}
	}()
	term.RunInterruptible(context.Background(), func(ctx context.Context) {
		line, _ = term.ReadLine(ctx, "Password: ", &[]string{}, nil, nil, true)
	})
	if line != "secret" {
		t.Fatalf("got %q, want %q", line, "secret")
	}
}

func TestCtrlCCancelsRunningCommand(t *testing.T) {
	in := make(chan []byte, 4)
	term := NewTerm(in, &syncBuf{}, 80, 24)
	in <- []byte{3}
	cancelled := false
	term.RunInterruptible(context.Background(), func(ctx context.Context) {
		select {
		case <-ctx.Done():
			cancelled = true
		case <-time.After(2 * time.Second):
		}
	})
	if !cancelled {
		t.Fatal("Ctrl-C did not cancel the command")
	}
}

func TestSystemShellReceivesEveryKey(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	in := make(chan []byte, 64)
	out := &syncBuf{}
	term := NewTerm(in, out, 80, 24)
	go func() {
		time.Sleep(300 * time.Millisecond)
		for _, c := range "echo fr0ntier-$((40+2))\rexit\r" {
			in <- []byte(string(c))
			time.Sleep(3 * time.Millisecond)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var shellErr error
	term.RunInterruptible(ctx, func(ctx context.Context) { shellErr = term.Shell(ctx) })
	if shellErr != nil && !strings.Contains(out.String(), "fr0ntier-42") {
		t.Fatalf("shell failed to start: %v", shellErr)
	}
	if !strings.Contains(out.String(), "fr0ntier-42") {
		t.Fatalf("shell did not run the command, output:\n%s", out.String())
	}
}
