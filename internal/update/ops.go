// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/paths"
)

// SystemOps performs an installation on the real system.
type SystemOps struct {
	P       *paths.Paths
	Timeout time.Duration // how long the new version has to answer (default 3 min)
}

func (o SystemOps) Installer(ctx context.Context, dir string, args []string, logPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, "bash", append([]string{filepath.Join(dir, "install.sh")}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "FR0NTIER_LOG="+logPath+".detail", "DEBIAN_FRONTEND=noninteractive", "TERM=dumb")
	cmd.Stdin = nil // not a terminal: the installer takes its defaults
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("installer failed (%v), see %s", err, logPath)
	}
	return nil
}

func (o SystemOps) Healthy(ctx context.Context, version string) error {
	limit := o.Timeout
	if limit == 0 {
		limit = 3 * time.Minute
	}
	deadline := time.Now().Add(limit)
	var last string
	for time.Now().Before(deadline) {
		if err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "fr0ntier.service").Run(); err != nil {
			last = "fr0ntier.service is not active"
		} else if out, err := daemonStatus(o.P.RunFile("cli.sock")); err != nil {
			last = err.Error()
		} else if strings.Contains(out, "fr0ntier "+version+" ") {
			return nil
		} else {
			last = "the daemon does not report version " + version
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return fmt.Errorf("fr0ntier %s did not become healthy within %s: %s", version, limit, last)
}

func (o SystemOps) Restart(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "systemctl", "restart", "fr0ntier-dns.service", "fr0ntier.service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// daemonStatus asks the local daemon for `get system status` over the root-only CLI socket.
func daemonStatus(sock string) (string, error) {
	c, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "FR0NTIER/1 EXEC get system status\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(c, 64<<10))
	return string(b), err
}
