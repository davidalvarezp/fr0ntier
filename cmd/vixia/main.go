// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Command vixia is the single binary of the Vixia firewall.
//
//	vixia serve     management daemon (API, web UI, commit engine, monitoring)
//	vixia dns       DNS server (runs as its own unprivileged service)
//	vixia init      create the first configuration (used by install.sh)
//	vixia cli       FortiOS-style CLI on the local console / SSH
//	vixia console   rescue menu for HDMI / serial console
//	vixia passwd    reset an administrator password
//	vixia render    render a configuration into a directory (debug)
//	vixia version
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/dns"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/paths"
	"github.com/davidalvarezp/vixia/internal/pty"
	"github.com/davidalvarezp/vixia/internal/render"
	"github.com/davidalvarezp/vixia/internal/sysx"
	"github.com/davidalvarezp/vixia/internal/version"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Vixia %s - lightweight firewall for ARM
Usage: vixia <command> [flags]

Commands:
  serve      run the management daemon
  dns        run the DNS server
  init       create the initial configuration
  cli        open the Vixia CLI (local)
  console    rescue menu
  passwd     reset an administrator password
  render     render the running configuration into a directory
  apply      write all system files from the running config (--write-only: no reloads)
  version    print version information
`, version.Version)
}

func logger(level string) *slog.Logger {
	lv := slog.LevelInfo
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "dns":
		fs := flag.NewFlagSet("dns", flag.ExitOnError)
		cfg := fs.String("config", "/etc/vixia/dns.json", "configuration file")
		lv := fs.String("log-level", "info", "log level")
		fs.Parse(args)
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		err = dns.Main(ctx, *cfg, logger(*lv))
	case "init":
		err = cmdInit(args)
	case "cli":
		err = cmdCLI(args)
	case "console":
		err = cmdConsole(args)
	case "passwd":
		err = cmdPasswd(args)
	case "render":
		err = cmdRender(args)
	case "apply":
		err = cmdApply(args)
	case "version", "--version", "-v":
		fmt.Printf("Vixia %s (commit %s, built %s)\nBy %s (%s) <%s>\nLicense: %s with additional terms (see NOTICE) - %s\n",
			version.Version, version.Commit, version.Date, version.Author, version.AuthorURL, version.Email, version.License, version.Repo)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vixia:", err)
		os.Exit(1)
	}
}

// RandomPassword returns a readable random password that satisfies the policy.
func RandomPassword() string {
	const a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	var b strings.Builder
	for i := 0; i < 16; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(a[n.Int64()])
	}
	return b.String() + "7a"
}
