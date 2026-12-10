// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/update"
	"github.com/davidalvarezp/fr0ntier/internal/version"
)

// cmdUpdate: status / check / download / install go through the daemon (so
// the web interface sees the same state); apply and rollback run here, as
// root, outside fr0ntier.service.
func cmdUpdate(args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "status":
		return daemonExec("get system update", os.Stdout)
	case "check", "download", "install":
		return daemonExec("execute update "+args[0], os.Stdout)
	case "apply":
		fs := flag.NewFlagSet("update apply", flag.ExitOnError)
		ver := fs.String("version", "", "downloaded version to install")
		root := fs.String("root", "", "filesystem root (tests)")
		fs.Parse(args[1:])
		if *ver == "" || !update.ValidVersion(*ver) {
			return errors.New("usage: fr0ntier update apply --version X.Y.Z (started by the updater)")
		}
		if os.Geteuid() != 0 && *root == "" {
			return errors.New("must run as root")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		a := applier(*root)
		res, err := a.Apply(ctx, *ver, os.Getenv("FR0NTIER_UPDATE_USER"))
		if res != nil {
			fmt.Printf("update %s -> %s: ok=%v rolled_back=%v\n", res.From, res.To, res.OK, res.RolledBack)
		}
		return err
	case "rollback":
		fs := flag.NewFlagSet("update rollback", flag.ExitOnError)
		yes := fs.Bool("y", false, "do not ask for confirmation")
		fs.Parse(args[1:])
		if os.Geteuid() != 0 {
			return errors.New("must run as root")
		}
		b, err := os.ReadFile(paths.New("").StateFile("update", "rollback", "VERSION"))
		if err != nil {
			return errors.New("no previous version saved (a rollback copy is made by every update)")
		}
		prev := strings.TrimSpace(string(b))
		if !*yes {
			fmt.Printf("Roll back from %s to %s? The configuration returns to the state it had before the update. Type 'yes': ", version.Version, prev)
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(ans) != "yes" {
				return errors.New("cancelled")
			}
		}
		res, err := applier("").Rollback(context.Background(), "root@console")
		if err == nil {
			fmt.Printf("fr0ntier %s restored\n", res.To)
		}
		return err
	}
	return errors.New("usage: fr0ntier update [status | check | download | install | rollback]")
}

func applier(root string) *update.Applier {
	p := paths.New(root)
	return &update.Applier{P: p, Ops: update.SystemOps{P: p}, Current: version.Version, Out: os.Stdout, Now: time.Now}
}
