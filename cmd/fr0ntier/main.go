// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Command fr0ntier is the single binary of the fr0ntier firewall.
//
//	fr0ntier serve     management daemon (API, web UI, commit engine, monitoring)
//	fr0ntier dns       DNS server (runs as its own unprivileged service)
//	fr0ntier init      create the first configuration (used by install.sh)
//	fr0ntier cli       appliance-style CLI on the local console / SSH
//	fr0ntier console   rescue menu for HDMI / serial console
//	fr0ntier passwd    reset an administrator password
//	fr0ntier update    check for, install or roll back updates
//	fr0ntier render    render a configuration into a directory (debug)
//	fr0ntier version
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

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/dns"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/pty"
	"github.com/davidalvarezp/fr0ntier/internal/render"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
	"github.com/davidalvarezp/fr0ntier/internal/update"
	"github.com/davidalvarezp/fr0ntier/internal/version"
)

func usage() {
	fmt.Fprintf(os.Stderr, `fr0ntier %s - lightweight next-generation firewall
Usage: fr0ntier <command> [flags]

Commands:
  serve      run the management daemon
  dns        run the DNS server
  init       create the initial configuration
  cli        open the fr0ntier CLI (local)
  console    rescue menu
  passwd     reset an administrator password
  update     status | check | download | install | rollback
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
		cfg := fs.String("config", "/etc/fr0ntier/dns.json", "configuration file")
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
	case "update":
		err = cmdUpdate(args)
	case "render":
		err = cmdRender(args)
	case "apply":
		err = cmdApply(args)
	case "version", "--version", "-v":
		fmt.Printf("fr0ntier %s %s edition (commit %s, built %s)\n%s <%s>\nLicense: %s with additional terms (see NOTICE)\nWebsite: %s\nDocs:    %s\nSource:  %s\n",
			version.Version, version.Edition(), version.Commit, version.Date, version.Attribution, version.Email, version.License,
			version.Website, version.Docs, version.Repo)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fr0ntier:", err)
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

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	root := fs.String("root", "", "filesystem root (dry-run)")
	preset := fs.String("preset", "mgmt", "mgmt | router | wifi-lan | wg-wan")
	nics := fs.String("nics", "", "port1=MAC,port2=MAC,wifi1=MAC:wifi")
	mgmtIf := fs.String("mgmt-if", "", "management interface (fr0ntier name)")
	mgmtMode := fs.String("mgmt-mode", "dhcp", "dhcp | static")
	mgmtAddr := fs.String("mgmt-addr", "", "management CIDR for static mode")
	mgmtGW := fs.String("mgmt-gw", "", "management gateway for static mode")
	lanAddr := fs.String("lan-addr", "192.168.10.1/24", "LAN address for router presets")
	host := fs.String("hostname", "fr0ntier", "hostname")
	tz := fs.String("timezone", "UTC", "time zone")
	user := fs.String("admin-user", "admin", "first administrator")
	pass := fs.String("admin-password", "", "password (random if empty)")
	trust := fs.String("trust", "", "extra trusted management sources, comma separated (private networks are always trusted)")
	noWANAdmin := fs.Bool("no-wan-admin", false, "the WAN only answers ping (router presets)")
	force := fs.Bool("force", false, "overwrite an existing configuration")
	jsonOut := fs.Bool("json", false, "print the result as JSON")
	fs.Parse(args)
	p := paths.New(*root)
	if config.Exists(p) && !*force {
		return fmt.Errorf("configuration already exists (use --force to overwrite)")
	}
	var list []config.NIC
	for _, it := range strings.Split(*nics, ",") {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		kv := strings.SplitN(it, "=", 2)
		if len(kv) != 2 {
			return fmt.Errorf("bad --nics entry %q", it)
		}
		mac, wifi := kv[1], false
		if strings.HasSuffix(mac, ":wifi") {
			mac, wifi = strings.TrimSuffix(mac, ":wifi"), true
		}
		list = append(list, config.NIC{Name: kv[0], MAC: strings.ToLower(mac), WiFi: wifi})
	}
	c, err := config.Init(config.InitOptions{Hostname: *host, Preset: *preset, NICs: list, MgmtIf: *mgmtIf, MgmtMode: *mgmtMode,
		MgmtAddr: *mgmtAddr, MgmtGW: *mgmtGW, LANAddr: *lanAddr, Timezone: *tz, Trusted: strings.Split(*trust, ","), NoWANAdmin: *noWANAdmin})
	if err != nil {
		return err
	}
	if *force {
		os.RemoveAll(p.EtcFile("versions"))
		os.Remove(p.EtcFile("candidate.json"))
		os.Remove(p.EtcFile("journal.json"))
	}
	if err := config.Initialise(p, c, "installer"); err != nil {
		return err
	}
	fb, _ := json.MarshalIndent(c, "", "  ")
	_ = os.WriteFile(p.EtcFile("factory.json"), fb, 0o600)
	am, err := auth.Open(p.EtcFile("users.json"))
	if err != nil {
		return err
	}
	pw := *pass
	if pw == "" {
		pw = RandomPassword()
	}
	if _, ok := am.User(*user); ok {
		err = am.ForcePassword(*user, pw)
	} else {
		err = am.CreateUser(*user, auth.RoleSuper, pw, "created by installer", true, true)
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"user": *user, "password": pw, "preset": *preset})
	}
	fmt.Printf("fr0ntier initialised (preset %s)\n  administrator: %s\n  password:      %s  (change it at first login)\n", *preset, *user, pw)
	return nil
}

func cmdRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	root := fs.String("root", "", "filesystem root")
	out := fs.String("out", "./fr0ntier-render", "output directory")
	src := fs.String("config", "", "configuration file (default: running)")
	fs.Parse(args)
	p := paths.New(*root)
	var c *config.Config
	if *src != "" {
		b, err := os.ReadFile(*src)
		if err != nil {
			return err
		}
		if c, err = config.Parse(b); err != nil {
			return err
		}
	} else {
		st, err := config.Open(p)
		if err != nil {
			return err
		}
		c = st.Running()
	}
	if errs := config.Validate(c); len(errs) > 0 {
		return errs
	}
	b, err := render.All(c, render.Env{P: p})
	if err != nil {
		return err
	}
	for _, f := range b.Files {
		dst := filepath.Join(*out, f.Path)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if err := os.WriteFile(dst, f.Content, 0o644); err != nil {
			return err
		}
		fmt.Println(dst)
	}
	for _, n := range b.Notes {
		fmt.Println("note:", n)
	}
	return nil
}

// ---------------------------------------------------------------- local socket clients

const cliSock = "/run/fr0ntier/cli.sock"

func dialDaemon() (net.Conn, error) {
	c, err := net.DialTimeout("unix", cliSock, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the fr0ntier daemon (%v) - is fr0ntier.service running?", err)
	}
	return c, nil
}

func cmdCLI(args []string) error {
	if len(args) > 0 { // one-shot: fr0ntier cli get system status
		return daemonExec(strings.Join(args, " "), os.Stdout)
	}
	c, err := dialDaemon()
	if err != nil {
		return err
	}
	defer c.Close()
	cols, rows := pty.GetSize(os.Stdin.Fd())
	fmt.Fprintf(c, "FR0NTIER/1 TERM %d %d %s\n", cols, rows, os.Getenv("USER"))
	restore, err := pty.MakeRaw(os.Stdin.Fd())
	if err == nil {
		defer restore()
	}
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			cc, rr := pty.GetSize(os.Stdin.Fd())
			fmt.Fprintf(c, "\x1b]777;resize;%d;%d\x07", cc, rr)
		}
	}()
	go func() { _, _ = io.Copy(c, os.Stdin) }()
	_, _ = io.Copy(os.Stdout, c)
	return nil
}

func daemonExec(command string, w io.Writer) error {
	c, err := dialDaemon()
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Fprintf(c, "FR0NTIER/1 EXEC %s\n", command)
	_, err = io.Copy(w, c)
	return err
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	root := fs.String("root", "", "filesystem root")
	fs.Parse(args)
	user := "admin"
	if fs.NArg() > 0 {
		user = fs.Arg(0)
	}
	pw := RandomPassword()
	if c, err := dialDaemon(); err == nil {
		defer c.Close()
		fmt.Fprintf(c, "FR0NTIER/1 PASSWD %s %s\n", user, pw)
		resp, _ := bufio.NewReader(c).ReadString('\n')
		if !strings.HasPrefix(resp, "OK") {
			return fmt.Errorf("%s", strings.TrimSpace(resp))
		}
	} else {
		am, err := auth.Open(paths.New(*root).EtcFile("users.json"))
		if err != nil {
			return err
		}
		if err := am.ForcePassword(user, pw); err != nil {
			return err
		}
	}
	fmt.Printf("New password for %s: %s\n(must be changed at next login)\n", user, pw)
	return nil
}

func cmdConsole(args []string) error {
	in := bufio.NewReader(os.Stdin)
	for {
		host, _ := os.Hostname()
		fmt.Printf("\n\033[1;32m  FR0NTIER\033[0m rescue console - %s - v%s\n\n", host, version.Version)
		_ = daemonExec("get system status", os.Stdout)
		fmt.Print(`
  1) Show interfaces and addresses     5) Roll back to a previous version
  2) Open fr0ntier CLI                    6) Restore factory configuration
  3) Reset an administrator password   7) Restart fr0ntier services
  4) Confirm pending commit            8) Reboot          9) Shell    0) Exit
  u) Updates (check, install, roll back)

  Select: `)
		line, err := in.ReadString('\n')
		if err != nil {
			return nil
		}
		ask := func(q string) string {
			fmt.Print(q)
			s, _ := in.ReadString('\n')
			return strings.TrimSpace(s)
		}
		switch strings.TrimSpace(line) {
		case "1":
			_ = daemonExec("get system interface", os.Stdout)
			c := exec.Command("ip", "-br", "addr")
			c.Stdout = os.Stdout
			_ = c.Run()
		case "2":
			_ = cmdCLI(nil)
		case "3":
			_ = cmdPasswd([]string{ask("  username [admin]: ")})
		case "4":
			_ = daemonExec("execute confirm", os.Stdout)
		case "5":
			_ = daemonExec("execute revision list", os.Stdout)
			if v := ask("  version to restore: "); v != "" {
				_ = daemonExec("execute rollback-now "+v, os.Stdout)
			}
		case "6":
			if ask("  type FACTORY to confirm: ") == "FACTORY" {
				_ = daemonExec("execute factoryreset-now", os.Stdout)
			}
		case "7":
			c := exec.Command("systemctl", "restart", "fr0ntier", "fr0ntier-dns")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			_ = c.Run()
		case "8":
			if ask("  reboot now? (y/n): ") == "y" {
				_ = exec.Command("systemctl", "reboot").Run()
			}
		case "9":
			c := exec.Command("/bin/bash", "-l")
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			_ = c.Run()
		case "u", "U":
			consoleUpdates(ask)
		case "0", "q", "exit":
			return nil
		}
	}
}

// consoleUpdates is the update entry of the rescue console.
func consoleUpdates(ask func(string) string) {
	_ = daemonExec("execute update check", os.Stdout)
	st := update.LoadState(paths.New(""))
	if st.Latest != nil && update.Compare(st.Latest.Version, version.Version) > 0 {
		if ask("  download and install "+st.Latest.Version+" now? (y/n): ") == "y" {
			_ = daemonExec("execute update download", os.Stdout)
			_ = daemonExec("execute update install", os.Stdout)
			fmt.Println("  the installation runs in the background: services restart and the previous version is restored if anything fails")
		}
		return
	}
	if b, err := os.ReadFile(paths.New("").StateFile("update", "rollback", "VERSION")); err == nil {
		if ask("  roll back to "+strings.TrimSpace(string(b))+"? (y/n): ") == "y" {
			if err := cmdUpdate([]string{"rollback", "-y"}); err != nil {
				fmt.Println("  rollback:", err)
			}
		}
	}
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	root := fs.String("root", "", "filesystem root")
	writeOnly := fs.Bool("write-only", false, "write files without reloading services (installer)")
	fs.Parse(args)
	p := paths.New(*root)
	if err := p.Ensure(); err != nil {
		return err
	}
	store, err := config.Open(p)
	if err != nil {
		return err
	}
	var run sysx.Runner = sysx.Exec{}
	if *root != "" {
		run = &sysx.Dry{}
	}
	eng := engine.New(store, p, run, logger("info"))
	var notes []string
	if *writeOnly {
		notes, err = eng.WriteOnly()
	} else {
		err = eng.Boot()
	}
	for _, n := range notes {
		fmt.Println("note:", n)
	}
	if err == nil {
		fmt.Println("configuration written")
	}
	return err
}
