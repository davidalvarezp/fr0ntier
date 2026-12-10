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
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/api"
	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/cli"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/monitor"
	"github.com/davidalvarezp/fr0ntier/internal/paths"
	"github.com/davidalvarezp/fr0ntier/internal/render"
	"github.com/davidalvarezp/fr0ntier/internal/sysx"
	"github.com/davidalvarezp/fr0ntier/internal/update"
	"github.com/davidalvarezp/fr0ntier/internal/version"
	"github.com/davidalvarezp/fr0ntier/internal/vpnauth"
	"github.com/davidalvarezp/fr0ntier/packaging/keys"
)

// sdNotify implements the systemd notification protocol (READY, WATCHDOG).
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(state))
}

func demoConfig(p *paths.Paths, log *slog.Logger) error {
	c, err := config.Init(config.InitOptions{Hostname: "fr0ntier-dev", Preset: "router", Timezone: "Europe/Madrid", NICs: []config.NIC{
		{Name: "port1", MAC: "dc:a6:32:00:00:01"}, {Name: "port2", MAC: "00:e0:4c:68:00:02"}, {Name: "wifi1", MAC: "dc:a6:32:00:00:03", WiFi: true}}})
	if err != nil {
		return err
	}
	priv, pub, _ := render.GenerateWGKey()
	_, ppub, _ := render.GenerateWGKey()
	c.WireGuard = append(c.WireGuard, config.WGTunnel{Name: "wg0", Enabled: true, Description: "Road warriors", PrivateKey: priv, ListenPort: 51820,
		Addresses: []string{"10.66.0.1/24"}, MTU: 1420, Role: "vpn", AllowAccess: []string{"ping", "dns"}, PublicHost: "vpn.example.org",
		Peers: []config.WGPeer{{Name: "phone", Enabled: true, PublicKey: ppub, AllowedIPs: []string{"10.66.0.2/32"}, Keepalive: 25}}})
	_ = pub
	c.System.Admin.TrustedHosts = []string{"192.168.0.0/16", "10.0.0.0/8", "127.0.0.1"}
	c.Zones = append(c.Zones, config.Zone{Name: "VPN", Interfaces: []string{"wg0"}, IntraZone: "deny"})
	c.Addresses = append(c.Addresses, config.Address{Name: "nas", Type: "subnet", Value: "192.168.10.5", Description: "File server"},
		config.Address{Name: "printers", Type: "range", Value: "192.168.10.20-192.168.10.29"})
	c.Policies = append([]config.Policy{{ID: 3, Name: "Block-IoT-DNS-bypass", Enabled: true, SrcIntf: []string{"LAN"}, DstIntf: []string{"WAN"},
		SrcAddr: []string{"printers"}, DstAddr: []string{"all"}, Service: []string{"DNS", "DOT"}, Schedule: "always", Action: "deny", Log: true}}, c.Policies...)
	c.Policies = append(c.Policies, config.Policy{ID: 2, Name: "VPN-to-LAN", Enabled: true, SrcIntf: []string{"VPN"}, DstIntf: []string{"LAN"},
		SrcAddr: []string{"all"}, DstAddr: []string{"nas"}, Service: []string{"SMB", "HTTPS", "PING"}, Schedule: "always", Action: "accept", Log: true})
	c.NAT.DNAT = append(c.NAT.DNAT, config.DNATRule{ID: 1, Name: "nas-https", Enabled: true, InIntf: []string{"WAN"}, Protocol: "tcp",
		ExtPort: "8443", IntAddress: "192.168.10.5", IntPort: "443", AutoPolicy: true, Log: true, SrcAddr: []string{}})
	c.DHCP.StaticLeases = append(c.DHCP.StaticLeases, config.StaticLease{Name: "nas", MAC: "00:11:32:aa:bb:cc", IP: "192.168.10.5"})
	c.DNS.Records = append(c.DNS.Records, config.DNSRecord{ID: 1, Name: "nas", Type: "A", Value: "192.168.10.5", TTL: 300})
	// remote access with users, groups and two-factor authentication
	c.UserGroups = []config.UserGroup{{Name: "it-admins", Description: "IT administrators"}, {Name: "sales", Description: "Sales team"}}
	c.Users = []config.User{
		{Name: "ana.garcia", Enabled: true, FullName: "Ana García", Email: "ana@example.org", Password: auth.HashPassword("Demo-user-2026"),
			TwoFactor: "totp", TOTPSecret: auth.NewTOTPSecret(), Groups: []string{"it-admins"}},
		{Name: "bob", Enabled: true, FullName: "Bob Smith", Email: "bob@example.org", Password: auth.HashPassword("Demo-user-2026"),
			TwoFactor: "totp", TOTPSecret: auth.NewTOTPSecret(), Groups: []string{"sales"}, Expires: "2027-06-30"},
	}
	c.OpenVPN = append(c.OpenVPN, config.OpenVPN{Name: "ovpn1", Enabled: true, Mode: "server", Description: "Remote access", Proto: "udp", Port: 1194,
		Network: "10.8.0.0/24", PushRoutes: []string{"192.168.10.0/24"}, PushDNS: true, Cipher: "AES-256-GCM", PublicHost: "vpn.example.org",
		MaxClients: 32, Role: "vpn", Auth: "certificate+password", UserGroups: []string{"it-admins", "sales"}, SessionHours: 8,
		Clients: []config.OpenVPNClient{}})
	c.Zones[len(c.Zones)-1].Interfaces = append(c.Zones[len(c.Zones)-1].Interfaces, "ovpn1")
	c.Policies = append(c.Policies, config.Policy{ID: 4, Name: "Sales-to-NAS", Enabled: true, SrcIntf: []string{"VPN"}, DstIntf: []string{"LAN"},
		SrcAddr: []string{"all"}, DstAddr: []string{"nas"}, Service: []string{"HTTPS", "SMB"}, Schedule: "always", Action: "accept", Log: true,
		Groups: []string{"sales"}})
	// reverse proxy
	c.Proxy.Settings = config.ProxySettings{Enabled: true, Interfaces: []string{"WAN"}, HTTPPort: 80, HTTPSPort: 443, ACMEEmail: "admin@example.org"}
	c.Proxy.Hosts = []config.ProxyHost{
		{Name: "nextcloud", Enabled: true, Description: "Files on the NAS", Domains: []string{"cloud.example.org"}, Upstreams: []string{"http://192.168.10.5:8080"},
			Balance: "round_robin", TLS: "acme", ForceHTTPS: true, HSTS: true, HTTP2: true, WebSockets: true, MaxBodyMB: 1024, TimeoutSec: 300,
			AllowFrom: []string{}, BasicAuth: []string{}, Headers: []string{}},
		{Name: "grafana", Enabled: true, Description: "Dashboards", Domains: []string{"grafana.example.org"}, Upstreams: []string{"http://192.168.10.30:3000"},
			Balance: "round_robin", TLS: "acme", ForceHTTPS: true, HSTS: true, HTTP2: true, WebSockets: true, MaxBodyMB: 100, TimeoutSec: 60,
			AllowFrom: []string{"192.168.0.0/16"}, BasicAuth: []string{}, Headers: []string{}},
	}
	if err := config.Initialise(p, c, "installer"); err != nil {
		return err
	}
	am, err := auth.Open(p.EtcFile("users.json"))
	if err != nil {
		return err
	}
	if err := am.CreateUser("admin", auth.RoleSuper, "Fr0ntierDemo!2026", "development account", false, true); err != nil {
		return err
	}
	log.Warn("development mode: demo configuration created", "user", "admin", "password", "Fr0ntierDemo!2026")
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	root := fs.String("root", "", "filesystem root prefix (dry-run sandbox)")
	dev := fs.Bool("dev", false, "development mode: dry-run, sandbox root, demo configuration")
	listen := fs.String("listen", "", "override HTTPS listen address")
	lv := fs.String("log-level", "info", "debug | info | warn")
	fs.Parse(args)
	log := logger(*lv)
	if *dev && *root == "" {
		*root = "./.fr0ntier-dev"
	}
	p := paths.New(*root)
	if err := p.Ensure(); err != nil {
		return err
	}
	var run sysx.Runner = sysx.Exec{}
	if *dev || *root != "" {
		f, _ := os.OpenFile(p.RunFile("dryrun.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		run = &sysx.Dry{Log: f}
		log.Warn("DRY-RUN: no system command is executed, files are rendered under " + *root)
	}
	if !config.Exists(p) {
		if !*dev {
			return errors.New("no configuration found: run `fr0ntier init` (install.sh does it for you)")
		}
		if err := demoConfig(p, log); err != nil {
			return err
		}
	}
	store, err := config.Open(p)
	if err != nil {
		return err
	}
	am, err := auth.Open(p.EtcFile("users.json"))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mon := monitor.New(p, log, run.DryRun())
	eng := engine.New(store, p, run, log)
	srv := &api.Server{P: p, Store: store, Engine: eng, Auth: am, Mon: mon, Log: log, Run: run, Listen: *listen}
	srv.Backup = func() (string, error) { return writeBackup(p, srv) }
	srv.Factory = func(user string) error { return factoryReset(p, store, eng, user) }
	eng.OnEvent(func(kind string, f map[string]any) {
		f["action"] = kind
		if _, ok := f["severity"]; !ok {
			f["severity"] = "info"
			if strings.Contains(kind, "rollback") || strings.Contains(kind, "failed") {
				f["severity"] = "warning"
			}
		}
		mon.Publish(monitor.NewEvent("audit", f))
	})
	vpn := vpnauth.New(p, run, log)
	vpn.Publish = func(stream string, f map[string]any) { mon.Publish(monitor.NewEvent(stream, f)) }
	vpn.Start(ctx)
	srv.VPN = vpn
	upd := update.New(p, run, log, version.Version, version.Edition(), keys.ReleaseSigning)
	upd.Publish = func(f map[string]any) { mon.Publish(monitor.NewEvent("system", f)) }
	upd.Configure(store.Running())
	srv.Update = upd
	eng.OnApply(upd.Configure)
	eng.OnApply(mon.Configure)
	eng.OnApply(srv.Configure)
	eng.OnApply(vpn.Configure)

	running := store.Running()
	mon.Configure(running)
	if err := eng.Boot(); err != nil {
		log.Error("applying the running configuration at boot failed - the web interface stays available to fix it", "err", err)
	}
	vpn.Configure(store.Running())
	mon.Start(ctx)
	eng.StartFQDN(ctx)
	if err := srv.Start(store.Running()); err != nil {
		return err
	}
	go cliSocket(ctx, p, srv, log)
	mon.Publish(monitor.NewEvent("system", map[string]any{"event": "started", "version": version.Version, "severity": "info"}))
	upd.ReportLast()
	upd.Start(ctx)
	sdNotify("READY=1\nSTATUS=fr0ntier " + version.Version + " running")
	wd := time.NewTicker(20 * time.Second)
	defer wd.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			sdNotify("STOPPING=1")
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			srv.Shutdown(sctx)
			cancel()
			_ = mon.DB.Save()
			mon.Logs.Flush()
			return nil
		case <-wd.C:
			sdNotify("WATCHDOG=1")
		}
	}
}

func writeBackup(p *paths.Paths, srv *api.Server) (string, error) {
	b, err := srv.BackupArchive()
	if err != nil {
		return "", err
	}
	dir := p.StateFile("backups")
	name := filepath.Join(dir, "fr0ntier-backup-"+time.Now().Format("20060102-150405")+".tar.gz")
	if err := sysx.WriteAtomic(name, b, 0o600); err != nil {
		return "", err
	}
	files, _ := filepath.Glob(filepath.Join(dir, "fr0ntier-backup-*.tar.gz"))
	sort.Strings(files)
	for len(files) > 10 {
		os.Remove(files[0])
		files = files[1:]
	}
	return name, nil
}

func factoryReset(p *paths.Paths, store *config.Store, eng *engine.Engine, user string) error {
	b, err := os.ReadFile(p.EtcFile("factory.json"))
	if err != nil {
		return fmt.Errorf("factory configuration not found: %w", err)
	}
	c, err := config.Parse(b)
	if err != nil {
		return err
	}
	if errs, err := store.ReplaceCandidate(user, c, "factory-reset"); err != nil || len(errs) > 0 {
		if err == nil {
			err = errs
		}
		return err
	}
	_, err = eng.Commit(engine.CommitOptions{User: user, Comment: "factory reset"})
	return err
}

var reResize = regexp.MustCompile(`\x1b\]777;resize;(\d+);(\d+)\x07`)

// cliSocket serves the local CLI (root only) used by `fr0ntier cli` and `fr0ntier console`.
func cliSocket(ctx context.Context, p *paths.Paths, srv *api.Server, log *slog.Logger) {
	path := p.RunFile("cli.sock")
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		log.Warn("cli socket", "err", err)
		return
	}
	_ = os.Chmod(path, 0o600)
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go handleCLIConn(ctx, c, srv)
	}
}

func handleCLIConn(ctx context.Context, c net.Conn, srv *api.Server) {
	defer c.Close()
	if uc, ok := c.(*net.UnixConn); ok {
		if raw, err := uc.SyscallConn(); err == nil {
			var cred *syscall.Ucred
			_ = raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
			if cred == nil || cred.Uid != 0 {
				fmt.Fprintln(c, "ERR root required")
				return
			}
		}
	}
	br := bufio.NewReader(c)
	hdr, err := br.ReadString('\n')
	if err != nil {
		return
	}
	f := strings.Fields(strings.TrimSpace(hdr))
	if len(f) < 2 || f[0] != "FR0NTIER/1" {
		fmt.Fprintln(c, "ERR bad protocol")
		return
	}
	user := "root@console"
	env := srv.CLIEnv(user, auth.RoleSuper)
	switch f[1] {
	case "PASSWD":
		if len(f) != 4 {
			fmt.Fprintln(c, "ERR usage")
			return
		}
		if err := srv.Auth.ForcePassword(f[2], f[3]); err != nil {
			fmt.Fprintln(c, "ERR "+err.Error())
			return
		}
		srv.Mon.Publish(monitor.NewEvent("audit", map[string]any{"action": "password-reset-console", "target": f[2], "user": user, "severity": "warning"}))
		fmt.Fprintln(c, "OK")
	case "EXEC":
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(hdr), "FR0NTIER/1 EXEC"))
		env.Audit(user, line)
		switch {
		case strings.HasPrefix(line, "execute rollback-now "):
			v, _ := strconv.Atoi(strings.TrimPrefix(line, "execute rollback-now "))
			if res, err := srv.Engine.Rollback(user, v); err != nil {
				fmt.Fprintln(c, "error:", err)
			} else {
				fmt.Fprintf(c, "rolled back: running v%d\n", res.Version.ID)
			}
		case line == "execute factoryreset-now":
			if err := srv.Factory(user); err != nil {
				fmt.Fprintln(c, "error:", err)
			} else {
				fmt.Fprintln(c, "factory configuration applied")
			}
		default:
			out := cli.RunOnce(ctx, env, line)
			c.Write([]byte(out))
		}
	case "TERM":
		cols, rows := 80, 24
		if len(f) >= 4 {
			cols, _ = strconv.Atoi(f[2])
			rows, _ = strconv.Atoi(f[3])
		}
		in := make(chan []byte, 64)
		term := cli.NewTerm(in, c, cols, rows)
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			defer close(in)
			buf := make([]byte, 4096)
			for {
				n, err := br.Read(buf)
				if err != nil {
					cancel()
					return
				}
				data := append([]byte{}, buf[:n]...)
				for _, m := range reResize.FindAllSubmatch(data, -1) {
					cc, _ := strconv.Atoi(string(m[1]))
					rr, _ := strconv.Atoi(string(m[2]))
					term.Resize(cc, rr)
				}
				data = reResize.ReplaceAll(data, nil)
				if len(data) > 0 {
					select {
					case in <- data:
					case <-cctx.Done():
						return
					}
				}
			}
		}()
		cli.NewSession(env, term).Run(cctx)
	default:
		fmt.Fprintln(c, "ERR unknown mode")
	}
}
