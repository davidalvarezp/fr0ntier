// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/davidalvarezp/vixia/internal/analyze"
	"github.com/davidalvarezp/vixia/internal/auth"
	"github.com/davidalvarezp/vixia/internal/config"
	"github.com/davidalvarezp/vixia/internal/engine"
	"github.com/davidalvarezp/vixia/internal/hw"
	"github.com/davidalvarezp/vixia/internal/monitor"
	"github.com/davidalvarezp/vixia/internal/version"
)

// Env gives the CLI access to the firewall.
type Env struct {
	Store   *config.Store
	Engine  *engine.Engine
	Mon     *monitor.Monitor
	User    string
	Role    string
	Audit   func(user, cmd string)
	Backup  func() (string, error)
	Factory func(user string) error
}

// frame is one level of the config editing stack.
type frame struct {
	label  string
	typ    reflect.Type // struct type of the object being edited
	coll   bool         // collection level (edit/delete)
	key    string       // key field for collections
	autoID bool
	get    func() []any   // collection accessor
	set    func([]any)    // collection mutator
	obj    map[string]any // object being edited (item or singleton)
	path   string         // section path (top level)
	cfg    bool           // created by a "config" command
}

type Session struct {
	env   Env
	t     *Term
	hist  []string
	stack []*frame
	work  map[string]any // working copy of the candidate during `config`
	host  string
}

func NewSession(env Env, t *Term) *Session {
	h, _ := os.Hostname()
	if c := env.Store.Running(); c != nil {
		h = c.System.Hostname
	}
	return &Session{env: env, t: t, host: h}
}

func (s *Session) prompt() string {
	if len(s.stack) == 0 {
		return s.host + " # "
	}
	return fmt.Sprintf("%s (%s) # ", s.host, s.stack[len(s.stack)-1].label)
}

// Run is the interactive loop.
func (s *Session) Run(ctx context.Context) {
	w := s.t.Writer()
	fmt.Fprintf(w, "\x1b[1;32mVixia\x1b[0m %s | By dap (https://davidalvarezp.com) - type '?' for help, TAB to complete\n", version.Version)
	if p := s.env.Engine.Pending(); p != nil {
		fmt.Fprintf(w, "\x1b[33mCommit v%d awaits confirmation (auto-rollback at %s). Use: execute confirm\x1b[0m\n", p.Version, p.Deadline.Local().Format("15:04:05"))
	}
	for {
		line, ok := s.t.ReadLine(ctx, s.prompt(), &s.hist, s.complete, s.help, false)
		if !ok {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if s.env.Audit != nil {
			s.env.Audit(s.env.User, line)
		}
		var exit bool
		s.t.RunInterruptible(ctx, func(cctx context.Context) {
			exit = s.Exec(cctx, line, w)
		})
		if exit {
			return
		}
	}
}

// Tokenize splits a command line honouring quotes.
func Tokenize(line string) []string {
	var out []string
	var cur strings.Builder
	q := rune(0)
	has := false
	for _, r := range line {
		switch {
		case q != 0:
			if r == q {
				q = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			q, has = r, true
		case r == ' ' || r == '\t':
			if cur.Len() > 0 || has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 || has {
		out = append(out, cur.String())
	}
	return out
}

var errPerm = errors.New("permission denied for your role")

// Exec runs one command; returns true when the session should end.
func (s *Session) Exec(ctx context.Context, line string, w io.Writer) bool {
	args := Tokenize(line)
	if len(args) == 0 {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(w, "internal error: %v\n", r)
		}
	}()
	if len(s.stack) > 0 {
		if s.configCmd(ctx, args, w) {
			return false
		}
	}
	var err error
	switch args[0] {
	case "exit", "quit", "logout":
		if len(s.stack) > 0 {
			fmt.Fprintln(w, "leave configuration mode first (end / abort)")
			return false
		}
		return true
	case "help":
		s.printHelp(w)
	case "get":
		err = s.get(ctx, args[1:], w)
	case "show":
		err = s.show(args[1:], w)
	case "config":
		err = s.enterConfig(args[1:], w)
	case "diagnose", "diag":
		err = s.diagnose(ctx, args[1:], w)
	case "execute", "exec":
		err = s.execute(ctx, args[1:], w)
	default:
		err = fmt.Errorf("command parse error: unknown command %q (try 'help')", args[0])
	}
	if err != nil {
		fmt.Fprintf(w, "\x1b[31m%v\x1b[0m\n", err)
	}
	return false
}

func (s *Session) printHelp(w io.Writer) {
	fmt.Fprint(w, `Commands:
  get        system status | system performance | system interface | system arp
             router info routing-table all | router info gateway
             vpn status | dhcp lease | dns statistics | monitor alerts
  show       <section> [key] | full-configuration
  config     <section>   (then: edit <key> / set / unset / append / next / end / abort)
  diagnose   sniffer packet <iface> ['<filter>'] [count]
             sys top | sys session list [ip] | sys session stat | sys session clear
             firewall policy-lookup <src> <dst> <tcp|udp|icmp> [dport] [in-intf]
             firewall analyze | firewall ruleset | firewall counters
             hardware sysinfo | hardware temperature | hardware smart
             vpn wireguard | vpn ipsec | vpn openvpn
             dns stats | dns lookup <name> [type] | dns check <name> | dns cache-flush | dns blocklist-update
             netlink interface list | netlink neighbor | debug log [lines] | debug service <unit>
  execute    ping <host> [count] | ping6 <host> | traceroute <host> | nslookup <name>
             commit [confirm <minutes>] [comment...] | confirm | discard | diff
             revision list | revision diff <a> <b> | rollback <version> | load-revision <version>
             backup | reboot | shutdown | factoryreset | shell
  exit
`)
}

// ---------------------------------------------------------------- sections

func cliSections() []config.Section {
	var out []config.Section
	for _, s := range config.Sections {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CLI < out[j].CLI })
	return out
}

// matchSection finds the longest CLI section path prefix of args.
func matchSection(args []string) (config.Section, int, bool) {
	best, n := config.Section{}, 0
	for _, s := range config.Sections {
		w := strings.Fields(s.CLI)
		if len(w) <= len(args) && len(w) > n && strings.Join(args[:len(w)], " ") == s.CLI {
			best, n = s, len(w)
		}
	}
	return best, n, n > 0
}

func walkMap(m map[string]any, path string) (map[string]any, string) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		cur, _ = cur[p].(map[string]any)
	}
	return cur, parts[len(parts)-1]
}

func (s *Session) enterConfig(args []string, w io.Writer) error {
	if !auth.Can(s.env.Role, "write") {
		return errPerm
	}
	sec, n, ok := matchSection(args)
	if !ok || n != len(args) {
		return fmt.Errorf("unknown configuration section %q", strings.Join(args, " "))
	}
	if l := s.env.Store.Lock(); l != nil && l.User != s.env.User {
		return fmt.Errorf("candidate is locked by %s", l.User)
	}
	s.work = config.ToMap(s.env.Store.Candidate())
	t, _ := config.ElemType(sec.Path)
	parent, last := walkMap(s.work, sec.Path)
	f := &frame{label: sec.CLI, typ: t, path: sec.Path, cfg: true}
	if sec.Collection {
		f.coll, f.key, f.autoID = true, sec.Key, sec.AutoID
		f.get = func() []any { a, _ := parent[last].([]any); return a }
		f.set = func(a []any) { parent[last] = a }
	} else {
		f.obj, _ = parent[last].(map[string]any)
		f.label = strings.Fields(sec.CLI)[len(strings.Fields(sec.CLI))-1]
	}
	s.stack = []*frame{f}
	return nil
}

func keyOf(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case string:
		return x
	}
	return fmt.Sprint(v)
}
