// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

	"github.com/davidalvarezp/fr0ntier/internal/analyze"
	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/engine"
	"github.com/davidalvarezp/fr0ntier/internal/hw"
	"github.com/davidalvarezp/fr0ntier/internal/monitor"
	"github.com/davidalvarezp/fr0ntier/internal/update"
	"github.com/davidalvarezp/fr0ntier/internal/version"
	"github.com/davidalvarezp/fr0ntier/internal/vpnauth"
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
	VPN     *vpnauth.Manager // OpenVPN users and sessions (nil in tests)
	Update  *update.Manager  // built-in updater (nil in tests)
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
	fmt.Fprintf(w, "\x1b[1;32mfr0ntier\x1b[0m %s | %s - type '?' for help, TAB to complete\n", version.Version, version.Attribution)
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
  get        system status | system performance | system interface | system arp | system update
             router info routing-table all | router info gateway
             vpn status | vpn sessions | user status | proxy certificates
             dhcp lease | dns statistics | monitor alerts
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
             vpn disconnect <server> <session-id> | user unlock <name>
             update check | update download | update install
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

// configCmd handles commands valid inside config mode; false = not handled.
func (s *Session) configCmd(ctx context.Context, args []string, w io.Writer) bool {
	f := s.stack[len(s.stack)-1]
	fail := func(e string, a ...any) bool { fmt.Fprintf(w, "\x1b[31m"+e+"\x1b[0m\n", a...); return true }
	switch args[0] {
	case "edit":
		if !f.coll {
			return fail("edit is only valid in a table")
		}
		if len(args) != 2 {
			return fail("usage: edit <%s>", f.key)
		}
		key := args[1]
		arr := f.get()
		var item map[string]any
		for _, it := range arr {
			if m, ok := it.(map[string]any); ok && keyOf(m[f.key]) == key {
				item = m
			}
		}
		if item == nil {
			if f.autoID && key == "0" {
				max := 0
				for _, it := range arr {
					if n, err := strconv.Atoi(keyOf(it.(map[string]any)[f.key])); err == nil && n > max {
						max = n
					}
				}
				key = strconv.Itoa(max + 1)
			}
			if f.path != "" {
				item = config.Template(f.path)
			} else {
				item = zeroMap(f.typ)
			}
			if f.autoID {
				n, _ := strconv.Atoi(key)
				item[f.key] = n
			} else {
				item[f.key] = key
			}
			f.set(append(arr, item))
			fmt.Fprintf(w, "new entry '%s' added\n", key)
		}
		s.stack = append(s.stack, &frame{label: key, typ: f.typ, obj: item, path: f.path})
	case "delete":
		if !f.coll || len(args) != 2 {
			return fail("usage: delete <%s>", f.key)
		}
		arr := f.get()
		for i, it := range arr {
			if keyOf(it.(map[string]any)[f.key]) == args[1] {
				f.set(append(arr[:i:i], arr[i+1:]...))
				return true
			}
		}
		return fail("entry not found: %s", args[1])
	case "move":
		if !f.coll || len(args) != 4 || (args[2] != "before" && args[2] != "after") {
			return fail("usage: move <key> before|after <key>")
		}
		arr := f.get()
		idx, ref := -1, -1
		for i, it := range arr {
			k := keyOf(it.(map[string]any)[f.key])
			if k == args[1] {
				idx = i
			}
		}
		if idx < 0 {
			return fail("entry not found: %s", args[1])
		}
		it := arr[idx]
		arr = append(arr[:idx:idx], arr[idx+1:]...)
		for i, x := range arr {
			if keyOf(x.(map[string]any)[f.key]) == args[3] {
				ref = i
			}
		}
		if ref < 0 {
			return fail("entry not found: %s", args[3])
		}
		if args[2] == "after" {
			ref++
		}
		arr = append(arr[:ref], append([]any{it}, arr[ref:]...)...)
		f.set(arr)
	case "set", "unset", "append", "unselect":
		if f.coll {
			return fail("use 'edit <%s>' first", f.key)
		}
		if len(args) < 2 || (args[0] != "unset" && len(args) < 3) {
			return fail("usage: %s <field> <value...>", args[0])
		}
		if err := setField(f, args[0], args[1], args[2:]); err != nil {
			return fail("%v", err)
		}
	case "config":
		if f.coll || len(args) != 2 {
			return fail("usage: config <table-field> (inside an entry)")
		}
		ft, ok := config.FieldType(f.typ, args[1])
		if !ok || ft.Kind() != reflect.Slice || ft.Elem().Kind() != reflect.Struct {
			return fail("%s is not a table", args[1])
		}
		obj, field := f.obj, args[1]
		s.stack = append(s.stack, &frame{label: field, typ: ft.Elem(), coll: true, key: "name", cfg: true,
			get: func() []any { a, _ := obj[field].([]any); return a },
			set: func(a []any) { obj[field] = a }})
	case "show", "get":
		if len(args) > 1 && args[1] != "full" {
			return false
		}
		if f.coll {
			for _, it := range f.get() {
				printItem(w, it.(map[string]any), f.typ, f.key, 1, args[0] == "get" || len(args) > 1)
			}
		} else {
			printObject(w, f.obj, f.typ, 1, args[0] == "get" || len(args) > 1, f.path)
		}
	case "next":
		if f.coll || len(s.stack) < 2 {
			return fail("next is only valid inside an entry")
		}
		if errs := s.validateWork(); len(errs) > 0 && len(s.stack) == 2 {
			for _, e := range errs {
				fmt.Fprintf(w, "\x1b[33m  %s\x1b[0m\n", e.Error())
			}
			return fail("entry not saved: fix the errors above (or 'abort')")
		}
		s.stack = s.stack[:len(s.stack)-1]
	case "end":
		for len(s.stack) > 0 {
			top := s.stack[len(s.stack)-1]
			if len(s.stack) > 1 && top.cfg {
				s.stack = s.stack[:len(s.stack)-1]
				return true
			}
			if len(s.stack) == 1 {
				c, err := config.FromMap(s.work)
				if err != nil {
					return fail("%v", err)
				}
				errs, err := s.env.Store.ReplaceCandidate(s.env.User, c, "cli")
				if err != nil {
					return fail("%v", err)
				}
				if len(errs) > 0 {
					for _, e := range errs {
						fmt.Fprintf(w, "\x1b[33m  %s\x1b[0m\n", e.Error())
					}
					return fail("configuration not applied to the candidate; fix the errors or 'abort'")
				}
				if s.env.Store.Dirty() {
					fmt.Fprintln(w, "candidate updated - run 'execute commit' to apply")
				}
			}
			s.stack = s.stack[:len(s.stack)-1]
		}
		s.work = nil
	case "abort":
		s.stack, s.work = nil, nil
		fmt.Fprintln(w, "changes discarded")
	default:
		return false
	}
	return true
}

func (s *Session) validateWork() config.Errors {
	c, err := config.FromMap(s.work)
	if err != nil {
		return config.Errors{{Path: "*", Msg: err.Error()}}
	}
	return config.Validate(c)
}

func zeroMap(t reflect.Type) map[string]any {
	z := reflect.New(t).Elem()
	b, _ := json.Marshal(z.Interface())
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	_ = d.Decode(&m)
	if f, ok := t.FieldByName("Enabled"); ok && f.Type.Kind() == reflect.Bool {
		m["enabled"] = true
	}
	for k, v := range m {
		if v == nil {
			m[k] = []any{}
		}
	}
	return m
}

func setField(f *frame, op, field string, vals []string) error {
	ft, ok := config.FieldType(f.typ, field)
	if !ok {
		return fmt.Errorf("unknown field %q (try 'get' to list fields)", field)
	}
	parts := strings.Split(field, ".")
	obj := f.obj
	for _, p := range parts[:len(parts)-1] {
		nx, ok := obj[p].(map[string]any)
		if !ok {
			nx = map[string]any{}
			obj[p] = nx
		}
		obj = nx
	}
	last := parts[len(parts)-1]
	if op == "unset" {
		switch ft.Kind() {
		case reflect.Slice:
			obj[last] = []any{}
		case reflect.Bool:
			obj[last] = false
		case reflect.Int, reflect.Float64:
			obj[last] = 0
		default:
			obj[last] = ""
		}
		return nil
	}
	switch ft.Kind() {
	case reflect.String:
		obj[last] = strings.Join(vals, " ")
	case reflect.Int:
		n, err := strconv.Atoi(vals[0])
		if err != nil {
			return fmt.Errorf("%s expects an integer", field)
		}
		obj[last] = n
	case reflect.Float64:
		n, err := strconv.ParseFloat(vals[0], 64)
		if err != nil {
			return fmt.Errorf("%s expects a number", field)
		}
		obj[last] = n
	case reflect.Bool:
		switch strings.ToLower(vals[0]) {
		case "enable", "true", "yes", "on", "1":
			obj[last] = true
		case "disable", "false", "no", "off", "0":
			obj[last] = false
		default:
			return fmt.Errorf("%s expects enable|disable", field)
		}
	case reflect.Slice:
		if ft.Elem().Kind() != reflect.String {
			return fmt.Errorf("%s is a table: use 'config %s'", field, field)
		}
		cur := []any{}
		if a, ok := obj[last].([]any); ok && op != "set" {
			cur = a
		}
		switch op {
		case "set", "append":
			for _, v := range vals {
				cur = append(cur, v)
			}
		case "unselect":
			rm := map[string]bool{}
			for _, v := range vals {
				rm[v] = true
			}
			var n []any
			for _, v := range cur {
				if !rm[fmt.Sprint(v)] {
					n = append(n, v)
				}
			}
			cur = n
			if cur == nil {
				cur = []any{}
			}
		}
		obj[last] = cur
	default:
		return fmt.Errorf("%s cannot be set directly", field)
	}
	return nil
}

// ---------------------------------------------------------------- printing

func fmtValue(v any) string {
	switch x := v.(type) {
	case []any:
		var p []string
		for _, e := range x {
			p = append(p, quoteIf(fmt.Sprint(e)))
		}
		return strings.Join(p, " ")
	case bool:
		if x {
			return "enable"
		}
		return "disable"
	case string:
		return quoteIf(x)
	default:
		return fmt.Sprint(x)
	}
}

func quoteIf(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"'") {
		return strconv.Quote(s)
	}
	return s
}

func isZero(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case json.Number:
		return x.String() == "0"
	case []any:
		return len(x) == 0
	case map[string]any:
		for _, e := range x {
			if !isZero(e) {
				return false
			}
		}
		return true
	}
	return false
}

var secretKeys = map[string]bool{"psk": true, "private_key": true, "preshared_key": true, "password": true, "token": true, "totp_secret": true}

func printObject(w io.Writer, m map[string]any, t reflect.Type, depth int, all bool, path string) {
	ind := strings.Repeat("    ", depth)
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		name := strings.Split(sf.Tag.Get("json"), ",")[0]
		if path != "" {
			if _, sub := config.SectionByPath(path + "." + name); sub {
				continue
			}
		}
		v := m[name]
		if !all && isZero(v) && sf.Type.Kind() != reflect.Bool {
			continue
		}
		if !all && sf.Type.Kind() == reflect.Bool && v == false {
			if name != "enabled" {
				continue
			}
		}
		switch {
		case sf.Type.Kind() == reflect.Struct:
			sub, _ := v.(map[string]any)
			if !all && isZero(sub) {
				continue
			}
			fmt.Fprintf(w, "%sconfig %s\n", ind, name)
			printObject(w, sub, sf.Type, depth+1, all, "")
			fmt.Fprintf(w, "%send\n", ind)
		case sf.Type.Kind() == reflect.Slice && sf.Type.Elem().Kind() == reflect.Struct:
			arr, _ := v.([]any)
			if len(arr) == 0 && !all {
				continue
			}
			fmt.Fprintf(w, "%sconfig %s\n", ind, name)
			for _, it := range arr {
				printItem(w, it.(map[string]any), sf.Type.Elem(), "name", depth+1, all)
			}
			fmt.Fprintf(w, "%send\n", ind)
		default:
			val := fmtValue(v)
			if secretKeys[name] && !isZero(v) {
				val = "ENC ******"
			}
			fmt.Fprintf(w, "%sset %s %s\n", ind, name, val)
		}
	}
}

func printItem(w io.Writer, m map[string]any, t reflect.Type, key string, depth int, all bool) {
	ind := strings.Repeat("    ", depth)
	k := keyOf(m[key])
	if _, isStr := m[key].(string); isStr {
		k = strconv.Quote(k) // appliance style: edit "name", edit 3
	}
	fmt.Fprintf(w, "%sedit %s\n", ind, k)
	cp := map[string]any{}
	for k, v := range m {
		if k != key {
			cp[k] = v
		}
	}
	printObject(w, cp, t, depth+1, all, "")
	fmt.Fprintf(w, "%snext\n", ind)
}

func (s *Session) show(args []string, w io.Writer) error {
	cand := config.ToMap(s.env.Store.Candidate())
	if len(args) == 0 || args[0] == "full-configuration" {
		for _, sec := range config.Sections {
			s.showSection(w, cand, sec, "", len(args) > 0)
		}
		return nil
	}
	sec, n, ok := matchSection(args)
	if !ok {
		return fmt.Errorf("unknown section %q", strings.Join(args, " "))
	}
	key := ""
	if n < len(args) {
		key = args[n]
	}
	s.showSection(w, cand, sec, key, false)
	return nil
}

func (s *Session) showSection(w io.Writer, m map[string]any, sec config.Section, key string, all bool) {
	parent, last := walkMap(m, sec.Path)
	t, _ := config.ElemType(sec.Path)
	fmt.Fprintf(w, "config %s\n", sec.CLI)
	if sec.Collection {
		arr, _ := parent[last].([]any)
		for _, it := range arr {
			im := it.(map[string]any)
			if key == "" || keyOf(im[sec.Key]) == key {
				printItem(w, im, t, sec.Key, 1, all)
			}
		}
	} else {
		obj, _ := parent[last].(map[string]any)
		printObject(w, obj, t, 1, all, sec.Path)
	}
	fmt.Fprintln(w, "end")
}

// ---------------------------------------------------------------- completion & help

var commandTree = map[string][]string{
	"":                              {"config", "diagnose", "execute", "exit", "get", "help", "show"},
	"get":                           {"dhcp", "dns", "monitor", "proxy", "router", "system", "user", "vpn"},
	"get user":                      {"status"},
	"get proxy":                     {"certificates"},
	"get system":                    {"arp", "interface", "performance", "status", "update"},
	"get router":                    {"info"},
	"get router info":               {"gateway", "routing-table"},
	"get router info routing-table": {"all"},
	"get vpn":                       {"sessions", "status"},
	"get dhcp":                      {"lease"},
	"get dns":                       {"statistics"},
	"get monitor":                   {"alerts"},
	"diagnose":                      {"debug", "dns", "firewall", "hardware", "netlink", "sniffer", "sys", "vpn"},
	"diagnose sniffer":              {"packet"},
	"diagnose sys":                  {"session", "top"},
	"diagnose sys session":          {"clear", "list", "stat"},
	"diagnose firewall":             {"analyze", "counters", "policy-lookup", "ruleset"},
	"diagnose hardware":             {"smart", "sysinfo", "temperature"},
	"diagnose vpn":                  {"ipsec", "openvpn", "wireguard"},
	"diagnose dns":                  {"blocklist-update", "cache-flush", "check", "lookup", "stats"},
	"diagnose netlink":              {"interface", "neighbor"},
	"diagnose netlink interface":    {"list"},
	"diagnose debug":                {"log", "service"},
	"execute":                       {"backup", "commit", "confirm", "diff", "discard", "factoryreset", "load-revision", "nslookup", "ping", "ping6", "reboot", "revision", "rollback", "shell", "shutdown", "traceroute", "update", "user", "vpn"},
	"execute update":                {"check", "download", "install"},
	"execute vpn":                   {"disconnect"},
	"execute user":                  {"unlock"},
	"execute revision":              {"diff", "list"},
	"execute commit":                {"confirm"},
}

func (s *Session) candidates(line string) []string {
	words := Tokenize(line)
	if len(s.stack) > 0 {
		f := s.stack[len(s.stack)-1]
		if len(words) == 0 || (len(words) == 1 && !strings.HasSuffix(line, " ")) {
			if f.coll {
				return []string{"abort", "delete", "edit", "end", "get", "move", "show"}
			}
			return []string{"abort", "append", "config", "end", "get", "next", "set", "show", "unselect", "unset"}
		}
		switch words[0] {
		case "edit", "delete", "move":
			if f.coll {
				var keys []string
				for _, it := range f.get() {
					keys = append(keys, keyOf(it.(map[string]any)[f.key]))
				}
				if words[0] == "move" && len(words) >= 2 && (len(words) > 2 || strings.HasSuffix(line, " ")) && len(words) <= 3 {
					if len(words) == 2 || (len(words) == 3 && !strings.HasSuffix(line, " ")) {
						return []string{"after", "before"}
					}
				}
				return keys
			}
		case "set", "unset", "append", "unselect":
			if !f.coll && (len(words) == 1 || (len(words) == 2 && !strings.HasSuffix(line, " "))) {
				return fieldPaths(f.typ, "")
			}
			if len(words) >= 2 {
				if ft, ok := config.FieldType(f.typ, words[1]); ok && ft.Kind() == reflect.Bool {
					return []string{"disable", "enable"}
				}
				return s.valueHints(words[1])
			}
		case "config":
			var out []string
			for i := 0; i < f.typ.NumField(); i++ {
				sf := f.typ.Field(i)
				if sf.Type.Kind() == reflect.Slice && sf.Type.Elem().Kind() == reflect.Struct {
					out = append(out, strings.Split(sf.Tag.Get("json"), ",")[0])
				}
			}
			return out
		}
		return nil
	}
	ctxWords := words
	if !strings.HasSuffix(line, " ") && len(ctxWords) > 0 {
		ctxWords = ctxWords[:len(ctxWords)-1]
	}
	k := strings.Join(ctxWords, " ")
	if len(ctxWords) >= 1 && (ctxWords[0] == "config" || ctxWords[0] == "show") {
		prefix := strings.Join(ctxWords[1:], " ")
		seen := map[string]bool{}
		var out []string
		if ctxWords[0] == "show" && len(ctxWords) == 1 {
			out = append(out, "full-configuration")
		}
		for _, sec := range cliSections() {
			w := strings.Fields(sec.CLI)
			pw := strings.Fields(prefix)
			if len(pw) < len(w) && strings.Join(w[:len(pw)], " ") == prefix {
				if nx := w[len(pw)]; !seen[nx] {
					seen[nx] = true
					out = append(out, nx)
				}
			}
		}
		return out
	}
	if opts, ok := commandTree[k]; ok {
		return opts
	}
	if k == "diagnose sniffer packet" || k == "diagnose sys session list" {
		var out []string
		for _, ii := range s.env.Store.Running().AllInterfaces() {
			out = append(out, ii.Name)
		}
		return append(out, "any")
	}
	if k == "execute rollback" || k == "execute load-revision" || k == "execute revision diff" {
		var out []string
		for _, v := range s.env.Store.Versions() {
			out = append(out, strconv.Itoa(v.ID))
		}
		return out
	}
	return nil
}

func (s *Session) valueHints(field string) []string {
	c := s.env.Store.Candidate()
	var out []string
	switch {
	case strings.Contains(field, "intf") || field == "interfaces" || field == "interface" || field == "parent" || field == "members" || field == "underlay":
		for _, i := range c.AllInterfaces() {
			out = append(out, i.Name)
		}
		for _, z := range c.Zones {
			out = append(out, z.Name)
		}
		out = append(out, "any")
	case strings.HasSuffix(field, "addr"):
		out = append(out, "all")
		for _, a := range c.Addresses {
			out = append(out, a.Name)
		}
		for _, a := range c.AddressGroups {
			out = append(out, a.Name)
		}
	case field == "service":
		for _, a := range c.Services {
			out = append(out, a.Name)
		}
		for _, a := range c.ServiceGroups {
			out = append(out, a.Name)
		}
	case field == "schedule":
		out = append(out, "always")
		for _, a := range c.Schedules {
			out = append(out, a.Name)
		}
	case field == "action":
		out = []string{"accept", "deny", "reject"}
	case field == "mode":
		out = []string{"dhcp", "none", "static"}
	case field == "role":
		out = []string{"dmz", "lan", "mgmt", "undefined", "vpn", "wan"}
	case field == "allow_access":
		out = []string{"dhcp", "dns", "https", "ntp", "ping", "prometheus", "ssh"}
	case field == "type":
		out = []string{"bridge", "physical", "vlan", "wifi", "subnet", "range", "fqdn", "A", "AAAA", "CNAME", "TXT", "MX", "PTR", "SRV"}
	case field == "protocol":
		out = []string{"icmp", "icmpv6", "ip", "tcp", "tcp/udp", "udp"}
	}
	sort.Strings(out)
	return out
}

func fieldPaths(t reflect.Type, prefix string) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		n := prefix + strings.Split(sf.Tag.Get("json"), ",")[0]
		if sf.Type.Kind() == reflect.Struct {
			out = append(out, fieldPaths(sf.Type, n+".")...)
			continue
		}
		if sf.Type.Kind() == reflect.Slice && sf.Type.Elem().Kind() == reflect.Struct {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *Session) complete(line string) (string, []string) {
	cands := s.candidates(line)
	cur := ""
	if !strings.HasSuffix(line, " ") {
		if w := Tokenize(line); len(w) > 0 {
			cur = w[len(w)-1]
		}
	}
	var m []string
	for _, c := range cands {
		if strings.HasPrefix(c, cur) {
			m = append(m, c)
		}
	}
	if len(m) == 1 {
		return m[0][len(cur):] + " ", m
	}
	if len(m) > 1 {
		p := m[0]
		for _, x := range m[1:] {
			for !strings.HasPrefix(x, p) {
				p = p[:len(p)-1]
			}
		}
		if len(p) > len(cur) {
			return p[len(cur):], m
		}
	}
	return "", m
}

func (s *Session) help(line string) []string {
	_, m := s.complete(line)
	return m
}

// ---------------------------------------------------------------- get

func human(b float64) string {
	u := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for b >= 1024 && i < len(u)-1 {
		b /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", b, u[i])
}

func (s *Session) metric(name string) (float64, bool) {
	for _, x := range s.env.Mon.Latest() {
		if x.Name == name && len(x.Labels) == 0 {
			return x.Value, true
		}
	}
	return 0, false
}

func run(ctx context.Context, w io.Writer, name string, args ...string) error {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("%s is not installed", name)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = w, w
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	if ctx.Err() != nil {
		fmt.Fprintln(w, "^C")
		return nil
	}
	return err
}

func tab(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 2, 4, 2, ' ', 0) }

func (s *Session) get(ctx context.Context, a []string, w io.Writer) error {
	k := strings.Join(a, " ")
	run_ := s.env.Store.Running()
	switch k {
	case "system status":
		h := hw.Detect()
		av, _ := s.env.Store.ActiveVersion()
		up, _ := s.metric("fr0ntier_uptime_seconds")
		tw := tab(w)
		fmt.Fprintf(tw, "Version:\tfr0ntier %s %s edition (%s)\n", version.Version, version.Edition(), version.Commit)
		fmt.Fprintf(tw, "Author:\t%s\n", version.Attribution)
		fmt.Fprintf(tw, "Hostname:\t%s\n", run_.System.Hostname)
		fmt.Fprintf(tw, "Model:\t%s\n", h.Model)
		fmt.Fprintf(tw, "Serial:\t%s\n", h.Serial)
		fmt.Fprintf(tw, "CPU:\t%d x %s (%s)\n", h.CPUs, h.CPUModel, h.Arch)
		fmt.Fprintf(tw, "Memory:\t%s\n", human(float64(h.MemTotal)))
		fmt.Fprintf(tw, "OS / Kernel:\t%s / %s\n", h.OS, h.Kernel)
		fmt.Fprintf(tw, "Uptime:\t%s\n", (time.Duration(up) * time.Second).String())
		fmt.Fprintf(tw, "Running config:\tv%d (%s by %s)\n", av.ID, av.Time.Local().Format("2006-01-02 15:04"), av.User)
		fmt.Fprintf(tw, "Candidate:\t%s\n", map[bool]string{true: "has uncommitted changes", false: "in sync"}[s.env.Store.Dirty()])
		if p := s.env.Engine.Pending(); p != nil {
			fmt.Fprintf(tw, "Pending confirm:\tv%d until %s\n", p.Version, p.Deadline.Local().Format("15:04:05"))
		}
		return tw.Flush()
	case "system performance":
		tw := tab(w)
		for _, n := range []string{"fr0ntier_cpu_usage_percent", "fr0ntier_memory_used_percent", "fr0ntier_load1", "fr0ntier_load5", "fr0ntier_load15",
			"fr0ntier_temperature_max_celsius", "fr0ntier_cpu_frequency_mhz", "fr0ntier_conntrack_entries", "fr0ntier_conntrack_used_percent", "fr0ntier_throttled_now"} {
			if v, ok := s.metric(n); ok {
				fmt.Fprintf(tw, "%s:\t%.2f\n", strings.TrimPrefix(n, "fr0ntier_"), v)
			}
		}
		return tw.Flush()
	case "system interface":
		tw := tab(w)
		fmt.Fprintln(tw, "NAME\tKIND\tROLE\tSTATUS\tADDRESSES\tACCESS")
		up := map[string]float64{}
		for _, x := range s.env.Mon.Latest() {
			if x.Name == "fr0ntier_iface_up" {
				up[x.Labels["iface"]] = x.Value
			}
		}
		for _, i := range run_.AllInterfaces() {
			st := "down"
			if up[i.Name] == 1 {
				st = "up"
			}
			if !i.Enabled {
				st = "disabled"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name, i.Kind, i.Role, st, strings.Join(i.Addresses, ","), strings.Join(i.Access, ","))
		}
		return tw.Flush()
	case "system arp":
		return run(ctx, w, "ip", "neigh", "show")
	case "router info routing-table all":
		if err := run(ctx, w, "ip", "route", "show", "table", "main"); err != nil {
			return err
		}
		return run(ctx, w, "ip", "-6", "route", "show", "table", "main")
	case "router info gateway":
		tw := tab(w)
		fmt.Fprintln(tw, "IFACE\tTARGET\tSTATE\tRTT(ms)\tLOSS%\tDEMOTED")
		for _, g := range s.env.Mon.GW.Status() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%.1f\t%.0f\t%v\n", g.Iface, g.Target, map[bool]string{true: "up", false: "DOWN"}[g.Up], g.RTT, g.Loss, g.Demoted)
		}
		return tw.Flush()
	case "vpn status":
		wg, ov, is := s.env.Mon.Coll.VPNStatus()
		tw := tab(w)
		fmt.Fprintln(tw, "TYPE\tTUNNEL\tPEER\tSTATE\tENDPOINT\tRX\tTX")
		for _, p := range wg {
			fmt.Fprintf(tw, "wireguard\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Tunnel, p.Peer, map[bool]string{true: "up", false: "down"}[p.Up], p.Endpoint, human(float64(p.RxBytes)), human(float64(p.TxBytes)))
		}
		for n, cl := range ov {
			for _, c := range cl {
				fmt.Fprintf(tw, "openvpn\t%s\t%s\tconnected\t%s\t%s\t%s\n", n, c.Name, c.Real, human(float64(c.RxBytes)), human(float64(c.TxBytes)))
			}
		}
		for n, st := range is {
			fmt.Fprintf(tw, "ipsec\t%s\t-\t%s\t-\t-\t-\n", n, st)
		}
		return tw.Flush()
	case "dhcp lease":
		tw := tab(w)
		fmt.Fprintln(tw, "IP\tMAC\tHOSTNAME\tEXPIRES")
		for _, l := range s.env.Mon.Leases() {
			exp := "static"
			if l.Expiry > 0 {
				exp = time.Unix(l.Expiry, 0).Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", l.IP, l.MAC, l.Hostname, exp)
		}
		return tw.Flush()
	case "dns statistics":
		return s.diagnose(ctx, []string{"dns", "stats"}, w)
	case "monitor alerts":
		tw := tab(w)
		fmt.Fprintln(tw, "RULE\tSEVERITY\tSTATE\tSERIES\tVALUE\tSINCE")
		for _, al := range s.env.Mon.Alerts.Active() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.2f\t%s\n", al.Rule, al.Severity, al.State, al.Series, al.Value, al.Since.Local().Format("15:04:05"))
		}
		return tw.Flush()
	case "system update":
		if s.env.Update == nil {
			return errors.New("the updater is not running")
		}
		printUpdate(w, s.env.Update.Status())
		return nil
	case "vpn sessions":
		if s.env.VPN == nil {
			return errors.New("the VPN authenticator is not running")
		}
		tw := tab(w)
		fmt.Fprintln(tw, "SERVER\tID\tUSER\tGROUPS\tREMOTE\tVPN-IP\t2FA\tSINCE\tRX\tTX")
		for _, x := range s.env.VPN.Sessions() {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Instance, x.CID, x.User, strings.Join(x.Groups, ","), x.RealIP, dash(x.VPNIP),
				dash(x.TwoFactor), x.Since.Local().Format("01-02 15:04"), human(float64(x.RxBytes)), human(float64(x.TxBytes)))
		}
		return tw.Flush()
	case "user status":
		c := s.env.Store.Running()
		st := map[string]vpnauth.UserState{}
		if s.env.VPN != nil {
			for _, u := range s.env.VPN.Users() {
				st[u.User] = u
			}
		}
		tw := tab(w)
		fmt.Fprintln(tw, "USER\tSTATUS\t2FA\tGROUPS\tSESSIONS\tLAST-LOGIN\tEXPIRES")
		for _, u := range c.Users {
			status := "active"
			switch {
			case !u.Enabled:
				status = "disabled"
			case u.Expired(time.Now()):
				status = "expired"
			case st[u.Name].LockedUntil != nil:
				status = "LOCKED until " + st[u.Name].LockedUntil.Local().Format("15:04")
			}
			last := "never"
			if t := st[u.Name].LastLogin; t != nil {
				last = t.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", u.Name, status, u.TwoFactor, strings.Join(u.Groups, ","), st[u.Name].Sessions, last, dash(u.Expires))
		}
		return tw.Flush()
	case "proxy certificates":
		tw := tab(w)
		fmt.Fprintln(tw, "HOST\tTYPE\tDOMAINS\tISSUER\tEXPIRES\tSTATE")
		for _, x := range s.env.Engine.Certs.Status(s.env.Store.Running()) {
			state, exp := "ok", "-"
			switch {
			case x.TLS == "none":
				state = "http only"
			case x.Error != "":
				state = x.Error
			case x.Pending:
				state = "waiting for Let's Encrypt"
			case !x.Covers:
				state = "NAME MISMATCH"
			}
			if !x.NotAfter.IsZero() {
				exp = fmt.Sprintf("%s (%dd)", x.NotAfter.Local().Format("2006-01-02"), x.DaysLeft)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Host, x.TLS, strings.Join(x.Domains, ","), dash(x.Issuer), exp, state)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown get command %q", k)
}

// ---------------------------------------------------------------- diagnose

func (s *Session) diagnose(ctx context.Context, a []string, w io.Writer) error {
	if len(a) == 0 {
		return errors.New("incomplete command (try 'diagnose ?')")
	}
	k := strings.Join(a, " ")
	switch {
	case len(a) >= 3 && a[0] == "sniffer" && a[1] == "packet":
		if !auth.Can(s.env.Role, "write") {
			return errPerm
		}
		args := []string{"-l", "-n", "-e", "-i", a[2]}
		count := "50"
		rest := a[3:]
		if len(rest) > 0 {
			if _, err := strconv.Atoi(rest[len(rest)-1]); err == nil {
				count = rest[len(rest)-1]
				rest = rest[:len(rest)-1]
			}
		}
		args = append(args, "-c", count)
		if len(rest) > 0 {
			args = append(args, strings.Fields(strings.Join(rest, " "))...)
		}
		fmt.Fprintf(w, "interfaces=[%s] filters=[%s] count=%s (Ctrl-C to stop)\n", a[2], strings.Join(rest, " "), count)
		return run(ctx, w, "tcpdump", args...)
	case k == "sys top":
		return run(ctx, w, "top", "-b", "-n", "1", "-w", "160")
	case len(a) >= 3 && a[0] == "sys" && a[1] == "session" && a[2] == "list":
		ss, err := monitor.ReadSessions(ctx)
		if err != nil {
			return err
		}
		filter := ""
		if len(a) > 3 {
			filter = a[3]
		}
		tw := tab(w)
		fmt.Fprintln(tw, "PROTO\tSTATE\tSOURCE\tDESTINATION\tNAT\tTX\tRX\tTTL")
		n := 0
		for _, x := range ss {
			if filter != "" && x.Src != filter && x.Dst != filter {
				continue
			}
			if n++; n > 200 {
				break
			}
			nat := ""
			if x.SNAT {
				nat = "snat " + x.RDst
			} else if x.DNAT {
				nat = "dnat " + x.RSrc
			}
			fmt.Fprintf(tw, "%s\t%s\t%s:%d\t%s:%d\t%s\t%s\t%s\t%d\n", x.Proto, x.State, x.Src, x.SPort, x.Dst, x.DPort, nat, human(float64(x.TxBytes)), human(float64(x.RxBytes)), x.Timeout)
		}
		tw.Flush()
		fmt.Fprintf(w, "total sessions: %d\n", len(ss))
		return nil
	case k == "sys session stat":
		ss, err := monitor.ReadSessions(ctx)
		if err != nil {
			return err
		}
		m := map[string]int{}
		for _, x := range ss {
			m[x.Proto+" "+x.State]++
		}
		var keys []string
		for x := range m {
			keys = append(keys, x)
		}
		sort.Strings(keys)
		for _, x := range keys {
			fmt.Fprintf(w, "%-24s %d\n", x, m[x])
		}
		fmt.Fprintf(w, "total: %d\n", len(ss))
		return nil
	case k == "sys session clear":
		if !auth.Can(s.env.Role, "write") {
			return errPerm
		}
		return run(ctx, w, "conntrack", "-F")
	case len(a) >= 5 && a[0] == "firewall" && a[1] == "policy-lookup":
		q := analyze.Query{SrcIP: a[2], DstIP: a[3], Proto: a[4]}
		if len(a) > 5 {
			q.DstPort, _ = strconv.Atoi(a[5])
		}
		if len(a) > 6 {
			q.InIntf = a[6]
		}
		r, err := analyze.Lookup(s.env.Store.Running(), q)
		if err != nil {
			return err
		}
		for _, st := range r.Steps {
			mark := "  "
			if st.Match {
				mark = "=>"
			}
			fmt.Fprintf(w, "%s policy %-4d %-28s %s\n", mark, st.PolicyID, st.Name, st.Reason)
		}
		fmt.Fprintf(w, "\nin: %s  out: %s\n", r.InIntf, r.OutIntf)
		if r.DNAT != "" {
			fmt.Fprintf(w, "dnat: %s\n", r.DNAT)
		}
		if r.SNAT != "" {
			fmt.Fprintf(w, "snat: %s\n", r.SNAT)
		}
		res := fmt.Sprintf("result: %s (%s)", strings.ToUpper(r.Action), r.Matched)
		if r.Policy != nil {
			res += fmt.Sprintf(" by policy %d %q", r.Policy.ID, r.Policy.Name)
		}
		fmt.Fprintln(w, res)
		for _, x := range r.Warnings {
			fmt.Fprintf(w, "note: %s\n", x)
		}
		return nil
	case k == "firewall analyze":
		f := analyze.Analyze(s.env.Store.Candidate(), s.env.Mon.Coll.PolicyHits())
		if len(f) == 0 {
			fmt.Fprintln(w, "no findings - rule base looks clean")
		}
		for _, x := range f {
			col := map[string]string{"critical": "31", "warning": "33", "info": "36"}[x.Severity]
			fmt.Fprintf(w, "\x1b[%sm%-8s\x1b[0m %-16s %s\n", col, x.Severity, x.Code, x.Message)
		}
		return nil
	case k == "firewall ruleset":
		return run(ctx, w, "nft", "list", "ruleset")
	case k == "firewall counters":
		tw := tab(w)
		fmt.Fprintln(tw, "RULE\tPACKETS\tRATE(pps)")
		rates := map[string]float64{}
		for _, x := range s.env.Mon.Latest() {
			if x.Name == "fr0ntier_rule_packets_per_second" {
				rates[x.Labels["rule"]] = x.Value
			}
		}
		for _, x := range s.env.Mon.Latest() {
			if x.Name == "fr0ntier_rule_packets_total" {
				fmt.Fprintf(tw, "%s\t%.0f\t%.1f\n", x.Labels["rule"], x.Value, rates[x.Labels["rule"]])
			}
		}
		return tw.Flush()
	case k == "hardware sysinfo":
		b, _ := json.MarshalIndent(hw.Detect(), "", "  ")
		fmt.Fprintln(w, string(b))
		return nil
	case k == "hardware temperature":
		for _, x := range s.env.Mon.Latest() {
			if x.Name == "fr0ntier_temperature_celsius" {
				fmt.Fprintf(w, "%-24s %.1f C\n", x.Labels["zone"], x.Value)
			}
		}
		if th := hw.Throttled(); th >= 0 {
			flags := []string{"under-voltage", "arm-frequency-capped", "throttled", "soft-temperature-limit"}
			fmt.Fprintf(w, "throttled: 0x%x\n", th)
			for i, f := range flags {
				if th&(1<<i) != 0 {
					fmt.Fprintf(w, "  NOW: %s\n", f)
				}
				if th&(1<<(16+i)) != 0 {
					fmt.Fprintf(w, "  since boot: %s\n", f)
				}
			}
		}
		return nil
	case k == "hardware smart":
		for _, x := range s.env.Mon.Latest() {
			if strings.HasPrefix(x.Name, "fr0ntier_disk_") && x.Labels["device"] != "" && !strings.Contains(x.Name, "bytes") {
				fmt.Fprintf(w, "%-8s %-28s %.2f\n", x.Labels["device"], strings.TrimPrefix(x.Name, "fr0ntier_disk_"), x.Value)
			}
		}
		return nil
	case k == "vpn wireguard":
		return run(ctx, w, "wg", "show")
	case k == "vpn ipsec":
		return run(ctx, w, "swanctl", "--list-sas", "--noprompt")
	case k == "vpn openvpn":
		for _, o := range s.env.Store.Running().OpenVPN {
			fmt.Fprintf(w, "== %s\n", o.Name)
			b, _ := os.ReadFile("/run/fr0ntier/openvpn/" + o.Name + ".status")
			w.Write(b)
		}
		return nil
	case k == "dns stats":
		r, err := monitor.DNSStats(ctx, "/run/fr0ntier-dns/dns.sock")
		if err != nil {
			return fmt.Errorf("fr0ntier-dns not reachable: %v", err)
		}
		fmt.Fprintf(w, "queries: %d  blocked: %d  cached: %d  local: %d  forwarded: %d  failed: %d  qps: %d\n", r.Total, r.Blocked, r.Cached, r.Local, r.Forwarded, r.Failed, r.QPS)
		fmt.Fprintf(w, "last 24h: %d queries, %.1f%% blocked, cache hit %.1f%%, blocklist %d domains\n", r.Queries24h, r.BlockedPct, r.CacheHitPct, r.ListDomains)
		for _, u := range r.Upstreams {
			fmt.Fprintf(w, "upstream %-40s q=%d err=%d %.1fms healthy=%v\n", u.Spec, u.Queries, u.Errors, u.LatencyMs, u.Healthy)
		}
		fmt.Fprintln(w, "top blocked:")
		for _, c := range r.TopBlocked {
			fmt.Fprintf(w, "  %-50s %d\n", c.Key, c.Count)
		}
		return nil
	case len(a) >= 3 && a[0] == "dns" && a[1] == "lookup":
		t := "A"
		if len(a) > 3 {
			t = a[3]
		}
		var res map[string]any
		if err := monitor.DNSGet(ctx, "/run/fr0ntier-dns/dns.sock", "/resolve?name="+a[2]+"&type="+t, &res); err != nil {
			return err
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(w, string(b))
		return nil
	case len(a) >= 3 && a[0] == "dns" && a[1] == "check":
		var res map[string]any
		if err := monitor.DNSGet(ctx, "/run/fr0ntier-dns/dns.sock", "/check?name="+a[2], &res); err != nil {
			return err
		}
		fmt.Fprintf(w, "%s: blocked=%v %v\n", a[2], res["blocked"], res["reason"])
		return nil
	case k == "dns cache-flush":
		var res map[string]any
		return monitor.DNSPost(ctx, "/run/fr0ntier-dns/dns.sock", "/cache/flush", &res)
	case k == "dns blocklist-update":
		var res map[string]any
		if err := monitor.DNSPost(ctx, "/run/fr0ntier-dns/dns.sock", "/lists/update", &res); err != nil {
			return err
		}
		fmt.Fprintln(w, "blocklist update scheduled")
		return nil
	case k == "netlink interface list":
		return run(ctx, w, "ip", "-br", "addr", "show")
	case k == "netlink neighbor":
		return run(ctx, w, "ip", "neigh", "show")
	case len(a) >= 2 && a[0] == "debug" && a[1] == "log":
		n := "100"
		if len(a) > 2 {
			n = a[2]
		}
		return run(ctx, w, "journalctl", "-u", "fr0ntier", "-u", "fr0ntier-dns", "-n", n, "--no-pager")
	case len(a) == 3 && a[0] == "debug" && a[1] == "service":
		return run(ctx, w, "systemctl", "status", "--no-pager", a[2])
	}
	return fmt.Errorf("unknown diagnose command %q", k)
}

// ---------------------------------------------------------------- execute

func (s *Session) execute(ctx context.Context, a []string, w io.Writer) error {
	if len(a) == 0 {
		return errors.New("incomplete command (try 'execute ?')")
	}
	writeCmd := map[string]bool{"commit": true, "confirm": true, "discard": true, "rollback": true, "load-revision": true, "reboot": true, "shutdown": true, "factoryreset": true, "backup": true,
		"vpn": true, "user": true, "update": true}
	if writeCmd[a[0]] && !auth.Can(s.env.Role, "write") {
		return errPerm
	}
	switch a[0] {
	case "update":
		return s.executeUpdate(ctx, a[1:], w)
	case "vpn":
		if len(a) != 4 || a[1] != "disconnect" {
			return errors.New("usage: execute vpn disconnect <server> <session-id>  (see 'get vpn sessions')")
		}
		id, err := strconv.Atoi(a[3])
		if err != nil || s.env.VPN == nil {
			return errors.New("invalid session")
		}
		if err := s.env.VPN.Kill(a[2], id); err != nil {
			return err
		}
		fmt.Fprintln(w, "disconnected")
		return nil
	case "user":
		if len(a) != 3 || a[1] != "unlock" {
			return errors.New("usage: execute user unlock <name>")
		}
		if s.env.VPN != nil {
			s.env.VPN.Unlock(a[2])
		}
		fmt.Fprintf(w, "%s unlocked\n", a[2])
		return nil
	case "ping", "ping6":
		if len(a) < 2 {
			return errors.New("usage: execute ping <host> [count]")
		}
		count := "5"
		if len(a) > 2 {
			count = a[2]
		}
		args := []string{"-c", count, "-W", "2", a[1]}
		if a[0] == "ping6" {
			args = append([]string{"-6"}, args...)
		}
		return run(ctx, w, "ping", args...)
	case "traceroute":
		if len(a) < 2 {
			return errors.New("usage: execute traceroute <host>")
		}
		if _, err := exec.LookPath("traceroute"); err == nil {
			return run(ctx, w, "traceroute", "-n", "-w", "2", a[1])
		}
		return run(ctx, w, "tracepath", "-n", a[1])
	case "nslookup":
		if len(a) < 2 {
			return errors.New("usage: execute nslookup <name>")
		}
		return s.diagnose(ctx, []string{"dns", "lookup", a[1]}, w)
	case "commit":
		cfg := s.env.Store.Running().System.Commit
		confirm := 0
		if cfg.ConfirmByDefault {
			confirm = cfg.ConfirmTimeoutMin
		}
		rest := a[1:]
		if len(rest) >= 2 && rest[0] == "confirm" {
			confirm, _ = strconv.Atoi(rest[1])
			rest = rest[2:]
		} else if len(rest) >= 1 && rest[0] == "noconfirm" {
			confirm = 0
			rest = rest[1:]
		}
		if !s.env.Store.Dirty() {
			fmt.Fprintln(w, "nothing to commit: candidate equals running configuration")
			return nil
		}
		for _, d := range config.Diff(s.env.Store.Running(), s.env.Store.Candidate()) {
			fmt.Fprintf(w, "  %-9s %s %s\n", d.Kind, d.Title, d.Key)
		}
		res, err := s.env.Engine.Commit(engine.CommitOptions{User: s.env.User, Comment: strings.Join(rest, " "), ConfirmMin: confirm})
		if err != nil {
			var ve config.Errors
			if errors.As(err, &ve) {
				for _, e := range ve {
					fmt.Fprintf(w, "  %s\n", e.Error())
				}
				return errors.New("commit failed: validation errors")
			}
			return fmt.Errorf("commit failed: %v", err)
		}
		fmt.Fprintf(w, "\x1b[32mcommit complete: version %d\x1b[0m\n", res.Version.ID)
		for _, n := range res.Notes {
			fmt.Fprintf(w, "note: %s\n", n)
		}
		if res.Pending != nil {
			fmt.Fprintf(w, "\x1b[33mconfirm within %d min with 'execute confirm' or the firewall rolls back to v%d\x1b[0m\n", confirm, res.Pending.Previous)
		}
		return nil
	case "confirm":
		if err := s.env.Engine.Confirm(s.env.User); err != nil {
			return err
		}
		fmt.Fprintln(w, "commit confirmed")
		return nil
	case "discard":
		if err := s.env.Store.Discard(s.env.User); err != nil {
			return err
		}
		fmt.Fprintln(w, "candidate reset to running configuration")
		return nil
	case "diff":
		d := config.Diff(s.env.Store.Running(), s.env.Store.Candidate())
		if len(d) == 0 {
			fmt.Fprintln(w, "no differences")
		}
		printDiff(w, d)
		return nil
	case "revision":
		if len(a) >= 2 && a[1] == "list" {
			tw := tab(w)
			fmt.Fprintln(tw, "ID\tDATE\tUSER\tKIND\tSTATUS\tCOMMENT")
			for _, v := range s.env.Store.Versions() {
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.Time.Local().Format("2006-01-02 15:04:05"), v.User, v.Kind, v.Status, v.Comment)
			}
			return tw.Flush()
		}
		if len(a) == 4 && a[1] == "diff" {
			x, _ := strconv.Atoi(a[2])
			y, _ := strconv.Atoi(a[3])
			ca, _, err1 := s.env.Store.Version(x)
			cb, _, err2 := s.env.Store.Version(y)
			if err1 != nil || err2 != nil {
				return errors.New("unknown version")
			}
			printDiff(w, config.Diff(ca, cb))
			return nil
		}
		return errors.New("usage: execute revision list | diff <a> <b>")
	case "rollback":
		if len(a) != 2 {
			return errors.New("usage: execute rollback <version>")
		}
		v, _ := strconv.Atoi(a[1])
		t := s.t
		if t != nil && !t.Confirm(ctx, fmt.Sprintf("Roll back the running configuration to v%d?", v)) {
			return nil
		}
		res, err := s.env.Engine.Rollback(s.env.User, v)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "rolled back: now running v%d (copy of v%d)\n", res.Version.ID, v)
		return nil
	case "load-revision":
		if len(a) != 2 {
			return errors.New("usage: execute load-revision <version>")
		}
		v, _ := strconv.Atoi(a[1])
		c, _, err := s.env.Store.Version(v)
		if err != nil {
			return err
		}
		errs, err := s.env.Store.ReplaceCandidate(s.env.User, c, "load-revision")
		if err != nil {
			return err
		}
		if len(errs) > 0 {
			return errs
		}
		fmt.Fprintf(w, "v%d loaded into the candidate - review with 'execute diff', then 'execute commit'\n", v)
		return nil
	case "backup":
		p, err := s.env.Backup()
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "backup written to %s\n", p)
		return nil
	case "reboot", "shutdown":
		if s.t != nil && !s.t.Confirm(ctx, "This operation will "+a[0]+" the system. Do you want to continue?") {
			return nil
		}
		if a[0] == "reboot" {
			return run(ctx, w, "systemctl", "reboot")
		}
		return run(ctx, w, "systemctl", "poweroff")
	case "factoryreset":
		if !auth.Can(s.env.Role, "super") {
			return errPerm
		}
		if s.t != nil && !s.t.Confirm(ctx, "This will reset the configuration to factory defaults. Continue?") {
			return nil
		}
		return s.env.Factory(s.env.User)
	case "shell":
		if !auth.Can(s.env.Role, "super") {
			return errPerm
		}
		if s.t == nil {
			return errors.New("shell requires an interactive terminal")
		}
		fmt.Fprintln(w, "\x1b[33mEntering system shell - every action is audited. Type 'exit' to return.\x1b[0m")
		if s.env.Audit != nil {
			s.env.Audit(s.env.User, "[shell session started]")
		}
		err := s.t.Shell(ctx)
		fmt.Fprintln(w, "\nback to fr0ntier CLI")
		return err
	}
	return fmt.Errorf("unknown execute command %q", a[0])
}

func printDiff(w io.Writer, d []config.DiffEntry) {
	for _, e := range d {
		col := map[string]string{"added": "32", "removed": "31", "modified": "33", "reordered": "36"}[e.Kind]
		fmt.Fprintf(w, "\x1b[%sm%-9s\x1b[0m %s %s\n", col, e.Kind, e.Title, e.Key)
		for _, f := range e.Fields {
			fmt.Fprintf(w, "            %s: %q -> %q\n", f.Field, f.Old, f.New)
		}
	}
}

// RunOnce executes a single non-interactive command (REST "cli" endpoint).
func RunOnce(ctx context.Context, env Env, line string) string {
	var b bytes.Buffer
	s := &Session{env: env}
	if fs := strings.Fields(line); len(fs) > 0 && (fs[0] == "config" || (fs[0] == "execute" && len(fs) > 1 && (fs[1] == "shell" || fs[1] == "reboot" || fs[1] == "shutdown" || fs[1] == "factoryreset" || fs[1] == "rollback"))) {
		return "this command requires the interactive terminal\n"
	}
	s.Exec(ctx, line, &b)
	return b.String()
}

var _ = netip.Addr{}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------- updates

func (s *Session) executeUpdate(ctx context.Context, a []string, w io.Writer) error {
	if s.env.Update == nil {
		return errors.New("the updater is not running")
	}
	if len(a) != 1 {
		return errors.New("usage: execute update check | download | install")
	}
	u := s.env.Update
	switch a[0] {
	case "check":
		st, err := u.Check(ctx)
		if err != nil {
			return err
		}
		printUpdate(w, st)
		return nil
	case "download":
		fmt.Fprintln(w, "downloading and verifying (Ed25519 signature + sha256)…")
		st, err := u.Download(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, st.Message)
		return nil
	case "install":
		if !auth.Can(s.env.Role, "super") {
			return errPerm
		}
		st := u.Status()
		if st.Phase != update.PhaseDownloaded {
			return errors.New("nothing to install: run 'execute update check' and 'execute update download' first")
		}
		if s.t != nil && !s.t.Confirm(ctx, fmt.Sprintf("Install fr0ntier %s now? Services restart; if the new version fails, %s is restored automatically.", st.Downloaded, st.Current)) {
			return nil
		}
		if _, err := u.Install(ctx, s.env.User); err != nil {
			return err
		}
		fmt.Fprintf(w, "installing %s in the background - follow it with 'get system update' (the connection may drop while services restart)\n", st.Downloaded)
		return nil
	}
	return errors.New("usage: execute update check | download | install")
}

func printUpdate(w io.Writer, st update.Status) {
	tw := tab(w)
	fmt.Fprintf(tw, "Running:\tfr0ntier %s (%s edition)\n", st.Current, st.Edition)
	latest, checked := "-", "never"
	if st.Latest != nil {
		latest = st.Latest.Version
		if st.Available {
			latest += "  << update available"
		}
	}
	if st.CheckedAt != nil {
		checked = st.CheckedAt.Local().Format("2006-01-02 15:04")
	}
	fmt.Fprintf(tw, "Latest:\t%s\n", latest)
	fmt.Fprintf(tw, "Last check:\t%s\n", checked)
	if st.CheckError != "" {
		fmt.Fprintf(tw, "Check error:\t%s\n", st.CheckError)
	}
	fmt.Fprintf(tw, "Channel:\t%s (automatic check: %v)\n", st.Settings.Channel, st.Settings.AutoCheck)
	fmt.Fprintf(tw, "State:\t%s\n", st.Phase)
	if st.Message != "" {
		fmt.Fprintf(tw, "Message:\t%s\n", st.Message)
	}
	if !st.SigningKey {
		fmt.Fprintf(tw, "Verification:\tSHA-256 only (this build has no release signing key)\n")
	}
	if st.Last != nil {
		res := "ok"
		switch {
		case !st.Last.OK && st.Last.RolledBack:
			res = "FAILED, previous version restored: " + st.Last.Error
		case !st.Last.OK:
			res = "FAILED: " + st.Last.Error
		}
		fmt.Fprintf(tw, "Last install:\t%s -> %s on %s: %s\n", st.Last.From, st.Last.To, st.Last.Finished.Local().Format("2006-01-02 15:04"), res)
	}
	if st.Rollback != "" {
		fmt.Fprintf(tw, "Rollback copy:\t%s ('fr0ntier update rollback' from the console)\n", st.Rollback)
	}
	if st.RebootRequired {
		fmt.Fprintf(tw, "Reboot:\trequired by a Debian security update\n")
	}
	tw.Flush()
}
