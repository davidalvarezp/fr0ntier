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

var secretKeys = map[string]bool{"psk": true, "private_key": true, "preshared_key": true, "password": true, "token": true}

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
		k = strconv.Quote(k) // FortiOS style: edit "name", edit 3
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
	"get":                           {"dhcp", "dns", "monitor", "router", "system", "vpn"},
	"get system":                    {"arp", "interface", "performance", "status"},
	"get router":                    {"info"},
	"get router info":               {"gateway", "routing-table"},
	"get router info routing-table": {"all"},
	"get vpn":                       {"status"},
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
	"execute":                       {"backup", "commit", "confirm", "diff", "discard", "factoryreset", "load-revision", "nslookup", "ping", "ping6", "reboot", "revision", "rollback", "shell", "shutdown", "traceroute"},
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
