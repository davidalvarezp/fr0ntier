// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package dns

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ListInfo describes a loaded blocklist.
type ListInfo struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Domains int       `json:"domains"`
	Updated time.Time `json:"updated"`
	Error   string    `json:"error,omitempty"`
}

// Filter decides whether a name is blocked.
type Filter struct {
	mu      sync.RWMutex
	blocked map[string]uint16 // domain -> list index (+1); 0xffff = custom deny
	names   []string
	allow   map[string]bool
	allowW  []string
	deny    map[string]bool
	denyW   []string
	denyRe  []*regexp.Regexp
	allowRe []*regexp.Regexp
	info    []ListInfo
}

func NewFilter() *Filter { return &Filter{blocked: map[string]uint16{}} }

func splitRules(xs []string) (exact map[string]bool, wild []string, res []*regexp.Regexp) {
	exact = map[string]bool{}
	for _, x := range xs {
		x = strings.ToLower(strings.TrimSpace(x))
		switch {
		case x == "":
		case strings.HasPrefix(x, "/") && strings.HasSuffix(x, "/") && len(x) > 2:
			if re, err := regexp.Compile(x[1 : len(x)-1]); err == nil {
				res = append(res, re)
			}
		case strings.HasPrefix(x, "*."):
			wild = append(wild, x[2:])
		default:
			exact[strings.TrimSuffix(x, ".")] = true
		}
	}
	return
}

// SetCustom installs the allow and deny rules.
func (f *Filter) SetCustom(allow, deny []string) {
	a, aw, ar := splitRules(allow)
	d, dw, dr := splitRules(deny)
	f.mu.Lock()
	f.allow, f.allowW, f.allowRe = a, aw, ar
	f.deny, f.denyW, f.denyRe = d, dw, dr
	f.mu.Unlock()
}

func suffixMatch(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// Check returns (blocked, reason).
func (f *Filter) Check(name string) (bool, string) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.allow[name] || suffixMatch(name, f.allowW) {
		return false, ""
	}
	for _, re := range f.allowRe {
		if re.MatchString(name) {
			return false, ""
		}
	}
	if f.deny[name] || suffixMatch(name, f.denyW) {
		return true, "custom deny"
	}
	for _, re := range f.denyRe {
		if re.MatchString(name) {
			return true, "custom regex"
		}
	}
	n := name
	for {
		if idx, ok := f.blocked[n]; ok {
			if int(idx) <= len(f.names) && idx > 0 {
				return true, "list:" + f.names[idx-1]
			}
			return true, "list"
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return false, ""
		}
		n = n[i+1:]
	}
}

func (f *Filter) Info() []ListInfo {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]ListInfo(nil), f.info...)
}

func (f *Filter) Size() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.blocked)
}

var reDomain = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// ParseList extracts domains from hosts, plain domain, wildcard and Adblock formats.
func ParseList(r io.Reader, fn func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == '!' || l[0] == '[' {
			continue
		}
		if i := strings.IndexByte(l, '#'); i > 0 {
			l = strings.TrimSpace(l[:i])
		}
		switch {
		case strings.HasPrefix(l, "||"):
			l = strings.TrimPrefix(l, "||")
			if strings.Contains(l, "$") {
				continue // rules with modifiers are not DNS-level rules
			}
			if i := strings.IndexAny(l, "^/"); i >= 0 {
				l = l[:i]
			}
		case strings.HasPrefix(l, "@@"):
			continue
		default:
			f := strings.Fields(l)
			if len(f) >= 2 && net.ParseIP(f[0]) != nil {
				l = f[1]
			} else if len(f) == 1 {
				l = f[0]
			} else {
				continue
			}
		}
		l = strings.TrimPrefix(strings.ToLower(l), "*.")
		l = strings.TrimSuffix(l, ".")
		if l == "localhost" || l == "localhost.localdomain" || l == "local" || l == "broadcasthost" || l == "0.0.0.0" {
			continue
		}
		if reDomain.MatchString(l) {
			fn(l)
		}
	}
	return sc.Err()
}

// Load (re)builds the blocklist set. Lists are read from the on-disk cache
// and refreshed from their URL when download is true.
func (f *Filter) Load(ctx context.Context, lists []List, cacheDir string, download bool, client *http.Client, log *slog.Logger) {
	m := make(map[string]uint16, 150000)
	var names []string
	var info []ListInfo
	_ = os.MkdirAll(cacheDir, 0o750)
	for i, l := range lists {
		names = append(names, l.Name)
		li := ListInfo{Name: l.Name, URL: l.URL}
		path := filepath.Join(cacheDir, l.Name+".txt")
		if download {
			if err := fetchList(ctx, client, l.URL, path); err != nil {
				li.Error = err.Error()
				log.Warn("blocklist download failed", "list", l.Name, "err", err)
			}
		}
		fh, err := os.Open(path)
		if err != nil {
			if li.Error == "" {
				li.Error = "not downloaded yet"
			}
			info = append(info, li)
			continue
		}
		if st, err := fh.Stat(); err == nil {
			li.Updated = st.ModTime()
		}
		idx := uint16(i + 1)
		_ = ParseList(fh, func(d string) {
			if _, ok := m[d]; !ok {
				li.Domains++
				m[d] = idx
			}
		})
		fh.Close()
		info = append(info, li)
	}
	f.mu.Lock()
	f.blocked, f.names, f.info = m, names, info
	f.mu.Unlock()
	log.Info("blocklists loaded", "domains", len(m), "lists", len(lists))
}

func fetchList(ctx context.Context, client *http.Client, u, path string) error {
	if strings.HasPrefix(u, "file://") {
		b, err := os.ReadFile(strings.TrimPrefix(u, "file://"))
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0o640)
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fr0ntier-dns")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	tmp := path + ".tmp"
	fh, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(fh, io.LimitReader(resp.Body, 200<<20)); err != nil {
		fh.Close()
		os.Remove(tmp)
		return err
	}
	fh.Close()
	return os.Rename(tmp, path)
}
