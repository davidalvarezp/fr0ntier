// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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
