// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// DiffEntry is one structured difference between two configurations.
type DiffEntry struct {
	Section string        `json:"section"`
	Title   string        `json:"title"`
	Key     string        `json:"key,omitempty"`
	Kind    string        `json:"kind"` // added, removed, modified, reordered
	Fields  []FieldChange `json:"fields,omitempty"`
}

type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

var secretFields = map[string]bool{"psk": true, "private_key": true, "preshared_key": true, "password": true, "token": true, "totp_secret": true}

func show(field string, v any) string {
	if v == nil {
		return ""
	}
	if secretFields[field] {
		if s, ok := v.(string); ok && s == "" {
			return ""
		}
		return "••••••"
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func isSectionPath(p string) bool {
	_, ok := SectionByPath(p)
	return ok
}

func fieldDiff(prefix string, a, b map[string]any) []FieldChange {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var ks []string
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var out []FieldChange
	for _, k := range ks {
		if prefix != "" && isSectionPath(prefix+"."+k) {
			continue
		}
		av, bv := a[k], b[k]
		am, aok := av.(map[string]any)
		bm, bok := bv.(map[string]any)
		if aok && bok {
			for _, fc := range fieldDiff("", am, bm) {
				fc.Field = k + "." + fc.Field
				out = append(out, fc)
			}
			continue
		}
		ja, _ := json.Marshal(av)
		jb, _ := json.Marshal(bv)
		if string(ja) != string(jb) {
			out = append(out, FieldChange{Field: k, Old: show(k, av), New: show(k, bv)})
		}
	}
	return out
}

// Diff compares two configurations section by section.
func Diff(a, b *Config) []DiffEntry {
	ma, mb := ToMap(a), ToMap(b)
	var out []DiffEntry
	for _, s := range Sections {
		pa, la, err1 := walk(ma, s.Path, false)
		pb, lb, err2 := walk(mb, s.Path, false)
		if err1 != nil || err2 != nil {
			continue
		}
		va, vb := pa[la], pb[lb]
		if !s.Collection {
			oa, _ := va.(map[string]any)
			ob, _ := vb.(map[string]any)
			if f := fieldDiff(s.Path, oa, ob); len(f) > 0 {
				out = append(out, DiffEntry{Section: s.Path, Title: s.Title, Kind: "modified", Fields: f})
			}
			continue
		}
		aa, _ := va.([]any)
		ab, _ := vb.([]any)
		idx := func(arr []any) (map[string]map[string]any, []string) {
			m := map[string]map[string]any{}
			var order []string
			for _, it := range arr {
				im, _ := it.(map[string]any)
				k := keyString(im[s.Key])
				m[k] = im
				order = append(order, k)
			}
			return m, order
		}
		ia, oa := idx(aa)
		ib, ob := idx(ab)
		for _, k := range oa {
			if _, ok := ib[k]; !ok {
				out = append(out, DiffEntry{Section: s.Path, Title: s.Title, Key: k, Kind: "removed"})
			}
		}
		for _, k := range ob {
			old, ok := ia[k]
			if !ok {
				out = append(out, DiffEntry{Section: s.Path, Title: s.Title, Key: k, Kind: "added", Fields: fieldDiff("", map[string]any{}, ib[k])})
				continue
			}
			if f := fieldDiff("", old, ib[k]); len(f) > 0 {
				out = append(out, DiffEntry{Section: s.Path, Title: s.Title, Key: k, Kind: "modified", Fields: f})
			}
		}
		// order matters for policies and NAT
		if s.AutoID || s.Path == "policies" {
			var ca, cb []string
			for _, k := range oa {
				if _, ok := ib[k]; ok {
					ca = append(ca, k)
				}
			}
			for _, k := range ob {
				if _, ok := ia[k]; ok {
					cb = append(cb, k)
				}
			}
			if strings.Join(ca, ",") != strings.Join(cb, ",") {
				out = append(out, DiffEntry{Section: s.Path, Title: s.Title, Kind: "reordered",
					Fields: []FieldChange{{Field: "order", Old: strings.Join(ca, ","), New: strings.Join(cb, ",")}}})
			}
		}
	}
	return out
}

// UnifiedDiff returns a unified diff of two texts (Myers algorithm).
func UnifiedDiff(nameA, nameB, a, b string, context int) string {
	if a == b {
		return ""
	}
	la, lb := splitLines(a), splitLines(b)
	ops := myers(la, lb)
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", nameA, nameB)
	// group into hunks
	type line struct {
		op   byte
		text string
		ai   int
		bi   int
	}
	var lines []line
	ai, bi := 0, 0
	for _, o := range ops {
		switch o {
		case '=':
			lines = append(lines, line{' ', la[ai], ai, bi})
			ai++
			bi++
		case '-':
			lines = append(lines, line{'-', la[ai], ai, bi})
			ai++
		case '+':
			lines = append(lines, line{'+', lb[bi], ai, bi})
			bi++
		}
	}
	i := 0
	for i < len(lines) {
		for i < len(lines) && lines[i].op == ' ' {
			i++
		}
		if i >= len(lines) {
			break
		}
		start := i - context
		if start < 0 {
			start = 0
		}
		end := i
		for end < len(lines) {
			if lines[end].op != ' ' {
				end++
				continue
			}
			// look ahead for another change within 2*context
			j := end
			for j < len(lines) && lines[j].op == ' ' && j-end < 2*context {
				j++
			}
			if j < len(lines) && lines[j].op != ' ' {
				end = j
				continue
			}
			break
		}
		stop := end + context
		if stop > len(lines) {
			stop = len(lines)
		}
		ca, cb := 0, 0
		for _, l := range lines[start:stop] {
			if l.op != '+' {
				ca++
			}
			if l.op != '-' {
				cb++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", lines[start].ai+1, ca, lines[start].bi+1, cb)
		for _, l := range lines[start:stop] {
			sb.WriteByte(l.op)
			sb.WriteString(l.text)
			sb.WriteByte('\n')
		}
		i = stop
	}
	return sb.String()
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// myers returns an edit script of '=', '-', '+'.
func myers(a, b []string) []byte {
	n, m := len(a), len(b)
	max := n + m
	if max == 0 {
		return nil
	}
	off := max
	v := make([]int, 2*max+2)
	var trace [][]int
	for d := 0; d <= max; d++ {
		cp := make([]int, len(v))
		copy(cp, v)
		trace = append(trace, cp)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				return backtrack(trace, a, b, off, d)
			}
		}
	}
	return nil
}

func backtrack(trace [][]int, a, b []string, off, d int) []byte {
	x, y := len(a), len(b)
	var ops []byte
	for ; d > 0; d-- {
		v := trace[d]
		k := x - y
		var pk int
		if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := v[off+pk]
		py := px - pk
		for x > px && y > py {
			ops = append(ops, '=')
			x--
			y--
		}
		if x == px {
			ops = append(ops, '+')
		} else {
			ops = append(ops, '-')
		}
		x, y = px, py
	}
	for x > 0 && y > 0 {
		ops = append(ops, '=')
		x--
		y--
	}
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	return ops
}
