// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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

var secretFields = map[string]bool{"psk": true, "private_key": true, "preshared_key": true, "password": true, "token": true}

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
