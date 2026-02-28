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
