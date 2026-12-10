// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Section describes an addressable part of the configuration. The same
// registry drives the REST API, the web UI and the appliance-style CLI.
type Section struct {
	Path       string `json:"path"`
	CLI        string `json:"cli"`
	Key        string `json:"key"`
	Collection bool   `json:"collection"`
	AutoID     bool   `json:"auto_id"`
	Title      string `json:"title"`
}

var Sections = []Section{
	{Path: "system", CLI: "system global", Title: "System"},
	{Path: "system.admin", CLI: "system admin-settings", Title: "Administration access"},
	{Path: "system.commit", CLI: "system commit-settings", Title: "Commit settings"},
	{Path: "system.update", CLI: "system update-settings", Title: "Updates"},
	{Path: "interfaces", CLI: "system interface", Key: "name", Collection: true, Title: "Interfaces"},
	{Path: "zones", CLI: "system zone", Key: "name", Collection: true, Title: "Zones"},
	{Path: "routes", CLI: "router static", Key: "name", Collection: true, Title: "Static routes"},
	{Path: "addresses", CLI: "firewall address", Key: "name", Collection: true, Title: "Addresses"},
	{Path: "address_groups", CLI: "firewall addrgrp", Key: "name", Collection: true, Title: "Address groups"},
	{Path: "services", CLI: "firewall service custom", Key: "name", Collection: true, Title: "Services"},
	{Path: "service_groups", CLI: "firewall service group", Key: "name", Collection: true, Title: "Service groups"},
	{Path: "schedules", CLI: "firewall schedule", Key: "name", Collection: true, Title: "Schedules"},
	{Path: "policies", CLI: "firewall policy", Key: "id", Collection: true, AutoID: true, Title: "Firewall policy"},
	{Path: "nat.snat", CLI: "firewall snat", Key: "id", Collection: true, AutoID: true, Title: "Source NAT"},
	{Path: "nat.dnat", CLI: "firewall vip", Key: "id", Collection: true, AutoID: true, Title: "Port forwarding (DNAT)"},
	{Path: "firewall", CLI: "firewall settings", Title: "Firewall settings"},
	{Path: "dhcp.servers", CLI: "system dhcp server", Key: "interface", Collection: true, Title: "DHCP servers"},
	{Path: "dhcp.static_leases", CLI: "system dhcp reserved-address", Key: "name", Collection: true, Title: "DHCP reservations"},
	{Path: "dns", CLI: "system dns", Title: "DNS server"},
	{Path: "dns.records", CLI: "system dns-record", Key: "id", Collection: true, AutoID: true, Title: "Local DNS records"},
	{Path: "dns.forwarders", CLI: "system dns-forwarder", Key: "name", Collection: true, Title: "Conditional forwarders"},
	{Path: "dns.blocking", CLI: "system dns-filter", Title: "DNS filtering"},
	{Path: "dns.blocking.lists", CLI: "system dns-blocklist", Key: "name", Collection: true, Title: "Blocklists"},
	{Path: "wireguard", CLI: "vpn wireguard", Key: "name", Collection: true, Title: "WireGuard"},
	{Path: "openvpn", CLI: "vpn openvpn", Key: "name", Collection: true, Title: "OpenVPN"},
	{Path: "ipsec", CLI: "vpn ipsec", Key: "name", Collection: true, Title: "IPsec"},
	{Path: "users", CLI: "user local", Key: "name", Collection: true, Title: "Users"},
	{Path: "user_groups", CLI: "user group", Key: "name", Collection: true, Title: "User groups"},
	{Path: "authentication", CLI: "user setting", Title: "Authentication settings"},
	{Path: "email", CLI: "system email-server", Title: "E-mail server"},
	{Path: "proxy.settings", CLI: "system reverse-proxy", Title: "Reverse proxy"},
	{Path: "proxy.hosts", CLI: "firewall proxy-host", Key: "name", Collection: true, Title: "Proxy hosts"},
	{Path: "monitoring", CLI: "monitoring settings", Title: "Monitoring"},
	{Path: "monitoring.alerts", CLI: "monitoring alert", Key: "name", Collection: true, Title: "Alert rules"},
	{Path: "monitoring.notifiers", CLI: "monitoring notifier", Key: "name", Collection: true, Title: "Notifiers"},
	{Path: "monitoring.exporters", CLI: "monitoring exporter", Key: "name", Collection: true, Title: "Exporters"},
}

func SectionByPath(p string) (Section, bool) {
	for _, s := range Sections {
		if s.Path == p {
			return s, true
		}
	}
	return Section{}, false
}

func SectionByCLI(c string) (Section, bool) {
	for _, s := range Sections {
		if s.CLI == c {
			return s, true
		}
	}
	return Section{}, false
}

// ToMap converts a config into a generic JSON tree.
func ToMap(c *Config) map[string]any {
	b, _ := json.Marshal(c)
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	_ = d.Decode(&m)
	return m
}

// FromMap converts a JSON tree back, rejecting unknown fields.
func FromMap(m map[string]any) (*Config, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes a configuration strictly.
func Parse(b []byte) (*Config, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	upgrade(&c)
	Normalize(&c)
	return &c, nil
}

// Clone deep-copies a configuration.
func Clone(c *Config) *Config {
	b, _ := json.Marshal(c)
	var n Config
	_ = json.Unmarshal(b, &n)
	Normalize(&n)
	return &n
}

// Normalize replaces nil slices by empty ones so the JSON is stable.
func Normalize(c *Config) {
	normalizeValue(reflect.ValueOf(c).Elem())
}

func normalizeValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			normalizeValue(v.Field(i))
		}
	case reflect.Slice:
		if v.IsNil() && v.CanSet() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		}
		for i := 0; i < v.Len(); i++ {
			normalizeValue(v.Index(i))
		}
	}
}

func walk(m map[string]any, path string, create bool) (parent map[string]any, last string, err error) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		nx, ok := cur[p].(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("unknown section %q", path)
		}
		cur = nx
	}
	last = parts[len(parts)-1]
	if _, ok := cur[last]; !ok && !create {
		return nil, "", fmt.Errorf("unknown section %q", path)
	}
	return cur, last, nil
}

// Get returns a section (object or array) as generic JSON.
func Get(c *Config, path string) (any, error) {
	m := ToMap(c)
	parent, last, err := walk(m, path, false)
	if err != nil {
		return nil, err
	}
	return parent[last], nil
}

func keyString(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

// ErrNotFound is returned when a collection item does not exist.
type ErrNotFound struct{ Section, Key string }

func (e ErrNotFound) Error() string { return fmt.Sprintf("%s %q not found", e.Section, e.Key) }

// Op is a mutation on a section.
type Op struct {
	Kind   string         // replace, create, update, delete, move
	Path   string         // section path
	Key    string         // item key (update/delete/move)
	Item   map[string]any // payload (object or item)
	Before string         // move: place before this key
	After  string         // move: place after this key
}

// Apply executes a mutation and returns the resulting configuration. The
// input is not modified. The resulting key is returned for create ops.
func Apply(c *Config, op Op) (*Config, string, error) {
	sec, ok := SectionByPath(op.Path)
	if !ok {
		return nil, "", fmt.Errorf("unknown section %q", op.Path)
	}
	m := ToMap(c)
	parent, last, err := walk(m, op.Path, false)
	if err != nil {
		return nil, "", err
	}
	resultKey := op.Key
	if !sec.Collection {
		if op.Kind != "replace" && op.Kind != "update" {
			return nil, "", fmt.Errorf("%s is not a collection", op.Path)
		}
		cur, _ := parent[last].(map[string]any)
		merged := mergeObject(cur, op.Item)
		parent[last] = merged
	} else {
		arr, _ := parent[last].([]any)
		idx := -1
		if op.Key != "" {
			for i, it := range arr {
				if im, ok := it.(map[string]any); ok && keyString(im[sec.Key]) == op.Key {
					idx = i
				}
			}
		}
		switch op.Kind {
		case "replace":
			items, ok := op.Item["items"].([]any)
			if !ok {
				return nil, "", fmt.Errorf("replace on a collection needs {\"items\": [...]}")
			}
			arr = items
		case "create":
			item := cloneMap(op.Item)
			if sec.AutoID {
				if k := keyString(item[sec.Key]); k == "" || k == "0" || item[sec.Key] == nil {
					max := 0
					for _, it := range arr {
						if im, ok := it.(map[string]any); ok {
							if n, err := strconv.Atoi(keyString(im[sec.Key])); err == nil && n > max {
								max = n
							}
						}
					}
					item[sec.Key] = max + 1
				}
			}
			resultKey = keyString(item[sec.Key])
			if resultKey == "" {
				return nil, "", fmt.Errorf("%s is required", sec.Key)
			}
			for _, it := range arr {
				if im, ok := it.(map[string]any); ok && keyString(im[sec.Key]) == resultKey {
					return nil, "", fmt.Errorf("%s %q already exists", sec.Title, resultKey)
				}
			}
			item = mergeObject(templateFor(op.Path), item)
			arr = append(arr, item)
		case "update":
			if idx < 0 {
				return nil, "", ErrNotFound{sec.Title, op.Key}
			}
			old := arr[idx].(map[string]any)
			n := mergeObject(old, op.Item)
			if sec.Key != "" {
				resultKey = keyString(n[sec.Key])
			}
			arr[idx] = n
		case "delete":
			if idx < 0 {
				return nil, "", ErrNotFound{sec.Title, op.Key}
			}
			arr = append(arr[:idx], arr[idx+1:]...)
		case "move":
			if idx < 0 {
				return nil, "", ErrNotFound{sec.Title, op.Key}
			}
			it := arr[idx]
			arr = append(arr[:idx], arr[idx+1:]...)
			ref := op.Before
			if ref == "" {
				ref = op.After
			}
			pos := -1
			for i, x := range arr {
				if keyString(x.(map[string]any)[sec.Key]) == ref {
					pos = i
				}
			}
			if pos < 0 {
				return nil, "", ErrNotFound{sec.Title, ref}
			}
			if op.After != "" {
				pos++
			}
			arr = append(arr[:pos], append([]any{it}, arr[pos:]...)...)
		default:
			return nil, "", fmt.Errorf("unknown op %q", op.Kind)
		}
		parent[last] = arr
	}
	nc, err := FromMap(m)
	if err != nil {
		return nil, "", err
	}
	return nc, resultKey, nil
}

// mergeObject overlays src onto dst (shallow at item level, deep for nested objects).
func mergeObject(dst, src map[string]any) map[string]any {
	out := cloneMap(dst)
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := out[k].(map[string]any); ok {
				out[k] = mergeObject(dm, sm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var o map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	_ = d.Decode(&o)
	if o == nil {
		o = map[string]any{}
	}
	return o
}

// ElemType returns the Go type of a section (element type for collections).
func ElemType(path string) (reflect.Type, bool) {
	t := reflect.TypeOf(Config{})
	for _, p := range strings.Split(path, ".") {
		f, ok := fieldByTag(t, p)
		if !ok {
			return nil, false
		}
		t = f.Type
	}
	if t.Kind() == reflect.Slice {
		return t.Elem(), true
	}
	return t, true
}

// FieldType resolves a dotted field inside a struct type (for nested collections).
func FieldType(t reflect.Type, field string) (reflect.Type, bool) {
	for _, p := range strings.Split(field, ".") {
		f, ok := fieldByTag(t, p)
		if !ok {
			return nil, false
		}
		t = f.Type
	}
	return t, true
}

func fieldByTag(t reflect.Type, tag string) (reflect.StructField, bool) {
	if t.Kind() != reflect.Struct {
		return reflect.StructField{}, false
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if strings.Split(f.Tag.Get("json"), ",")[0] == tag {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// FieldNames lists the JSON field names of a struct type, sorted.
func FieldNames(t reflect.Type) []string {
	var out []string
	if t.Kind() != reflect.Struct {
		return nil
	}
	for i := 0; i < t.NumField(); i++ {
		out = append(out, strings.Split(t.Field(i).Tag.Get("json"), ",")[0])
	}
	sort.Strings(out)
	return out
}

// templateFor returns sensible defaults for new collection items.
func templateFor(path string) map[string]any {
	t, ok := ElemType(path)
	if !ok {
		return map[string]any{}
	}
	z := reflect.New(t).Elem()
	normalizeValue(z)
	// defaults that differ from Go zero values
	set := func(name string, val any) {
		if f := z.FieldByNameFunc(func(n string) bool {
			sf, _ := t.FieldByName(n)
			return strings.Split(sf.Tag.Get("json"), ",")[0] == name
		}); f.IsValid() && f.CanSet() {
			f.Set(reflect.ValueOf(val).Convert(f.Type()))
		}
	}
	set("enabled", true)
	switch path {
	case "interfaces":
		set("mode", "none")
		set("role", "undefined")
		set("ipv6_mode", "none")
	case "policies":
		set("action", "accept")
		set("schedule", "always")
		set("src_intf", []string{"any"})
		set("dst_intf", []string{"any"})
		set("src_addr", []string{"all"})
		set("dst_addr", []string{"all"})
		set("service", []string{"ALL"})
		set("log", true)
	case "nat.snat":
		set("translation", "masquerade")
	case "nat.dnat":
		set("protocol", "tcp")
		set("auto_policy", true)
	case "routes":
		set("type", "unicast")
	case "zones":
		set("intrazone", "allow")
	case "addresses":
		set("type", "subnet")
	case "dhcp.servers":
		set("lease_time", "12h")
	case "dns.records":
		set("type", "A")
		set("ttl", 300)
	case "wireguard":
		set("mtu", 1420)
		set("listen_port", 51820)
		set("role", "vpn")
	case "openvpn":
		set("mode", "server")
		set("proto", "udp")
		set("port", 1194)
		set("cipher", "AES-256-GCM")
		set("role", "vpn")
		set("max_clients", 32)
		set("auth", "certificate+password")
		set("session_hours", 8)
		set("push_dns", true)
	case "users":
		set("two_factor", "none")
	case "proxy.hosts":
		set("tls", "acme")
		set("balance", "round_robin")
		set("force_https", true)
		set("hsts", true)
		set("http2", true)
		set("websockets", true)
		set("max_body_mb", 100)
		set("timeout_sec", 60)
	case "ipsec":
		set("ike_proposals", "aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048")
		set("esp_proposals", "aes256gcm16-ecp384,aes256-sha256-modp2048")
		set("start_action", "start")
		set("dpd_delay", 30)
		set("role", "vpn")
		set("local_address", "%any")
	case "monitoring.alerts":
		set("operator", ">")
		set("severity", "warning")
		set("for_sec", 60)
	case "monitoring.exporters":
		set("interval_sec", 30)
		set("streams", []string{"metrics"})
	}
	b, _ := json.Marshal(z.Interface())
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	_ = d.Decode(&m)
	return m
}

// Template is the exported form of templateFor.
func Template(path string) map[string]any { return templateFor(path) }
