// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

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
// registry drives the REST API, the web UI and the FortiOS-style CLI.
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
