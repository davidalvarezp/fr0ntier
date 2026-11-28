// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package dns implements the fr0ntier DNS server: a caching, filtering,
// forwarding resolver with local zones, DHCP host registration, DoT/DoH
// upstreams, Pi-hole style blocklists, query logging and statistics.
package dns

// ServerConfig is rendered by the management daemon into /etc/fr0ntier/dns.json.
type ServerConfig struct {
	Listen           []string            `json:"listen"`
	Upstreams        []string            `json:"upstreams"`
	Bootstrap        []string            `json:"bootstrap"`
	Strategy         string              `json:"strategy"`
	CacheSize        int                 `json:"cache_size"`
	MinTTL           int                 `json:"min_ttl"`
	MaxTTL           int                 `json:"max_ttl"`
	LocalDomain      string              `json:"local_domain"`
	Hostname         string              `json:"hostname"`
	HostIPs          []string            `json:"host_ips"`
	Records          []Record            `json:"records"`
	Forwarders       map[string][]string `json:"forwarders"`
	Blocking         bool                `json:"blocking"`
	BlockMode        string              `json:"block_mode"`
	Lists            []List              `json:"lists"`
	UpdateHours      int                 `json:"update_hours"`
	Allow            []string            `json:"allow"`
	Deny             []string            `json:"deny"`
	Bypass           []string            `json:"bypass"`
	AllowNets        []string            `json:"allow_nets"`
	LeasesFile       string              `json:"leases_file"`
	RegisterDHCP     bool                `json:"register_dhcp"`
	RebindProtection bool                `json:"rebind_protection"`
	RateLimitQPS     int                 `json:"rate_limit_qps"`
	QueryLog         bool                `json:"query_log"`
	QueryLogDir      string              `json:"query_log_dir"`
	QueryLogDays     int                 `json:"query_log_days"`
	Anonymize        bool                `json:"anonymize"`
	StatsSocket      string              `json:"stats_socket"`
	StateDir         string              `json:"state_dir"`
}

type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

type List struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}
