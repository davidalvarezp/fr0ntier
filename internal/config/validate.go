// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// FieldError is a validation error bound to a JSON path.
type FieldError struct {
	Path string `json:"path"`
	Msg  string `json:"message"`
}

func (e FieldError) Error() string { return e.Path + ": " + e.Msg }

type Errors []FieldError

func (e Errors) Error() string {
	var s []string
	for _, x := range e {
		s = append(s, x.Error())
	}
	return strings.Join(s, "; ")
}

var (
	reIfName   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,14}$`)
	reObjName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:+-]{0,62}$`)
	reHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reDomain   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reMAC      = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	reHHMM     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	reLease    = regexp.MustCompile(`^([0-9]+[smhd]?|infinite)$`)
	reFQDN     = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
)

var (
	validRoles   = set("wan", "lan", "dmz", "mgmt", "vpn", "undefined", "")
	validAccess  = set("https", "ssh", "ping", "dns", "dhcp", "ntp", "prometheus")
	validDays    = set("mon", "tue", "wed", "thu", "fri", "sat", "sun")
	validRRTypes = set("A", "AAAA", "CNAME", "TXT", "MX", "PTR", "SRV")
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range v {
		m[x] = true
	}
	return m
}

type validator struct {
	c    *Config
	errs Errors
}

func (v *validator) add(path, f string, a ...any) {
	v.errs = append(v.errs, FieldError{path, fmt.Sprintf(f, a...)})
}

// Validate performs full semantic validation. A nil result means the
// configuration can be committed.
func Validate(c *Config) Errors {
	v := &validator{c: c}
	v.system()
	v.interfaces()
	v.zones()
	v.objects()
	v.policies()
	v.nat()
	v.routes()
	v.dhcp()
	v.dns()
	v.vpn()
	v.firewall()
	v.monitoring()
	return v.errs
}

func (v *validator) system() {
	s := v.c.System
	if !reHostname.MatchString(s.Hostname) {
		v.add("system.hostname", "must be a valid lowercase hostname")
	}
	if s.Domain != "" && !reDomain.MatchString(s.Domain) {
		v.add("system.domain", "invalid domain")
	}
	if s.Admin.HTTPSPort < 1 || s.Admin.HTTPSPort > 65535 {
		v.add("system.admin.https_port", "must be 1-65535")
	}
	if s.SSHPort < 1 || s.SSHPort > 65535 {
		v.add("system.ssh_port", "must be 1-65535")
	}
	for i, h := range s.Admin.TrustedHosts {
		if _, err := ParseAddrValue(h); err != nil {
			v.add(fmt.Sprintf("system.admin.trusted_hosts[%d]", i), "%v", err)
		}
	}
	if s.Admin.SessionTimeoutMin < 1 || s.Admin.SessionTimeoutMin > 1440 {
		v.add("system.admin.session_timeout_min", "must be 1-1440")
	}
	if s.Commit.MaxVersions < 1 || s.Commit.MaxVersions > 50 {
		v.add("system.commit.max_versions", "must be 1-50")
	}
	if s.Commit.ConfirmTimeoutMin < 1 || s.Commit.ConfirmTimeoutMin > 120 {
		v.add("system.commit.confirm_timeout_min", "must be 1-120")
	}
}
