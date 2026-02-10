// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package config defines the Vixia declarative configuration model.
//
// The whole firewall is described by a single JSON document. Administrators
// edit a *candidate* copy; a commit validates it, renders every subsystem and
// atomically replaces the *running* configuration (Palo Alto / Check Point
// style). The last N committed configurations are kept as versions.
package config

const SchemaVersion = 1

type Config struct {
	Meta          Meta           `json:"meta"`
	System        System         `json:"system"`
	Interfaces    []Interface    `json:"interfaces"`
	Zones         []Zone         `json:"zones"`
	Addresses     []Address      `json:"addresses"`
	AddressGroups []AddressGroup `json:"address_groups"`
	Services      []Service      `json:"services"`
	ServiceGroups []ServiceGroup `json:"service_groups"`
	Schedules     []Schedule     `json:"schedules"`
	Policies      []Policy       `json:"policies"`
	NAT           NAT            `json:"nat"`
	Routes        []Route        `json:"routes"`
	DHCP          DHCP           `json:"dhcp"`
	DNS           DNS            `json:"dns"`
	WireGuard     []WGTunnel     `json:"wireguard"`
	OpenVPN       []OpenVPN      `json:"openvpn"`
	IPsec         []IPsec        `json:"ipsec"`
	Firewall      Firewall       `json:"firewall"`
	Monitoring    Monitoring     `json:"monitoring"`
}

type Meta struct {
	Schema int `json:"schema"`
}

// ---------------------------------------------------------------- system
