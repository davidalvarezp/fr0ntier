// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, PUT, card, badge, chips, fmtBits, fmtTime, ago, pageHead, tabs, toast, errToast, can, every, icon, navigate } from '../core.js';
import { crudPage, objectForm, table, yesNo, buildForm } from '../ui.js';

const roleOpts = [['lan', 'LAN'], ['wan', 'WAN'], ['dmz', 'DMZ'], ['mgmt', 'Management'], ['vpn', 'VPN'], ['undefined', 'Undefined']];
const accessOpts = [['https', 'HTTPS (admin)'], ['ssh', 'SSH'], ['ping', 'PING'], ['dns', 'DNS'], ['dhcp', 'DHCP'], ['ntp', 'NTP'], ['prometheus', 'Prometheus']];
const roleBadge = (r) => badge(r === 'undefined' || !r ? '—' : r.toUpperCase(), r === 'wan' ? 'warn' : r === 'lan' ? 'ok' : r === 'vpn' ? 'info' : 'muted');

export function interfaceFields(obj, creating) {
  return [
    { k: 'name', label: 'Name', keyField: true, required: true, group: 'General', help: 'Kernel name, e.g. port1, lan1, wan1, vlan10 (max 15 chars). Physical ports are renamed by MAC.' },
    { k: 'type', label: 'Type', type: 'select', group: 'General', options: [['physical', 'Physical port'], ['vlan', 'VLAN (802.1Q)'], ['bridge', 'Bridge / software switch'], ['wifi', 'Wi-Fi']] },
    { k: 'alias', label: 'Alias', group: 'General', placeholder: 'e.g. Internet, Office LAN' },
    { k: 'role', label: 'Role', type: 'select', options: roleOpts, group: 'General' },
    { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'General' },
    { k: 'description', label: 'Description', group: 'General' },
    { k: 'mac', label: 'MAC address', group: 'General', show: (o) => o.type === 'physical' || o.type === 'wifi', help: 'The port name is pinned to this MAC (stable with USB adapters).' },
    { k: 'parent', label: 'Parent interface', type: 'select', group: 'General', show: (o) => o.type === 'vlan', options: () => ['', ...(window.__ifs || [])] },
    { k: 'vlan_id', label: 'VLAN ID', type: 'number', min: 1, max: 4094, group: 'General', show: (o) => o.type === 'vlan' },
    { k: 'members', label: 'Bridge members', type: 'tags', suggest: 'physical', group: 'General', show: (o) => o.type === 'bridge', help: 'Members must use addressing mode "none".' },
    { k: 'mode', label: 'IPv4 addressing', type: 'select', options: [['static', 'Manual (static)'], ['dhcp', 'DHCP client'], ['none', 'None']], group: 'Addressing' },
    { k: 'addresses', label: 'IP addresses (CIDR)', type: 'tags', group: 'Addressing', placeholder: '192.168.10.1/24', show: (o) => o.mode === 'static' || o.ipv6_mode === 'static' },
    { k: 'gateway', label: 'Default gateway', group: 'Addressing', show: (o) => o.mode === 'static', placeholder: 'optional' },
    { k: 'ipv6_mode', label: 'IPv6', type: 'select', options: [['none', 'Disabled'], ['slaac', 'SLAAC (auto)'], ['dhcpv6', 'DHCPv6 client'], ['static', 'Static']], group: 'Addressing' },
    { k: 'gateway6', label: 'IPv6 gateway', group: 'Addressing', show: (o) => o.ipv6_mode === 'static' },
    { k: 'allow_access', label: 'Administrative access', type: 'checks', options: accessOpts, group: 'Administrative access', help: 'Services of the firewall itself reachable through this interface. Avoid HTTPS/SSH on WAN.' },
    { k: 'mtu', label: 'MTU', type: 'number', group: 'Advanced', placeholder: 'default', min: 0, max: 9216 },
    { k: 'metric', label: 'Route metric / WAN priority', type: 'number', group: 'Advanced', help: 'Lower metric = preferred default route (multi-WAN).' },
    { k: 'egress_shaping_mbit', label: 'Egress shaping (Mbit/s, CAKE)', type: 'number', group: 'Advanced', help: '0 = disabled. Set slightly below your uplink to kill bufferbloat.' },
    { k: 'wifi.mode', label: 'Wi-Fi mode', type: 'select', options: [['ap', 'Access point (LAN)'], ['client', 'Client (WAN)']], group: 'Wi-Fi', show: (o) => o.type === 'wifi' },
    { k: 'wifi.ssid', label: 'SSID', group: 'Wi-Fi', show: (o) => o.type === 'wifi' },
    { k: 'wifi.psk', label: 'Passphrase', type: 'password', group: 'Wi-Fi', show: (o) => o.type === 'wifi' },
    { k: 'wifi.security', label: 'Security', type: 'select', options: [['wpa2', 'WPA2-Personal'], ['wpa2-wpa3', 'WPA2/WPA3 mixed'], ['wpa3', 'WPA3-SAE']], group: 'Wi-Fi', show: (o) => o.type === 'wifi' },
    { k: 'wifi.country', label: 'Country code', group: 'Wi-Fi', show: (o) => o.type === 'wifi' && o.wifi?.mode === 'ap', placeholder: 'ES' },
    { k: 'wifi.band', label: 'Band', type: 'select', options: [['2.4', '2.4 GHz'], ['5', '5 GHz']], group: 'Wi-Fi', show: (o) => o.type === 'wifi' && o.wifi?.mode === 'ap' },
    { k: 'wifi.channel', label: 'Channel', type: 'number', group: 'Wi-Fi', show: (o) => o.type === 'wifi' && o.wifi?.mode === 'ap', help: '0 = default (6 or 36)' },
    { k: 'wifi.hidden', label: 'Hidden SSID', type: 'toggle', group: 'Wi-Fi', show: (o) => o.type === 'wifi' },
    { k: 'monitor.enabled', label: 'Gateway monitoring', type: 'toggle', toggleLabel: 'Ping a target through this link', group: 'Link health & failover' },
    { k: 'monitor.target', label: 'Target IP', group: 'Link health & failover', placeholder: '9.9.9.9', show: (o) => o.monitor?.enabled },
    { k: 'monitor.interval_sec', label: 'Interval (s)', type: 'number', group: 'Link health & failover', show: (o) => o.monitor?.enabled },
    { k: 'monitor.fail_count', label: 'Failures before down', type: 'number', group: 'Link health & failover', show: (o) => o.monitor?.enabled },
    { k: 'monitor.failover', label: 'Failover', type: 'toggle', toggleLabel: 'Demote default route when down', group: 'Link health & failover', show: (o) => o.monitor?.enabled },
  ];
}
