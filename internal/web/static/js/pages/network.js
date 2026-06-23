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

export async function interfaces(page) {
  const opts = await GET('/meta/options');
  window.__ifs = opts.physical;
  let live = {};
  const nicsCard = h('div');
  const c = await crudPage(page, {
    title: 'Interfaces', sub: 'Physical ports, VLANs, bridges and Wi-Fi. VPN tunnels appear here once defined in VPN.', section: 'interfaces', itemLabel: 'Interface', newLabel: 'Create interface', wide: true,
    columns: [
      { label: 'Status', render: (r) => (!r.enabled ? badge('disabled', 'muted') : live[r.name]?.up ? badge('up', 'ok') : badge('down', 'crit')), sort: false },
      { label: 'Name', k: 'name', render: (r) => h('div', null, h('b', { class: 'mono' }, r.name), r.alias ? h('div', { class: 'muted', style: { fontSize: '12px' } }, r.alias) : null) },
      { label: 'Type', k: 'type', render: (r) => r.type + (r.type === 'vlan' ? ` ${r.vlan_id} @ ${r.parent}` : '') },
      { label: 'Role', k: 'role', render: (r) => roleBadge(r.role) },
      { label: 'Addressing', render: (r) => (r.mode === 'dhcp' ? h('span', null, badge('DHCP', 'info'), ' ', chips(live[r.name]?.addresses)) : r.mode === 'static' ? chips(r.addresses) : h('span', { class: 'muted' }, 'none')) },
      { label: 'Access', render: (r) => chips(r.allow_access), sort: false },
      { label: 'RX', num: true, render: (r) => fmtBits(live[r.name]?.rx_bps) },
      { label: 'TX', num: true, render: (r) => fmtBits(live[r.name]?.tx_bps) },
    ],
    fields: interfaceFields,
    afterLoad: async () => { try { const s = await GET('/monitor/interfaces'); live = Object.fromEntries(s.map((x) => [x.name, x])); } catch (e) { /* ignore */ } },
    defaults: () => ({ type: 'vlan', mode: 'static', role: 'lan', allow_access: ['ping'], monitor: { enabled: false, target: '', interval_sec: 5, fail_count: 3, failover: false }, wifi: { mode: 'ap', security: 'wpa2', country: 'ES', band: '2.4', channel: 0 } }),
    below: nicsCard,
  });
  // detected hardware
  const nics = await GET('/system/nics');
  const tbl = table({ columns: [
    { label: 'Kernel name', k: 'name', render: (r) => h('b', { class: 'mono' }, r.name) },
    { label: 'MAC', k: 'mac', render: (r) => h('span', { class: 'mono' }, r.mac) },
    { label: 'Driver', k: 'driver' }, { label: 'Bus', k: 'bus' },
    { label: 'Kind', render: (r) => (r.wifi ? 'Wi-Fi' : r.virtual ? 'virtual' : 'Ethernet') },
    { label: 'Link', render: (r) => badge(r.state, r.state === 'up' ? 'ok' : 'muted') },
    { label: 'Speed', render: (r) => (r.speed > 0 ? r.speed + ' Mb/s' : '–') },
    { label: 'Vixia port', render: (r) => (r.assigned ? h('b', { class: 'mono' }, r.assigned) : r.virtual ? '–' : badge('unassigned', 'warn')) },
  ], rows: nics.filter((n) => !n.virtual), empty: 'No hardware detected',
  actions: (r) => (!r.assigned && !r.virtual && can('write') ? h('button', { class: 'btn sm', onclick: async () => {
    const used = new Set(opts.physical);
    let i = 1; while (used.has('port' + i)) i++;
    try {
      await POST('/config/interfaces', { name: r.wifi ? 'wifi' + i : 'port' + i, type: r.wifi ? 'wifi' : 'physical', mac: r.mac, enabled: !r.wifi, mode: 'none', role: 'undefined',
        wifi: { mode: 'ap', security: 'wpa2', country: 'ES', band: '2.4' } });
      toast('Port added - edit it to configure addressing'); c.reload(); window.dispatchEvent(new Event('vixia:changed'));
    } catch (e) { errToast(e); }
  } }, 'Add as port') : null) });
  nicsCard.appendChild(h('div', { class: 'mt' }, card('Detected network hardware', tbl, h('span', { class: 'muted' }, 'Port renames take effect after a reboot'))));
  every(10000, () => c.reload());
}

export async function zones(page) {
  await crudPage(page, {
    title: 'Zones', sub: 'Group interfaces and write policies between zones (LAN, WAN, DMZ, VPN…)', section: 'zones', itemLabel: 'Zone', newLabel: 'Create zone',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Interfaces', render: (r) => chips(r.interfaces) },
      { label: 'Intra-zone traffic', render: (r) => badge(r.intrazone, r.intrazone === 'allow' ? 'ok' : 'crit') }, { label: 'Description', k: 'description' }],
    fields: [{ k: 'name', label: 'Name', keyField: true, required: true }, { k: 'intrazone', label: 'Intra-zone traffic', type: 'select', options: [['allow', 'Allow'], ['deny', 'Deny']] },
      { k: 'interfaces', label: 'Interfaces', type: 'tags', suggest: 'interfaces' }, { k: 'description', label: 'Description', full: true }],
  });
}

export async function routes(page) {
  await crudPage(page, {
    title: 'Static Routes', sub: 'Additional IPv4/IPv6 routes. Default routes come from WAN interfaces and WireGuard tunnels.', section: 'routes', itemLabel: 'Route', newLabel: 'Create route',
    columns: [{ label: 'Name', k: 'name' }, { label: 'Destination', k: 'destination', render: (r) => h('span', { class: 'mono' }, r.destination) },
      { label: 'Gateway', k: 'gateway', render: (r) => h('span', { class: 'mono' }, r.gateway || '–') }, { label: 'Interface', k: 'interface' },
      { label: 'Type', k: 'type' }, { label: 'Metric', k: 'metric', num: true }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    fields: [{ k: 'name', label: 'Name', keyField: true, required: true }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
      { k: 'destination', label: 'Destination (CIDR)', placeholder: '10.20.0.0/16' }, { k: 'type', label: 'Type', type: 'select', options: ['unicast', 'blackhole', 'unreachable'] },
      { k: 'interface', label: 'Interface', type: 'select', options: () => ['', ...(window.__allifs || [])], show: (o) => o.type === 'unicast' }, { k: 'gateway', label: 'Gateway', show: (o) => o.type === 'unicast', placeholder: 'optional for point-to-point links' },
      { k: 'metric', label: 'Metric', type: 'number' }, { k: 'description', label: 'Description' }],
    afterLoad: async () => { const o = await GET('/meta/options'); window.__allifs = o.interfaces.map((i) => i.name); },
  });
}
