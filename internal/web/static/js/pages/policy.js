// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, PUT, card, badge, chips, fmtNum, pageHead, toast, errToast, can, every, icon, navigate, errBox, loading } from '../core.js';
import { crudPage, table, yesNo, actionBadge, buildForm } from '../ui.js';

let hits = {};
async function loadHits() {
  try {
    const m = await GET('/monitor/metrics?prefix=vixia_rule_');
    hits = {};
    for (const x of m) {
      const r = x.labels.rule;
      hits[r] = hits[r] || {};
      if (x.name === 'vixia_rule_packets_total') hits[r].packets = x.value;
      if (x.name === 'vixia_rule_bytes_total') hits[r].bytes = x.value;
      if (x.name === 'vixia_rule_packets_per_second') hits[r].pps = x.value;
    }
  } catch (e) { /* ignore */ }
}

export async function policies(page) {
  const c = await crudPage(page, {
    title: 'Firewall Policy', sub: 'Evaluated top-down, first match wins. Drag rows to reorder. Implicit deny at the end.', section: 'policies', key: 'id', labelKey: 'name',
    itemLabel: 'Policy', newLabel: 'Create policy', reorder: true, wide: true,
    columns: [
      { label: 'ID', k: 'id', num: true, render: (r) => h('span', { class: 'mono' }, r.id) },
      { label: 'Name', k: 'name', render: (r) => h('div', null, h('b', null, r.name || '–'), r.comment ? h('div', { class: 'muted', style: { fontSize: '11.5px' } }, r.comment) : null) },
      { label: 'From', render: (r) => chips(r.src_intf), sort: false },
      { label: 'To', render: (r) => chips(r.dst_intf), sort: false },
      { label: 'Source', render: (r) => chips(r.src_addr), sort: false },
      { label: 'Destination', render: (r) => chips(r.dst_addr), sort: false },
      { label: 'Service', render: (r) => chips(r.service), sort: false },
      { label: 'Schedule', k: 'schedule', render: (r) => (r.schedule === 'always' ? h('span', { class: 'muted' }, 'always') : badge(r.schedule, 'info')) },
      { label: 'Action', k: 'action', render: (r) => actionBadge(r.action) },
      { label: 'NAT', render: (r) => (r.nat ? badge('NAT', 'info') : h('span', { class: 'muted' }, '–')), sort: false },
      { label: 'Log', render: (r) => (r.log ? icon('check') : h('span', { class: 'muted' }, '–')), sort: false },
      { label: 'Hits', num: true, sortValue: (r) => hits['pol:' + r.id]?.packets || 0, render: (r) => { const x = hits['pol:' + r.id]; return x ? h('span', { title: `${(x.pps || 0).toFixed(1)} pps` }, fmtNum(x.packets)) : h('span', { class: 'muted' }, '0'); } },
    ],
    afterLoad: loadHits,
    defaults: () => ({ id: 0 }),
    cloneKey: (c2) => { c2.id = 0; c2.name = (c2.name || 'policy') + '-copy'; },
    fields: [
      { k: 'name', label: 'Name', group: 'Policy' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Policy' },
      { k: 'src_intf', label: 'Incoming interface / zone', type: 'tags', suggest: 'intf', group: 'Match' },
      { k: 'dst_intf', label: 'Outgoing interface / zone', type: 'tags', suggest: 'intf', group: 'Match' },
      { k: 'src_addr', label: 'Source', type: 'tags', suggest: 'addresses', group: 'Match', help: 'Address objects, groups, IPs, CIDRs or ranges. "all" = any.' },
      { k: 'dst_addr', label: 'Destination', type: 'tags', suggest: 'addresses', group: 'Match' },
      { k: 'service', label: 'Service', type: 'tags', suggest: 'services', group: 'Match', help: '"ALL" = any protocol' },
      { k: 'schedule', label: 'Schedule', type: 'select', options: () => ['always', ...((window.__opts && window.__opts.schedules) || []).filter((s) => s !== 'always')], group: 'Match' },
      { k: 'action', label: 'Action', type: 'select', options: [['accept', 'ACCEPT'], ['deny', 'DENY (silent drop)'], ['reject', 'REJECT (reset / ICMP)']], group: 'Action' },
      { k: 'nat', label: 'NAT', type: 'toggle', toggleLabel: 'Masquerade to the outgoing interface address', group: 'Action', show: (o) => o.action === 'accept' },
      { k: 'log', label: 'Logging', type: 'toggle', toggleLabel: 'Log new sessions', group: 'Action' },
      { k: 'comment', label: 'Comment', full: true, group: 'Action' }],
    toolbar: () => [h('button', { class: 'btn sm', onclick: () => navigate('/policy/lookup') }, icon('search'), 'Policy lookup'),
      h('button', { class: 'btn sm', onclick: () => navigate('/policy/analyzer') }, icon('shield'), 'Analyze')],
  });
  window.__opts = await GET('/meta/options');
  every(15000, () => c.reload());
}

export async function dnat(page) {
  await crudPage(page, {
    title: 'Port Forwarding (DNAT)', sub: 'Publish internal services. "Auto policy" adds the matching forward rule automatically.', section: 'nat.dnat', key: 'id', labelKey: 'name', itemLabel: 'Port forward', newLabel: 'Create port forward',
    columns: [{ label: 'ID', k: 'id', num: true }, { label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Incoming', render: (r) => chips(r.in_intf) },
      { label: 'Protocol', k: 'protocol' }, { label: 'External', render: (r) => h('span', { class: 'mono' }, `${r.ext_address || '*'}:${r.ext_port}`) },
      { label: 'Internal', render: (r) => h('span', { class: 'mono' }, `${r.int_address}:${r.int_port || r.ext_port}`) }, { label: 'Source', render: (r) => chips(r.src_addr?.length ? r.src_addr : ['all']) },
      { label: 'Auto policy', render: (r) => yesNo(r.auto_policy) }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: () => ({ id: 0, in_intf: [] }),
    fields: [{ k: 'name', label: 'Name' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
      { k: 'in_intf', label: 'Incoming interface / zone', type: 'tags', suggest: 'intf' }, { k: 'protocol', label: 'Protocol', type: 'select', options: ['tcp', 'udp', 'tcp/udp'] },
      { k: 'ext_address', label: 'External IP (optional)', placeholder: 'any address of the interface' }, { k: 'ext_port', label: 'External port / range', placeholder: '443' },
      { k: 'int_address', label: 'Internal IP' }, { k: 'int_port', label: 'Internal port', placeholder: 'same as external' },
      { k: 'src_addr', label: 'Allowed sources', type: 'tags', suggest: 'addresses', help: 'Empty = anyone' },
      { k: 'auto_policy', label: 'Firewall policy', type: 'toggle', toggleLabel: 'Create the forward rule automatically' }, { k: 'log', label: 'Logging', type: 'toggle', toggleLabel: 'Log connections' },
      { k: 'comment', label: 'Comment', full: true }],
  });
}
