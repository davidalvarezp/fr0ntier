// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, PUT, card, badge, chips, fmtNum, pageHead, toast, errToast, can, every, icon, navigate, errBox, loading } from '../core.js';
import { crudPage, table, yesNo, actionBadge, buildForm } from '../ui.js';

let hits = {};
async function loadHits() {
  try {
    const m = await GET('/monitor/metrics?prefix=fr0ntier_rule_');
    hits = {};
    for (const x of m) {
      const r = x.labels.rule;
      hits[r] = hits[r] || {};
      if (x.name === 'fr0ntier_rule_packets_total') hits[r].packets = x.value;
      if (x.name === 'fr0ntier_rule_bytes_total') hits[r].bytes = x.value;
      if (x.name === 'fr0ntier_rule_packets_per_second') hits[r].pps = x.value;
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
      { label: 'Source', render: (r) => h('div', null, chips(r.src_addr), r.groups?.length ? h('div', { class: 'mt-xs' }, r.groups.map((g) => h('span', { class: 'badge info ident', title: 'VPN user group' }, icon('user'), g))) : null), sort: false },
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
      { k: 'groups', label: 'User groups (VPN identity)', type: 'tags', suggest: 'user_groups', group: 'Match', help: 'Only connected OpenVPN users of these groups. Empty = any source.' },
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

export async function snat(page) {
  await crudPage(page, {
    title: 'Source NAT', sub: 'Explicit outbound NAT rules, evaluated before the per-policy NAT option.', section: 'nat.snat', key: 'id', itemLabel: 'SNAT rule', newLabel: 'Create SNAT rule',
    columns: [{ label: 'ID', k: 'id', num: true }, { label: 'Outgoing', render: (r) => chips(r.out_intf) }, { label: 'Source', render: (r) => chips(r.src_addr) },
      { label: 'Destination', render: (r) => chips(r.dst_addr) }, { label: 'Translation', render: (r) => (r.translation === 'snat' ? h('span', { class: 'mono' }, '→ ' + r.to_address) : badge(r.translation, r.translation === 'none' ? 'muted' : 'info')) },
      { label: 'Comment', k: 'comment' }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: () => ({ id: 0, src_addr: ['all'], dst_addr: ['all'] }),
    fields: [{ k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' }, { k: 'out_intf', label: 'Outgoing interface / zone', type: 'tags', suggest: 'intf' },
      { k: 'src_addr', label: 'Source', type: 'tags', suggest: 'addresses' }, { k: 'dst_addr', label: 'Destination', type: 'tags', suggest: 'addresses' },
      { k: 'translation', label: 'Translation', type: 'select', options: [['masquerade', 'Masquerade (interface address)'], ['snat', 'Static SNAT'], ['none', 'No NAT (exempt)']] },
      { k: 'to_address', label: 'Translate to', show: (o) => o.translation === 'snat' }, { k: 'comment', label: 'Comment', full: true }],
  });
}

export async function addresses(page) {
  await crudPage(page, {
    title: 'Addresses', sub: 'Hosts, subnets, ranges and FQDN objects (FQDNs are re-resolved every minute).', section: 'addresses', itemLabel: 'Address', newLabel: 'Create address',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Type', k: 'type', render: (r) => badge(r.type, r.type === 'fqdn' ? 'info' : 'muted') },
      { label: 'Value', k: 'value', render: (r) => h('span', { class: 'mono' }, r.value) }, { label: 'Description', k: 'description' }],
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'type', label: 'Type', type: 'select', options: [['subnet', 'IP / subnet'], ['range', 'IP range'], ['fqdn', 'FQDN']] },
      { k: 'value', label: 'Value', placeholder: '192.168.10.0/24 · 10.0.0.5-10.0.0.9 · host.example.com' }, { k: 'description', label: 'Description' }],
  });
}

export async function addressGroups(page) {
  await crudPage(page, {
    title: 'Address Groups', section: 'address_groups', itemLabel: 'Address group', newLabel: 'Create group',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Members', render: (r) => chips(r.members) }, { label: 'Description', k: 'description' }],
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'description', label: 'Description' }, { k: 'members', label: 'Members', type: 'tags', suggest: 'addresses' }],
  });
}

export async function services(page) {
  await crudPage(page, {
    title: 'Services', sub: 'Predefined and custom protocol/port definitions', section: 'services', itemLabel: 'Service', newLabel: 'Create service',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Protocol', k: 'protocol', render: (r) => badge(r.protocol.toUpperCase(), 'muted') },
      { label: 'Ports / type', render: (r) => h('span', { class: 'mono' }, r.ports || r.icmp_type || (r.proto_number ? 'proto ' + r.proto_number : 'any')) }, { label: 'Description', k: 'description' }],
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'protocol', label: 'Protocol', type: 'select', options: ['tcp', 'udp', 'tcp/udp', 'icmp', 'icmpv6', 'ip'] },
      { k: 'ports', label: 'Destination ports', placeholder: '80,443,8000-8100', show: (o) => ['tcp', 'udp', 'tcp/udp'].includes(o.protocol) },
      { k: 'icmp_type', label: 'ICMP type', placeholder: 'echo-request (empty = all)', show: (o) => o.protocol.startsWith('icmp') },
      { k: 'proto_number', label: 'IP protocol number (0 = any)', type: 'number', show: (o) => o.protocol === 'ip' }, { k: 'description', label: 'Description', full: true }],
  });
}

export async function serviceGroups(page) {
  await crudPage(page, {
    title: 'Service Groups', section: 'service_groups', itemLabel: 'Service group', newLabel: 'Create group',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Members', render: (r) => chips(r.members) }, { label: 'Description', k: 'description' }],
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'description', label: 'Description' }, { k: 'members', label: 'Members', type: 'tags', suggest: 'services' }],
  });
}

export async function schedules(page) {
  const days = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']];
  await crudPage(page, {
    title: 'Schedules', sub: 'Time windows for policies (firewall local time)', section: 'schedules', itemLabel: 'Schedule', newLabel: 'Create schedule',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Days', render: (r) => chips(r.days) }, { label: 'Time', render: (r) => h('span', { class: 'mono' }, `${r.start} – ${r.end}`) }, { label: 'Description', k: 'description' }],
    defaults: () => ({ days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '18:00' }),
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'description', label: 'Description' }, { k: 'days', label: 'Days', type: 'checks', options: days },
      { k: 'start', label: 'Start (HH:MM)' }, { k: 'end', label: 'End (HH:MM)' }],
  });
}

export async function lookup(page) {
  page.appendChild(pageHead('Policy Lookup', 'Simulate a new connection and see which rule would match - without sending a packet'));
  const opts = await GET('/meta/options');
  const form = buildForm([
    { k: 'src_ip', label: 'Source IP', placeholder: '192.168.10.50' }, { k: 'dst_ip', label: 'Destination IP', placeholder: '1.1.1.1' },
    { k: 'proto', label: 'Protocol', type: 'select', options: ['tcp', 'udp', 'icmp', 'icmpv6'] }, { k: 'dst_port', label: 'Destination port', type: 'number', show: (o) => o.proto === 'tcp' || o.proto === 'udp' },
    { k: 'in_intf', label: 'Incoming interface', type: 'select', options: [['', 'auto (from source address)'], ...opts.interfaces.map((i) => i.name)] },
    { k: 'user', label: 'VPN user', type: 'select', options: [['', 'none'], ...(opts.users || [])], help: 'For identity-based policies.' },
    { k: 'source', label: 'Configuration', type: 'select', options: [['running', 'Running'], ['candidate', 'Candidate (uncommitted)']], virtual: false },
  ], { proto: 'tcp', dst_port: 443, in_intf: '', user: '', source: 'running' });
  const out = h('div', { class: 'mt' });
  const run = async () => {
    const v = form.value();
    clear(out).appendChild(loading());
    try {
      const r = await POST('/tools/lookup?source=' + v.source, { src_ip: v.src_ip, dst_ip: v.dst_ip, proto: v.proto, dst_port: Number(v.dst_port) || 0, in_intf: v.in_intf, user: v.user });
      clear(out);
      const act = r.action === 'accept' ? 'ok' : r.action === 'input-chain' ? 'info' : 'crit';
      out.append(card('Result', h('div', { class: 'card-body' },
        h('div', { style: { display: 'flex', gap: '16px', alignItems: 'center', flexWrap: 'wrap' } },
          h('span', { class: 'badge ' + act, style: { fontSize: '14px', padding: '4px 12px' } }, (r.action || '').toUpperCase()),
          h('span', null, 'matched by ', h('b', null, r.policy ? `policy ${r.policy.id} "${r.policy.name}"` : r.matched)),
          h('span', { class: 'muted' }, `ingress ${r.in_intf || '?'} → egress ${r.out_intf || '?'}`)),
        r.dnat ? h('div', { class: 'mt note' }, 'Destination NAT: ', h('code', null, r.dnat)) : null,
        r.snat ? h('div', { class: 'mt note' }, 'Source NAT: ', r.snat) : null,
        (r.warnings || []).map((w) => h('div', { class: 'mt note' }, icon('alert'), ' ', w)))));
      if (r.steps?.length) out.append(h('div', { class: 'mt' }, card('Evaluation trace', table({ columns: [
        { label: '', render: (s) => (s.match ? badge('MATCH', 'ok') : h('span', { class: 'muted' }, 'skip')), sort: false },
        { label: 'Policy', k: 'policy_id', num: true }, { label: 'Name', k: 'name' }, { label: 'Reason', k: 'reason', render: (s) => s.reason || h('b', null, 'all conditions met') }],
      rows: r.steps }))));
    } catch (e) { clear(out).appendChild(errBox(e)); }
  };
  page.append(card('Connection', h('div', { class: 'card-body' }, form.el, h('div', { class: 'btn-row mt' }, h('button', { class: 'btn primary', onclick: run }, icon('search'), 'Run lookup')))), out);
}

export async function analyzer(page) {
  page.appendChild(pageHead('Rule Analyzer', 'Detects shadowed, redundant and overly permissive rules, unused objects and risky exposure',
    h('button', { class: 'btn', onclick: () => load() }, icon('refresh'), 'Re-run')));
  const out = h('div');
  page.appendChild(out);
  const load = async () => {
    clear(out).appendChild(loading());
    const f = await GET('/tools/analyze');
    clear(out);
    const by = (s) => f.filter((x) => x.severity === s).length;
    out.append(h('div', { class: 'grid g3' },
      ...[['critical', 'crit'], ['warning', 'warn'], ['info', 'info']].map(([s, k]) => card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, badge(s, k)), h('div', { class: 'value' }, by(s)))))));
    out.append(h('div', { class: 'mt' }, card(`Findings (${f.length})`, table({ columns: [
      { label: 'Severity', k: 'severity', render: (x) => badge(x.severity, x.severity === 'critical' ? 'crit' : x.severity === 'warning' ? 'warn' : 'info') },
      { label: 'Check', k: 'code', render: (x) => h('code', null, x.code) },
      { label: 'Policy', k: 'policy', num: true, render: (x) => x.policy || '–' },
      { label: 'Finding', k: 'message' }], rows: f, empty: 'No findings - the rule base looks clean',
    onRow: (x) => { if (x.policy) navigate('/policy/firewall'); } }))));
  };
  await load();
}

export { PUT, toast, errToast, can };
