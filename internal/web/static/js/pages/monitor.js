// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, card, badge, chips, fmtBits, fmtBytes, fmtNum, fmtTime, fmtUnit, ago, pageHead, seg, tabs, toast, errToast, can, every, icon, drawer, navigate, onCleanup, loading } from '../core.js';
import { crudPage, table, yesNo } from '../ui.js';
import { lineChart, metricChart, querySeries, barList, gauge } from '../charts.js';

const RANGES = [['15m', '15m'], ['1h', '1h'], ['6h', '6h'], ['24h', '24h'], ['7d', '7d'], ['30d', '30d'], ['1y', '1y']];

function chartCard(title, defs, opts = {}, span) {
  const body = h('div', { class: 'card-body' });
  const c = metricChart(body, defs, opts);
  const el = h('div', { class: span || '' }, card(title, body));
  el.chart = c;
  return el;
}

function rangedGrid(page, build) {
  let range = '1h';
  const grid = h('div', { class: 'grid g2' });
  const charts = [];
  const head = seg(RANGES, range, (r) => { range = r; charts.forEach((c) => c.chart.setRange(r)); });
  page.append(h('div', { class: 'btn-row', style: { marginBottom: '12px' } }, h('span', { class: 'muted' }, 'Range'), head), grid);
  build((title, defs, opts, span) => { const c = chartCard(title, defs, { ...opts, range }, span); charts.push(c); grid.appendChild(c); return c; });
  every(30000, () => charts.forEach((c) => c.chart.reload()));
}

export async function overview(page) {
  page.appendChild(pageHead('Monitoring Overview', 'Local time-series storage with automatic downsampling (raw → 1 min → 5 min → 1 h)'));
  const info = await GET('/system/info');
  const s = await GET('/monitor/summary');
  const exp = await GET('/monitor/exporters');
  page.append(h('div', { class: 'grid g4', style: { marginBottom: '14px' } },
    card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, 'Stored series'), h('div', { class: 'value' }, fmtNum(info.tsdb_series)), h('div', { class: 'foot' }, fmtBytes(info.tsdb_bytes) + ' on disk'))),
    card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, 'Log storage'), h('div', { class: 'value' }, fmtBytes(Object.values(info.log_streams || {}).reduce((a, b) => a + b, 0))), h('div', { class: 'foot' }, Object.keys(info.log_streams || {}).join(' · ') || 'no logs yet'))),
    card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, 'Active alerts'), h('div', { class: 'value' }, s.alerts.length), h('div', { class: 'foot' }, s.alerts.filter((a) => a.state === 'firing').length + ' firing'))),
    card(null, h('div', { class: 'stat', style: { cursor: 'pointer' }, onclick: () => navigate('/monitor/exporters') }, h('div', { class: 'label' }, 'Exporters'), h('div', { class: 'value' }, exp.length), h('div', { class: 'foot' }, exp.map((e) => `${e.name}: ${e.errors ? 'errors' : 'ok'}`).join(' · ') || 'none enabled')))));
  rangedGrid(page, (add) => {
    add('CPU usage', [{ name: 'CPU', key: 'fr0ntier_cpu_usage_percent' }], { unit: '%', min: 0, max: 100 });
    add('Memory usage', [{ name: 'Memory', key: 'fr0ntier_memory_used_percent' }], { unit: '%', min: 0, max: 100 });
    const wan = s.interfaces.find((i) => i.role === 'wan') || s.interfaces[0];
    if (wan) add(`WAN throughput · ${wan.name}`, [{ name: 'Download', key: `fr0ntier_iface_rx_bps{iface=${wan.name}}` }, { name: 'Upload', key: `fr0ntier_iface_tx_bps{iface=${wan.name}}` }], { unit: 'bps' });
    add('Sessions (conntrack)', [{ name: 'Sessions', key: 'fr0ntier_conntrack_entries' }], { unit: '' });
    add('DNS queries / blocked', [{ name: 'Queries/s', key: 'fr0ntier_dns_queries_per_second' }, { name: 'Blocked/s', key: 'fr0ntier_dns_blocked_per_second' }], { unit: 'qps' });
    add('Temperature', [{ name: 'SoC', key: 'fr0ntier_temperature_max_celsius' }], { unit: 'C' });
  });
}

export async function traffic(page) {
  page.appendChild(pageHead('Interface Traffic', 'Throughput, packet rates, errors and drops per interface'));
  const ifs = await GET('/monitor/interfaces');
  let sel = (ifs.find((i) => i.role === 'wan') || ifs[0] || {}).name;
  const host = h('div');
  const picker = h('select', { style: { width: '220px' }, onchange: () => { sel = picker.value; draw(); } }, ifs.map((i) => h('option', { value: i.name, selected: i.name === sel }, `${i.name} (${i.kind}${i.role !== 'undefined' ? ', ' + i.role : ''})`)));
  page.append(h('div', { class: 'btn-row', style: { marginBottom: '12px' } }, h('span', { class: 'muted' }, 'Interface'), picker), host);
  const summary = h('div');
  page.append(h('div', { class: 'mt' }, card('All interfaces (live)', summary)));
  const draw = () => {
    clear(host);
    rangedGrid(host, (add) => {
      add('Throughput', [{ name: 'RX', key: `fr0ntier_iface_rx_bps{iface=${sel}}` }, { name: 'TX', key: `fr0ntier_iface_tx_bps{iface=${sel}}` }], { unit: 'bps', height: 240 }, 'span-all');
      add('Packets', [{ name: 'RX', key: `fr0ntier_iface_rx_pps{iface=${sel}}` }, { name: 'TX', key: `fr0ntier_iface_tx_pps{iface=${sel}}` }], { unit: 'pps' });
      add('Errors & drops', [{ name: 'RX errors', key: `fr0ntier_iface_rx_errors_per_second{iface=${sel}}` }, { name: 'RX drops', key: `fr0ntier_iface_rx_drops_per_second{iface=${sel}}` }, { name: 'TX drops', key: `fr0ntier_iface_tx_drops_per_second{iface=${sel}}` }], { unit: '' });
    });
  };
  const tbl = table({ columns: [{ label: 'Interface', k: 'name', render: (i) => h('b', { class: 'mono' }, i.name) }, { label: 'Link', render: (i) => badge(i.up ? 'up' : 'down', i.up ? 'ok' : 'muted') },
    { label: 'Speed', render: (i) => (i.speed_mbps ? i.speed_mbps + ' Mb/s' : '–') }, { label: 'RX', num: true, k: 'rx_bps', render: (i) => fmtBits(i.rx_bps) }, { label: 'TX', num: true, k: 'tx_bps', render: (i) => fmtBits(i.tx_bps) },
    { label: 'RX total', num: true, render: (i) => fmtBytes(i.rx_bytes_total) }, { label: 'TX total', num: true, render: (i) => fmtBytes(i.tx_bytes_total) },
    { label: 'Err/s', num: true, render: (i) => i.errors_per_second.toFixed(1) }, { label: 'Drop/s', num: true, render: (i) => i.drops_per_second.toFixed(1) }], rows: ifs });
  summary.appendChild(tbl);
  draw();
  every(5000, async () => tbl.update(await GET('/monitor/interfaces')));
}

export async function sessions(page) {
  page.appendChild(pageHead('Sessions', 'Connection tracking table (sorted by bytes)'));
  const q = h('input', { class: 'search', placeholder: 'Filter: IP, port, protocol, state…' });
  const total = h('span', { class: 'muted' });
  let paused = false;
  const pause = h('button', { class: 'btn sm', onclick: () => { paused = !paused; pause.replaceChildren(icon(paused ? 'play' : 'pause'), paused ? 'Resume' : 'Pause'); } }, icon('pause'), 'Pause');
  const tbl = table({ columns: [
    { label: 'Proto', k: 'proto' }, { label: 'State', k: 'state', render: (s) => (s.state ? badge(s.state, s.state === 'ESTABLISHED' ? 'ok' : 'muted') : '–') },
    { label: 'Source', render: (s) => h('span', { class: 'mono' }, `${s.src}:${s.sport}`) }, { label: 'Destination', render: (s) => h('span', { class: 'mono' }, `${s.dst}:${s.dport}`) },
    { label: 'NAT', render: (s) => (s.snat ? h('span', { class: 'mono' }, '⇢ ' + s.reply_dst) : s.dnat ? h('span', { class: 'mono' }, 'DNAT ' + s.reply_src) : '–') },
    { label: 'Sent', num: true, k: 'tx_bytes', render: (s) => fmtBytes(s.tx_bytes) }, { label: 'Received', num: true, k: 'rx_bytes', render: (s) => fmtBytes(s.rx_bytes) },
    { label: 'Packets', num: true, render: (s) => fmtNum(s.tx_packets + s.rx_packets) }, { label: 'Expires', num: true, k: 'timeout', render: (s) => s.timeout + 's' }], rows: [], empty: 'No sessions' });
  page.appendChild(card(null, h('div', null, h('div', { class: 'toolbar' }, q, total, h('div', { class: 'grow' }), pause), tbl)));
  const load = async () => { if (paused) return; const r = await GET('/monitor/sessions?limit=1000&q=' + encodeURIComponent(q.value)); tbl.update(r.sessions); total.textContent = `${r.total} sessions`; };
  q.addEventListener('input', load);
  await load();
  every(5000, load);
}

export async function talkers(page) {
  page.appendChild(pageHead('Top Talkers', 'Per-host and per-service throughput computed from conntrack counters (works with fast-path offload)'));
  const hosts = table({ columns: [{ label: 'Host', render: (t) => h('div', null, h('b', null, t.name || t.ip), t.name ? h('div', { class: 'muted mono' }, t.ip) : null) },
    { label: 'Download', num: true, k: 'rx_bps', render: (t) => fmtBits(t.rx_bps) }, { label: 'Upload', num: true, k: 'tx_bps', render: (t) => fmtBits(t.tx_bps) },
    { label: 'Today ↓', num: true, k: 'rx_total', render: (t) => fmtBytes(t.rx_total) }, { label: 'Today ↑', num: true, k: 'tx_total', render: (t) => fmtBytes(t.tx_total) }, { label: 'Sessions', num: true, k: 'sessions' }], rows: [], empty: 'No local hosts with traffic' });
  const apps = h('div');
  page.append(h('div', { class: 'grid g3' }, h('div', { class: 'span2' }, card('Hosts', hosts)), card('Destination services', apps)));
  const svc = { 443: 'HTTPS', 80: 'HTTP', 53: 'DNS', 22: 'SSH', 853: 'DoT', 123: 'NTP', 3478: 'STUN', 51820: 'WireGuard', 1194: 'OpenVPN', 993: 'IMAPS', 25: 'SMTP', 5223: 'Push' };
  const load = async () => {
    const r = await GET('/monitor/talkers');
    hosts.update(r.hosts);
    clear(apps).appendChild(barList(r.apps.slice(0, 12).map((a) => ({ label: `${a.proto}/${a.port}${svc[a.port] ? ' · ' + svc[a.port] : ''} (${a.sessions})`, value: a.bps })), { unit: 'bps' }));
  };
  await load();
  every(10000, load);
}

function logViewer(page, { stream, columns, fields, title }) {
  let range = '1h';
  const q = h('input', { class: 'search', placeholder: 'Full-text search…' });
  const filters = fields.map(([k, label, opts]) => {
    const el = opts ? h('select', { style: { width: '130px' } }, h('option', { value: '' }, label), opts.map((o) => h('option', { value: o }, o))) : h('input', { placeholder: label, style: { width: '140px' } });
    el.dataset.k = k;
    return el;
  });
  const count = h('span', { class: 'muted' });
  let live = null;
  const liveBtn = h('button', { class: 'btn sm' }, icon('play'), 'Live');
  const tbl = table({ columns, rows: [], empty: 'No events in the selected range', onRow: (e) => drawer({ title: `${stream} event`, body: h('pre', { class: 'out' }, JSON.stringify(e, null, 2)) }) });
  let rows = [];
  const load = async () => {
    const p = new URLSearchParams({ stream, range, limit: '1000', q: q.value });
    filters.forEach((f) => { if (f.value) p.set('f.' + f.dataset.k, f.value); });
    rows = await GET('/monitor/logs?' + p.toString());
    tbl.update(rows); count.textContent = `${rows.length} events`;
  };
  liveBtn.addEventListener('click', () => {
    if (live) { live.close(); live = null; liveBtn.replaceChildren(icon('play'), 'Live'); return; }
    live = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/monitor/live?streams=${stream}`);
    liveBtn.replaceChildren(icon('pause'), 'Stop live');
    live.onmessage = (m) => { const e = JSON.parse(m.data); rows.unshift(e); if (rows.length > 1000) rows.pop(); tbl.update(rows); count.textContent = `${rows.length} events (live)`; };
  });
  onCleanup(() => live && live.close());
  [q, ...filters].forEach((f) => f.addEventListener('change', load));
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  page.appendChild(card(title, h('div', null, h('div', { class: 'toolbar' }, seg(RANGES.slice(0, 6), range, (r) => { range = r; load(); }), q, ...filters, count, h('div', { class: 'grow' }), liveBtn,
    h('button', { class: 'btn sm ghost', onclick: load }, icon('refresh'))), tbl)));
  return load();
}

const actBadge = (a) => badge(a || '?', a === 'accept' ? 'ok' : a === 'deny' || a === 'reject' ? 'crit' : 'muted');

export async function firewallLog(page) {
  page.appendChild(pageHead('Firewall Log', 'Sessions logged by policies with logging enabled and the implicit deny (rate-limited, NFLOG)'));
  await logViewer(page, { stream: 'firewall', title: null, fields: [['action', 'Action', ['accept', 'deny', 'reject']], ['src', 'Source IP'], ['dst', 'Destination IP'], ['dport', 'Dst port'], ['in', 'In iface']],
    columns: [{ label: 'Time', render: (e) => h('span', { class: 'mono nowrap' }, fmtTime(e.ts)) }, { label: 'Action', render: (e) => actBadge(e.action) },
      { label: 'Policy', render: (e) => e.policy || (e.policy_id ? '#' + e.policy_id : e.dnat_id ? 'DNAT #' + e.dnat_id : '–') },
      { label: 'In → Out', render: (e) => h('span', { class: 'mono' }, `${e.in || '-'} → ${e.out || 'local'}`) },
      { label: 'Source', render: (e) => h('span', { class: 'mono' }, `${e.src || ''}${e.sport ? ':' + e.sport : ''}`) },
      { label: 'Destination', render: (e) => h('span', { class: 'mono' }, `${e.dst || ''}${e.dport ? ':' + e.dport : ''}`) },
      { label: 'Proto', k: 'proto' }, { label: 'Len', k: 'len', num: true }, { label: 'Flags', k: 'tcp_flags' }] });
}

export async function events(page) {
  page.appendChild(pageHead('Events & Audit', 'Administrator actions, commits, rollbacks, logins, alerts, flows and system events'));
  const host = h('div');
  page.append(tabs([['audit', 'Audit'], ['alert', 'Alerts'], ['system', 'System'], ['flow', 'Flows']], (t) => show(t), 'audit'), host);
  const show = async (t) => {
    clear(host);
    const common = [{ label: 'Time', render: (e) => h('span', { class: 'mono nowrap' }, fmtTime(e.ts)) }, { label: 'Severity', render: (e) => badge(e.severity || 'info', e.severity === 'critical' ? 'crit' : e.severity === 'warning' ? 'warn' : 'info') }];
    if (t === 'audit') await logViewer(host, { stream: 'audit', fields: [['user', 'User'], ['action', 'Action']], columns: [...common, { label: 'User', k: 'user' }, { label: 'Action', k: 'action', render: (e) => h('b', null, e.action) },
      { label: 'Details', render: (e) => h('span', { class: 'mono ellipsis' }, Object.entries(e).filter(([k]) => !['ts', 'stream', 'severity', 'user', 'action'].includes(k)).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' ')) }] });
    else if (t === 'alert') await logViewer(host, { stream: 'alert', fields: [['state', 'State', ['firing', 'resolved']], ['rule', 'Rule']], columns: [...common, { label: 'Rule', k: 'rule' }, { label: 'State', render: (e) => badge(e.state, e.state === 'firing' ? 'crit' : 'ok') }, { label: 'Series', k: 'series' }, { label: 'Value', num: true, render: (e) => Number(e.value).toFixed(2) }] });
    else if (t === 'system') await logViewer(host, { stream: 'system', fields: [['event', 'Event']], columns: [...common, { label: 'Event', k: 'event' }, { label: 'Details', render: (e) => h('span', { class: 'mono' }, JSON.stringify({ ...e, ts: undefined, stream: undefined, severity: undefined, event: undefined })) }] });
    else await logViewer(host, { stream: 'flow', fields: [['src', 'Source'], ['dst', 'Destination'], ['proto', 'Proto', ['tcp', 'udp', 'icmp']]], columns: [{ label: 'Ended', render: (e) => h('span', { class: 'mono nowrap' }, fmtTime(e.ts)) },
      { label: 'Proto', k: 'proto' }, { label: 'Source', render: (e) => h('span', { class: 'mono' }, `${e.src}:${e.sport}`) }, { label: 'Destination', render: (e) => h('span', { class: 'mono' }, `${e.dst}:${e.dport}`) },
      { label: 'Duration', num: true, render: (e) => (e.duration_s ? e.duration_s.toFixed(1) + 's' : '–') }, { label: 'Sent', num: true, render: (e) => fmtBytes(e.tx_bytes) }, { label: 'Received', num: true, render: (e) => fmtBytes(e.rx_bytes) }] });
  };
  show('audit');
}

export async function dnsAnalytics(page) {
  page.appendChild(pageHead('DNS Analytics', 'Queries, blocking, cache, upstream health and the live query log',
    can('write') ? h('button', { class: 'btn', onclick: async () => { try { await POST('/monitor/dns/flush'); toast('DNS cache flushed'); } catch (e) { errToast(e); } } }, 'Flush cache') : null,
    h('button', { class: 'btn', onclick: () => navigate('/network/dns-filter') }, 'Filtering settings')));
  let r;
  try { r = await GET('/monitor/dns'); } catch (e) { page.appendChild(h('div', { class: 'note' }, 'The DNS service is not reachable (is fr0ntier-dns running and enabled?).')); return; }
  const stat = (l, v, f) => card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, l), h('div', { class: 'value' }, v), f ? h('div', { class: 'foot' }, f) : null));
  page.append(h('div', { class: 'grid g6' },
    stat('Queries (24h)', fmtNum(r.queries_24h), `${r.qps} q/s now`), stat('Blocked (24h)', fmtNum(r.blocked_24h), `${r.blocked_percent_24h.toFixed(1)}%`),
    stat('Cache hit rate', r.cache_hit_percent.toFixed(1) + '%', `${fmtNum(r.cache_size)} entries`), stat('Blocklist domains', fmtNum(r.blocklist_domains), `${(r.lists || []).length} lists`),
    stat('Local answers', fmtNum(r.local), 'since start'), stat('Failures', fmtNum(r.failed), `${fmtNum(r.refused)} refused`)));
  const hourly = h('div', { class: 'card-body' });
  page.append(h('div', { class: 'grid g3 mt' }, h('div', { class: 'span2' }, card('Last 24 hours (per hour)', hourly)), card('Query types', h('div', null, barList((r.types || []).map((t) => ({ label: t.key, value: t.count })))))));
  lineChart(hourly, { series: [{ name: 'Queries', points: r.hours.map((x) => [x.time, x.queries]) }, { name: 'Blocked', points: r.hours.map((x) => [x.time, x.blocked]) }, { name: 'Cached', points: r.hours.map((x) => [x.time, x.cached]) }], unit: '', height: 220 });
  page.append(h('div', { class: 'grid g3 mt' },
    card('Top domains', barList(r.top_domains.map((c) => ({ label: c.key, value: c.count })))),
    card('Top blocked', barList(r.top_blocked.map((c) => ({ label: c.key, value: c.count })))),
    card('Top clients', barList(r.top_clients.map((c) => ({ label: c.key, value: c.count }))))));
  page.append(h('div', { class: 'mt' }, card('Upstreams', table({ columns: [{ label: 'Upstream', k: 'spec', render: (u) => h('span', { class: 'mono' }, u.spec) }, { label: 'Health', render: (u) => badge(u.healthy ? 'healthy' : 'failing', u.healthy ? 'ok' : 'crit') },
    { label: 'Queries', num: true, k: 'queries' }, { label: 'Errors', num: true, k: 'errors' }, { label: 'Latency', num: true, render: (u) => u.latency_ms.toFixed(1) + ' ms' }], rows: r.upstreams || [] }))));
  // query log
  const q = h('input', { class: 'search', placeholder: 'Domain contains…' });
  const st = h('select', { style: { width: '140px' } }, ['', 'forwarded', 'cached', 'local', 'blocked', 'failed', 'refused'].map((s) => h('option', { value: s }, s || 'Any status')));
  const client = h('input', { placeholder: 'Client', style: { width: '140px' } });
  const ql = table({ columns: [{ label: 'Time', render: (e) => h('span', { class: 'mono nowrap' }, fmtTime(e.ts, false)) }, { label: 'Client', k: 'client', render: (e) => h('span', { class: 'mono' }, e.client) },
    { label: 'Domain', k: 'name', render: (e) => h('b', { class: 'mono' }, e.name) }, { label: 'Type', k: 'type' },
    { label: 'Status', render: (e) => badge(e.status, e.status === 'blocked' ? 'crit' : e.status === 'cached' || e.status === 'local' ? 'info' : e.status === 'forwarded' ? 'ok' : 'warn') },
    { label: 'Reason / upstream', render: (e) => h('span', { class: 'muted ellipsis' }, e.reason || e.upstream || '') }, { label: 'Answer', k: 'answer', render: (e) => h('span', { class: 'mono' }, e.answer || e.rcode) },
    { label: 'ms', num: true, render: (e) => e.ms.toFixed(1) }], rows: [], empty: 'No queries yet' });
  const loadQL = async () => ql.update(await GET(`/monitor/dns/querylog?limit=300&q=${encodeURIComponent(q.value)}&status=${st.value}&client=${encodeURIComponent(client.value)}`));
  [q, st, client].forEach((x) => x.addEventListener('input', loadQL));
  page.append(h('div', { class: 'mt' }, card('Query log (latest)', h('div', null, h('div', { class: 'toolbar' }, q, st, client, h('div', { class: 'grow' }), h('span', { class: 'muted' }, 'Older queries: Events → search the "dns" stream or export to a SIEM')), ql))));
  await loadQL();
  every(5000, loadQL);
}

export async function health(page) {
  page.appendChild(pageHead('System Health', 'CPU, memory, temperature, throttling, storage and the daemon itself'));
  const s = await GET('/monitor/summary');
  const metrics = await GET('/monitor/metrics?prefix=fr0ntier_disk_');
  const top = h('div', { class: 'grid g6', style: { marginBottom: '14px', alignItems: 'center' } });
  top.append(card(null, h('div', { class: 'card-body' }, gauge('CPU', s.cpu, s.cpu.toFixed(0) + '%'))), card(null, h('div', { class: 'card-body' }, gauge('Memory', s.memory, s.memory.toFixed(0) + '%'))),
    card(null, h('div', { class: 'card-body' }, gauge('Temperature', s.temperature, (s.temperature || 0).toFixed(0) + '°', [70, 80]))),
    ...(s.disks || []).slice(0, 2).map((d) => card(null, h('div', { class: 'card-body' }, gauge('Disk ' + d.mount, d.used_percent, d.used_percent.toFixed(0) + '%')))),
    card(null, h('div', { class: 'stat' }, h('div', { class: 'label' }, 'Power / throttling'), h('div', { class: 'value' }, s.throttled > 0 ? badge('throttled', 'crit') : badge('OK', 'ok')), h('div', { class: 'foot' }, 'Raspberry Pi firmware flags'))));
  page.appendChild(top);
  const smart = metrics.filter((m) => ['fr0ntier_disk_temperature_celsius', 'fr0ntier_disk_wear_percent', 'fr0ntier_disk_power_on_hours', 'fr0ntier_disk_media_errors', 'fr0ntier_disk_smart_passed'].includes(m.name));
  if (smart.length) {
    const devs = {};
    smart.forEach((m) => { devs[m.labels.device] = devs[m.labels.device] || { device: m.labels.device }; devs[m.labels.device][m.name.replace('fr0ntier_disk_', '')] = m.value; });
    page.appendChild(h('div', { style: { marginBottom: '14px' } }, card('Storage health (S.M.A.R.T.)', table({ columns: [{ label: 'Device', k: 'device', render: (d) => h('b', { class: 'mono' }, d.device) },
      { label: 'Health', render: (d) => (d.smart_passed === undefined ? '–' : badge(d.smart_passed ? 'passed' : 'FAILED', d.smart_passed ? 'ok' : 'crit')) },
      { label: 'Temperature', num: true, render: (d) => fmtUnit(d.temperature_celsius, 'C') }, { label: 'Wear', num: true, render: (d) => (d.wear_percent !== undefined ? d.wear_percent + '%' : '–') },
      { label: 'Power-on', num: true, render: (d) => (d.power_on_hours ? fmtNum(d.power_on_hours) + ' h' : '–') }, { label: 'Media errors', num: true, render: (d) => d.media_errors ?? '–' }], rows: Object.values(devs) }))));
  }
  const cores = (await GET('/monitor/series?prefix=fr0ntier_cpu_core_usage_percent')).map((x, i) => ({ name: 'core ' + x.labels.core, key: x.key }));
  const disks = (await GET('/monitor/series?prefix=fr0ntier_disk_write_bytes_per_second'));
  rangedGrid(page, (add) => {
    add('CPU per core', cores.length ? cores : [{ name: 'CPU', key: 'fr0ntier_cpu_usage_percent' }], { unit: '%', min: 0, max: 100 });
    add('Load average', [{ name: '1 min', key: 'fr0ntier_load1' }, { name: '5 min', key: 'fr0ntier_load5' }, { name: '15 min', key: 'fr0ntier_load15' }], { unit: '' });
    add('Memory', [{ name: 'Used', key: 'fr0ntier_memory_used_bytes' }, { name: 'Cache', key: 'fr0ntier_memory_cached_bytes' }], { unit: 'bytes' });
    add('Temperature & clock', [{ name: 'SoC °C', key: 'fr0ntier_temperature_max_celsius' }], { unit: 'C' });
    add('Disk I/O', disks.flatMap((d) => [{ name: d.labels.device + ' write', key: d.key, scale: 1 }, { name: d.labels.device + ' read', key: d.key.replace('write', 'read') }]).slice(0, 6), { unit: 'Bps' });
    add('fr0ntier daemon memory', [{ name: 'RSS (Go runtime)', key: 'fr0ntier_process_memory_bytes' }], { unit: 'bytes' });
  });
}

export async function gateways(page) {
  page.appendChild(pageHead('WAN Gateways', 'Link health (latency, loss) per monitored interface and failover state'));
  const g = await GET('/monitor/gateways');
  const tbl = table({ columns: [{ label: 'Interface', k: 'iface', render: (x) => h('b', { class: 'mono' }, x.iface) }, { label: 'Target', k: 'target' }, { label: 'State', render: (x) => badge(x.up ? 'up' : 'down', x.up ? 'ok' : 'crit') },
    { label: 'RTT', num: true, render: (x) => (x.rtt_ms >= 0 ? x.rtt_ms.toFixed(1) + ' ms' : '–') }, { label: 'Loss', num: true, render: (x) => x.loss_percent.toFixed(0) + '%' },
    { label: 'Failover', render: (x) => (x.failover ? (x.demoted ? badge('demoted', 'warn') : badge('armed', 'info')) : h('span', { class: 'muted' }, 'off')) }, { label: 'Last change', render: (x) => (x.changed ? ago(x.changed) : '–') }],
  rows: g, empty: 'No interface has gateway monitoring enabled (Network → Interfaces → Link health)' });
  page.appendChild(card(null, tbl));
  every(5000, async () => tbl.update(await GET('/monitor/gateways')));
  if (g.length) rangedGrid(page.appendChild(h('div', { class: 'mt' })), (add) => {
    add('Latency', g.map((x) => ({ name: x.iface, key: `fr0ntier_gateway_rtt_ms{iface=${x.iface}}` })), { unit: 'ms' });
    add('Packet loss', g.map((x) => ({ name: x.iface, key: `fr0ntier_gateway_loss_percent{iface=${x.iface}}` })), { unit: '%', min: 0, max: 100 });
  });
}

export async function alerts(page) {
  page.appendChild(pageHead('Alerts', 'Threshold rules evaluated on every collection cycle', h('button', { class: 'btn', onclick: () => navigate('/monitor/exporters') }, 'Notifications')));
  const a = await GET('/monitor/alerts');
  const sevB = (s) => badge(s, s === 'critical' ? 'crit' : s === 'warning' ? 'warn' : 'info');
  page.append(card('Active', table({ columns: [{ label: 'Severity', render: (x) => sevB(x.severity) }, { label: 'Rule', k: 'rule', render: (x) => h('b', null, x.rule) },
    { label: 'State', render: (x) => badge(x.state, x.state === 'firing' ? 'crit' : 'muted') }, { label: 'Series', k: 'series', render: (x) => h('span', { class: 'mono' }, x.series) },
    { label: 'Value', num: true, render: (x) => `${x.value.toFixed(2)} ${x.operator} ${x.threshold}` }, { label: 'Since', render: (x) => ago(x.since) }], rows: a.active, empty: 'No active alerts' })));
  const rules = h('div', { class: 'mt' });
  page.appendChild(rules);
  await crudPage(rules, { title: 'Alert rules', section: 'monitoring.alerts', itemLabel: 'Alert rule', newLabel: 'Create rule',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Condition', render: (r) => h('span', { class: 'mono' }, `${r.metric}${r.labels ? '{' + r.labels + '}' : ''} ${r.operator} ${r.threshold}`) },
      { label: 'For', render: (r) => r.for_sec + 's' }, { label: 'Severity', render: (r) => sevB(r.severity) }, { label: 'Notify', render: (r) => chips(r.notify) }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
      { k: 'metric', label: 'Metric', type: 'tags', full: false, suggestOnly: false, suggest: () => window.__metricNames || [], help: 'One metric name, e.g. fr0ntier_cpu_usage_percent' },
      { k: 'labels', label: 'Label filter', placeholder: 'iface=wan1 (empty = any series)' },
      { k: 'operator', label: 'Operator', type: 'select', options: ['>', '>=', '<', '<=', '==', '!='] }, { k: 'threshold', label: 'Threshold', type: 'number' },
      { k: 'for_sec', label: 'For (seconds)', type: 'number' }, { k: 'severity', label: 'Severity', type: 'select', options: ['info', 'warning', 'critical'] },
      { k: 'notify', label: 'Notifiers', type: 'tags', suggest: 'notifiers' }],
    beforeSave: (v) => { if (Array.isArray(v.metric)) v.metric = v.metric[0] || ''; return v; },
    afterLoad: async (rows) => { rows.forEach((r) => { if (typeof r.metric === 'string') r.metric = r.metric; }); const m = await GET('/monitor/metrics'); window.__metricNames = [...new Set(m.filter((x) => !x.counter).map((x) => x.name))]; },
  });
  // metric field needs a string: adapt tags input
  const hist = h('div', { class: 'mt' });
  hist.appendChild(card('Recently resolved', table({ columns: [{ label: 'Rule', k: 'rule' }, { label: 'Series', k: 'series' }, { label: 'Fired', render: (x) => fmtTime(x.fired_at) }, { label: 'Severity', render: (x) => sevB(x.severity) }], rows: a.history, empty: 'Nothing resolved yet' })));
  page.appendChild(hist);
}

export async function explorer(page) {
  page.appendChild(pageHead('Metrics Explorer', 'Chart any stored series - the same data exported to Prometheus / InfluxDB'));
  const list = await GET('/monitor/series');
  const q = h('input', { class: 'search', placeholder: 'Filter series…' });
  const sel = new Set();
  let range = '6h';
  const listBox = h('div', { style: { maxHeight: '560px', overflowY: 'auto' } });
  const chartBody = h('div', { class: 'card-body' });
  const ch = lineChart(chartBody, { series: [], unit: '', height: 360, forceLegend: true });
  const unitOf = (k) => (k.includes('_bps') ? 'bps' : k.includes('percent') ? '%' : k.includes('celsius') ? 'C' : k.includes('_ms') ? 'ms' : k.includes('bytes_per_second') ? 'Bps' : k.includes('_bytes') ? 'bytes' : '');
  const draw = async () => {
    const keys = [...sel];
    if (!keys.length) { ch.update([]); return; }
    const s = await querySeries(keys.map((k) => ({ name: k.replace('fr0ntier_', ''), key: k })), range, 500);
    ch.update(s);
  };
  const renderList = () => {
    clear(listBox);
    list.filter((s) => s.key.includes(q.value)).slice(0, 400).forEach((s) => {
      const cb = h('input', { type: 'checkbox', checked: sel.has(s.key), onchange: () => { cb.checked ? sel.add(s.key) : sel.delete(s.key); draw(); } });
      listBox.appendChild(h('label', { class: 'list-row', style: { cursor: 'pointer' } }, cb, h('span', { class: 'grow mono', style: { fontSize: '12px' } }, s.key), h('span', { class: 'muted mono' }, fmtUnit(s.last, unitOf(s.key)))));
    });
  };
  q.addEventListener('input', renderList);
  page.append(h('div', { class: 'grid g3' }, card(`Series (${list.length})`, h('div', null, h('div', { class: 'toolbar' }, q), listBox)),
    h('div', { class: 'span2' }, card('Chart', chartBody, seg(RANGES, range, (r) => { range = r; draw(); })))));
  renderList();
}

export async function exporters(page) {
  page.appendChild(pageHead('Exporters & Notifications', 'Ship metrics, logs and events to Prometheus, InfluxDB, Graphite, syslog/SIEM (CEF), Splunk, Elastic, Loki or a NAS'));
  const st = await GET('/monitor/exporters');
  page.appendChild(card('Exporter status (running configuration)', table({ columns: [{ label: 'Name', k: 'name', render: (e) => h('b', null, e.name) }, { label: 'Type', k: 'type' }, { label: 'Sent', num: true, k: 'sent' },
    { label: 'Errors', num: true, k: 'errors' }, { label: 'Dropped', num: true, k: 'dropped' }, { label: 'Last success', render: (e) => ago(e.last_sent) }, { label: 'Last error', render: (e) => (e.last_error ? h('span', { class: 'sev-critical' }, e.last_error) : '–') }],
  rows: st, empty: 'No exporter enabled' })));
  const ex = h('div', { class: 'mt' }); page.appendChild(ex);
  const streams = [['metrics', 'Metrics'], ['firewall', 'Firewall log'], ['dns', 'DNS queries'], ['audit', 'Audit'], ['alert', 'Alerts'], ['flow', 'Flows'], ['system', 'System events']];
  const t = (o, ...types) => types.includes(o.type);
  await crudPage(ex, { title: 'Exporters', section: 'monitoring.exporters', itemLabel: 'Exporter', newLabel: 'Create exporter', wide: true,
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Type', k: 'type', render: (r) => badge(r.type, 'info') }, { label: 'Destination', render: (r) => h('span', { class: 'mono ellipsis' }, r.url || r.address || r.path) },
      { label: 'Streams', render: (r) => chips(r.streams) }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: () => ({ type: 'syslog', protocol: 'udp', format: 'rfc5424', streams: ['firewall', 'audit', 'alert'], address: '' }),
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
      { k: 'type', label: 'Type', type: 'select', options: [['prometheus', 'Prometheus (pull /metrics)'], ['influxdb', 'InfluxDB (v1 / v2 push)'], ['graphite', 'Graphite (plaintext)'], ['syslog', 'Syslog / SIEM'], ['http', 'HTTP (JSON, Splunk HEC, Elastic, Loki)'], ['file', 'File (NAS / USB mount)']] },
      { k: 'streams', label: 'Streams', type: 'checks', options: streams, show: (o) => !t(o, 'prometheus', 'influxdb', 'graphite') },
      { k: 'address', label: 'Address', placeholder: 'host:port (Prometheus listen: :9273)', show: (o) => t(o, 'prometheus', 'graphite', 'syslog') },
      { k: 'url', label: 'URL', full: true, placeholder: 'https://influx:8086 · https://splunk:8088/services/collector · https://es:9200/_bulk · http://loki:3100/loki/api/v1/push', show: (o) => t(o, 'influxdb', 'http') },
      { k: 'protocol', label: 'Transport', type: 'select', options: ['udp', 'tcp', 'tls'], show: (o) => t(o, 'syslog') },
      { k: 'format', label: 'Format', type: 'select', options: (o) => (o.type === 'syslog' ? [['rfc5424', 'RFC 5424 (key=value)'], ['rfc3164', 'RFC 3164 (BSD)'], ['cef', 'CEF (ArcSight, QRadar, Wazuh…)'], ['json', 'JSON over syslog']] : [['json', 'JSON array'], ['ndjson', 'NDJSON'], ['splunk-hec', 'Splunk HEC'], ['elastic', 'Elasticsearch / OpenSearch bulk'], ['loki', 'Grafana Loki']]), show: (o) => t(o, 'syslog', 'http') },
      { k: 'token', label: 'Token', type: 'password', show: (o) => t(o, 'prometheus', 'influxdb', 'http'), help: 'Prometheus: bearer token required from scrapers · Influx v2 token · HEC token / API key' },
      { k: 'username', label: 'Username', show: (o) => t(o, 'influxdb', 'http') }, { k: 'password', label: 'Password', type: 'password', show: (o) => t(o, 'influxdb', 'http') },
      { k: 'org', label: 'Influx org (v2)', show: (o) => t(o, 'influxdb') }, { k: 'bucket', label: 'Influx bucket (v2)', show: (o) => t(o, 'influxdb') }, { k: 'database', label: 'Influx database (v1)', show: (o) => t(o, 'influxdb') },
      { k: 'prefix', label: 'Prefix / index', show: (o) => t(o, 'graphite', 'http') }, { k: 'header', label: 'Extra header', placeholder: 'X-Scope-OrgID: tenant1', show: (o) => t(o, 'http') },
      { k: 'path', label: 'Directory', placeholder: '/mnt/nas/fr0ntier', show: (o) => t(o, 'file') }, { k: 'keep_days', label: 'Keep days', type: 'number', show: (o) => t(o, 'file') },
      { k: 'interval_sec', label: 'Metrics interval (s)', type: 'number', show: (o) => !t(o, 'prometheus') },
      { k: 'allow_from', label: 'Allowed scrapers (CIDR)', type: 'tags', show: (o) => t(o, 'prometheus'), help: 'Also enable "prometheus" access on the interface.' },
      { k: 'tls_insecure', label: 'TLS', type: 'toggle', toggleLabel: 'Skip certificate verification', show: (o) => t(o, 'http', 'influxdb', 'syslog') }] });
  const nt = h('div', { class: 'mt' }); page.appendChild(nt);
  await crudPage(nt, { title: 'Notifiers', section: 'monitoring.notifiers', itemLabel: 'Notifier', newLabel: 'Create notifier',
    columns: [{ label: 'Name', k: 'name', render: (r) => h('b', null, r.name) }, { label: 'Type', k: 'type', render: (r) => badge(r.type, 'info') }, { label: 'Target', render: (r) => r.to || r.url || r.chat_id }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    rowActions: (r) => h('button', { class: 'btn sm', onclick: async () => { try { await POST(`/monitor/notifiers/${encodeURIComponent(r.name)}/test`); toast('Test notification sent'); } catch (e) { errToast(e); } } }, 'Test'),
    defaults: () => ({ type: 'webhook' }),
    fields: [{ k: 'name', label: 'Name', keyField: true }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
      { k: 'type', label: 'Type', type: 'select', options: [['webhook', 'Webhook (JSON)'], ['slack', 'Slack'], ['discord', 'Discord'], ['ntfy', 'ntfy'], ['telegram', 'Telegram'], ['email', 'E-mail (SMTP)']] },
      { k: 'url', label: 'URL', full: true, show: (o) => !['telegram', 'email'].includes(o.type) }, { k: 'token', label: 'Token', type: 'password', show: (o) => ['webhook', 'ntfy', 'telegram'].includes(o.type) },
      { k: 'chat_id', label: 'Chat ID', show: (o) => o.type === 'telegram' },
      { k: 'smtp_host', label: 'SMTP host', show: (o) => o.type === 'email' }, { k: 'smtp_port', label: 'SMTP port', type: 'number', show: (o) => o.type === 'email', help: '587 STARTTLS, 465 TLS' },
      { k: 'username', label: 'Username', show: (o) => o.type === 'email' }, { k: 'password', label: 'Password', type: 'password', show: (o) => o.type === 'email' },
      { k: 'from', label: 'From', show: (o) => o.type === 'email' }, { k: 'to', label: 'To (comma separated)', show: (o) => o.type === 'email' }] });
}

export { loading };
