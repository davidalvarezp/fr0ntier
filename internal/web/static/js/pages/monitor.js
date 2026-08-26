// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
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
    add('CPU usage', [{ name: 'CPU', key: 'vixia_cpu_usage_percent' }], { unit: '%', min: 0, max: 100 });
    add('Memory usage', [{ name: 'Memory', key: 'vixia_memory_used_percent' }], { unit: '%', min: 0, max: 100 });
    const wan = s.interfaces.find((i) => i.role === 'wan') || s.interfaces[0];
    if (wan) add(`WAN throughput · ${wan.name}`, [{ name: 'Download', key: `vixia_iface_rx_bps{iface=${wan.name}}` }, { name: 'Upload', key: `vixia_iface_tx_bps{iface=${wan.name}}` }], { unit: 'bps' });
    add('Sessions (conntrack)', [{ name: 'Sessions', key: 'vixia_conntrack_entries' }], { unit: '' });
    add('DNS queries / blocked', [{ name: 'Queries/s', key: 'vixia_dns_queries_per_second' }, { name: 'Blocked/s', key: 'vixia_dns_blocked_per_second' }], { unit: 'qps' });
    add('Temperature', [{ name: 'SoC', key: 'vixia_temperature_max_celsius' }], { unit: 'C' });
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
      add('Throughput', [{ name: 'RX', key: `vixia_iface_rx_bps{iface=${sel}}` }, { name: 'TX', key: `vixia_iface_tx_bps{iface=${sel}}` }], { unit: 'bps', height: 240 }, 'span-all');
      add('Packets', [{ name: 'RX', key: `vixia_iface_rx_pps{iface=${sel}}` }, { name: 'TX', key: `vixia_iface_tx_pps{iface=${sel}}` }], { unit: 'pps' });
      add('Errors & drops', [{ name: 'RX errors', key: `vixia_iface_rx_errors_per_second{iface=${sel}}` }, { name: 'RX drops', key: `vixia_iface_rx_drops_per_second{iface=${sel}}` }, { name: 'TX drops', key: `vixia_iface_tx_drops_per_second{iface=${sel}}` }], { unit: '' });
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
