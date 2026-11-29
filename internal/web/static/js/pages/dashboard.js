// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, every, card, badge, fmtBits, fmtBytes, fmtDur, fmtNum, fmtTime, navigate, pageHead, seg, icon } from '../core.js';
import { gauge, metricChart, barList } from '../charts.js';

function portSVG() {
  return '<svg viewBox="0 0 40 32" aria-hidden="true"><rect x="1" y="1" width="38" height="30" rx="3" fill="var(--panel-3)" stroke="var(--border-2)"/>' +
    '<path class="jack" d="M8 9h24v13h-5v4H13v-4H8z"/><rect x="11" y="11" width="2" height="4" fill="var(--panel)"/><rect x="15" y="11" width="2" height="4" fill="var(--panel)"/>' +
    '<rect x="19" y="11" width="2" height="4" fill="var(--panel)"/><rect x="23" y="11" width="2" height="4" fill="var(--panel)"/><rect x="27" y="11" width="2" height="4" fill="var(--panel)"/></svg>';
}

export async function dashboard(page) {
  page.appendChild(pageHead('Dashboard', 'Real-time status of the firewall'));
  const grid = h('div', { class: 'grid g4' });
  page.appendChild(grid);
  const sysCard = h('div', { class: 'card-body' });
  const gauges = h('div', { class: 'card-body grid g3', style: { alignItems: 'center' } });
  const ports = h('div', { class: 'card-body' });
  const stats = h('div', { class: 'grid g4 span-all' });
  const chartBody = h('div', { class: 'card-body' });
  const alertsBody = h('div', { class: 'card-body flush' });
  const talkBody = h('div', { class: 'card-body flush' });
  const dnsBody = h('div', { class: 'card-body flush' });
  const gwBody = h('div', { class: 'card-body flush' });
  const info = await GET('/system/info');
  const hw = info.hardware;
  sysCard.append(h('dl', { class: 'kv' },
    h('dt', null, 'Hostname'), h('dd', null, hw.hostname),
    h('dt', null, 'Model'), h('dd', null, hw.model),
    h('dt', null, 'CPU'), h('dd', null, `${hw.cpus} × ${hw.cpu_model || hw.arch}`),
    h('dt', null, 'Memory'), h('dd', null, fmtBytes(hw.mem_total)),
    h('dt', null, 'OS'), h('dd', null, `${hw.os || 'Linux'} · ${hw.kernel}`),
    h('dt', null, 'Firmware'), h('dd', null, `fr0ntier ${info.version}` + (info.edition ? ` · ${info.edition}` : ''), info.dry_run ? h('span', null, ' ', badge('dry-run', 'warn')) : null),
    h('dt', null, 'Uptime'), h('dd', { id: 'd-uptime' }, '–'),
    h('dt', null, 'Running config'), h('dd', { id: 'd-version' }, '–')));
  const wanKeys = [];
  const status = await GET('/monitor/summary');
  const wans = status.interfaces.filter((i) => i.role === 'wan' && i.enabled);
  const tIf = wans[0] || status.interfaces[0];
  grid.append(
    h('div', { class: 'span2' }, card('System', sysCard)),
    h('div', { class: 'span2' }, card('Resources', gauges)),
    h('div', { class: 'span-all' }, card('Interfaces', ports, h('button', { class: 'btn sm ghost', onclick: () => navigate('/network/interfaces') }, 'Manage'))),
    stats);
  let range = '1h';
  const chartCard = card(tIf ? `Throughput · ${tIf.name}${tIf.role === 'wan' ? ' (WAN)' : ''}` : 'Throughput', chartBody,
    seg([['1h', '1h'], ['6h', '6h'], ['24h', '24h'], ['7d', '7d']], range, (r) => { range = r; ch && ch.setRange(r); }));
  grid.append(h('div', { class: 'span3' }, chartCard), h('div', null, card('Active alerts', alertsBody, h('button', { class: 'btn sm ghost', onclick: () => navigate('/monitor/alerts') }, 'All'))));
  grid.append(h('div', { class: 'span2' }, card('Top talkers (live)', talkBody, h('button', { class: 'btn sm ghost', onclick: () => navigate('/monitor/talkers') }, 'Details'))),
    card('DNS filtering', dnsBody, h('button', { class: 'btn sm ghost', onclick: () => navigate('/monitor/dns') }, 'Analytics')),
    card('WAN gateways', gwBody));
  let ch = null;
  if (tIf) {
    wanKeys.push({ name: 'Download', key: `fr0ntier_iface_rx_bps{iface=${tIf.name}}` }, { name: 'Upload', key: `fr0ntier_iface_tx_bps{iface=${tIf.name}}` });
    ch = metricChart(chartBody, wanKeys, { unit: 'bps', range, height: 230 });
  }
  const stat = (label, value, foot, onclick) => h('div', { class: 'card', style: { cursor: onclick ? 'pointer' : 'default' }, onclick },
    h('div', { class: 'stat' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), foot ? h('div', { class: 'foot' }, foot) : null));

  const render = (s) => {
    document.getElementById('d-uptime').textContent = fmtDur(s.uptime);
    document.getElementById('d-version').replaceChildren(...[`v${s.version.id} · ${fmtTime(s.version.time)} · ${s.version.user}`, s.dirty ? h('span', null, ' ', badge('uncommitted changes', 'warn')) : ''].filter(Boolean));
    clear(gauges).append(
      gauge('CPU', s.cpu, s.cpu.toFixed(0) + '%'),
      gauge('Memory', s.memory, s.memory.toFixed(0) + '%'),
      gauge('Temperature', s.temperature, s.temperature ? s.temperature.toFixed(0) + '°' : 'n/a', [70, 80]));
    if (s.throttled > 0) gauges.append(h('div', { class: 'span-all note', style: { borderColor: 'var(--crit)' } }, icon('alert'), ' The board reports under-voltage or throttling - check the power supply and cooling.'));
    clear(ports).appendChild(h('div', { class: 'ports' }, s.interfaces.map((i) => {
      const p = h('div', { class: 'port ' + (!i.enabled ? 'off' : i.up ? 'up' : 'down'), title: `${i.name} ${i.kind} ${i.addresses?.join(', ') || ''}\n↓ ${fmtBits(i.rx_bps)}  ↑ ${fmtBits(i.tx_bps)}`, onclick: () => navigate('/network/interfaces') },
        h('div', { html: portSVG() }), h('span', { class: 'pname' }, i.name), h('span', { class: 'prole' }, i.role !== 'undefined' ? i.role : i.kind));
      return p;
    })));
    const memPct = s.memory_total ? `${fmtBytes(s.memory_used)} of ${fmtBytes(s.memory_total)}` : '';
    clear(stats).append(
      stat('Active sessions', fmtNum(s.conntrack), s.conntrack_max ? `${(s.conntrack / s.conntrack_max * 100).toFixed(1)}% of ${fmtNum(s.conntrack_max)}` : '', () => navigate('/monitor/sessions')),
      stat('Load average', s.load.map((x) => x.toFixed(2)).join(' · '), s.cpu_freq ? `CPU ${s.cpu_freq.toFixed(0)} MHz · ${memPct}` : memPct, () => navigate('/monitor/health')),
      stat('VPN tunnels up', `${s.vpn.up}`, `${s.vpn.total} configured peers / tunnels`, () => navigate('/vpn/status')),
      stat('DHCP leases', fmtNum(s.dhcp_leases), s.dns ? `${fmtNum(s.dns.queries_24h)} DNS queries in 24h` : 'DNS service unavailable', () => navigate('/network/dhcp')));
    clear(alertsBody);
    if (!s.alerts.length) alertsBody.appendChild(h('div', { class: 'empty' }, icon('check'), ' No active alerts'));
    s.alerts.slice(0, 6).forEach((a) => alertsBody.appendChild(h('div', { class: 'list-row' }, badge(a.severity, a.severity === 'critical' ? 'crit' : a.severity === 'warning' ? 'warn' : 'info'),
      h('div', { class: 'grow' }, h('b', null, a.rule), h('div', { class: 'muted', style: { fontSize: '11.5px' } }, `${a.series} = ${a.value.toFixed(2)}`)), badge(a.state, a.state === 'firing' ? 'crit' : 'muted'))));
    clear(talkBody).appendChild(s.talkers?.length ? h('table', { class: 'tbl' }, h('thead', null, h('tr', null, h('th', null, 'Host'), h('th', { class: 'num' }, 'Download'), h('th', { class: 'num' }, 'Upload'), h('th', { class: 'num' }, 'Sessions'))),
      h('tbody', null, s.talkers.map((t) => h('tr', null, h('td', null, h('b', null, t.name || t.ip), t.name ? h('div', { class: 'muted mono' }, t.ip) : null), h('td', { class: 'num' }, fmtBits(t.rx_bps)), h('td', { class: 'num' }, fmtBits(t.tx_bps)), h('td', { class: 'num' }, t.sessions)))))
      : h('div', { class: 'empty' }, 'No traffic through the firewall yet'));
    clear(dnsBody);
    if (s.dns) {
      dnsBody.append(h('div', { class: 'grid g2', style: { padding: '12px 14px 0' } },
        h('div', { class: 'stat', style: { padding: 0 } }, h('div', { class: 'label' }, 'Queries 24h'), h('div', { class: 'value' }, fmtNum(s.dns.queries_24h))),
        h('div', { class: 'stat', style: { padding: 0 } }, h('div', { class: 'label' }, 'Blocked'), h('div', { class: 'value' }, s.dns.blocked_percent_24h.toFixed(1), h('small', null, '%')))),
      h('div', { class: 'muted', style: { padding: '6px 14px 6px', fontSize: '12px' } }, `${fmtNum(s.dns.blocklist_domains)} domains in blocklists · cache hit ${s.dns.cache_hit_percent.toFixed(0)}%`),
      barList((s.dns.top_blocked || []).slice(0, 5).map((c) => ({ label: c.key, value: c.count }))));
    } else dnsBody.appendChild(h('div', { class: 'empty' }, 'DNS service not reachable'));
    clear(gwBody);
    if (!s.gateways.length) gwBody.appendChild(h('div', { class: 'empty' }, 'No gateway monitors configured'));
    s.gateways.forEach((g) => gwBody.appendChild(h('div', { class: 'list-row' }, badge(g.up ? 'up' : 'down', g.up ? 'ok' : 'crit'), h('div', { class: 'grow' }, h('b', null, g.iface), h('span', { class: 'muted' }, ' → ' + g.target)),
      h('span', { class: 'mono' }, g.rtt_ms >= 0 ? g.rtt_ms.toFixed(1) + ' ms' : '–'), h('span', { class: 'muted mono' }, g.loss_percent.toFixed(0) + '% loss'))));
  };
  render(status);
  every(5000, async () => render(await GET('/monitor/summary')));
  every(30000, async () => ch && ch.reload());
}
