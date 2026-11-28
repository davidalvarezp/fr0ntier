// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// Lightweight canvas charts: time series with crosshair tooltip, gauges, bars.
// Palette validated for dark and light surfaces (adjacent CVD separation).
import { h, fmtUnit, GET } from './core.js';

const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
export const seriesColor = (i) => css(`--s${(i % 6) + 1}`);

function niceStep(range, ticks) {
  const raw = range / ticks;
  const mag = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  const n = raw / mag;
  return (n < 1.5 ? 1 : n < 3 ? 2 : n < 7 ? 5 : 10) * mag;
}
function binStep(range, ticks) { // for bits/bytes keep 1000-based steps readable
  return niceStep(range, ticks);
}

/**
 * lineChart(el, opts) - opts: { series: [{name, points:[[t,v|null]], color?}], unit, height, min, area, stacked:false }
 * Returns { update(series) }.
 */
export function lineChart(el, opts) {
  const height = opts.height || 200;
  const legend = h('div', { class: 'chart-legend' });
  const canvas = h('canvas', { height, role: 'img', 'aria-label': opts.label || 'chart' });
  const tip = h('div', { class: 'chart-tip hidden' });
  const box = h('div', { class: 'chart', style: { height: height + 'px' } }, canvas, tip);
  el.append(opts.legend === false ? null : legend, box);
  let series = opts.series || [];
  const hidden = new Set();
  let geo = null;
  let hoverX = null;

  const drawLegend = () => {
    legend.innerHTML = '';
    if (series.length < 2 && !opts.forceLegend) { legend.style.display = 'none'; return; }
    legend.style.display = '';
    series.forEach((s, i) => {
      const last = [...s.points].reverse().find((p) => p[1] !== null);
      const sp = h('span', { class: hidden.has(i) ? 'off' : '', onclick: () => { hidden.has(i) ? hidden.delete(i) : hidden.add(i); drawLegend(); draw(); } },
        h('i', { style: { background: s.color || seriesColor(i) } }), s.name, last ? h('b', { style: { color: 'var(--text)', fontWeight: 600 } }, fmtUnit(last[1], opts.unit)) : null);
      legend.appendChild(sp);
    });
  };

  const draw = () => {
    const dpr = window.devicePixelRatio || 1;
    const w = box.clientWidth || 600;
    canvas.width = w * dpr; canvas.height = height * dpr; canvas.style.height = height + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, height);
    const vis = series.filter((_, i) => !hidden.has(i));
    let tmin = Infinity, tmax = -Infinity, vmax = -Infinity, vmin = Infinity;
    for (const s of vis) for (const [t, v] of s.points) { tmin = Math.min(tmin, t); tmax = Math.max(tmax, t); if (v !== null) { vmax = Math.max(vmax, v); vmin = Math.min(vmin, v); } }
    ctx.font = '11px ' + css('--font');
    if (!isFinite(tmin) || vmax === -Infinity) {
      ctx.fillStyle = css('--muted'); ctx.textAlign = 'center';
      ctx.fillText('No data yet - metrics appear after the first collection cycles', w / 2, height / 2);
      geo = null; return;
    }
    let lo = opts.min !== undefined ? opts.min : Math.min(0, vmin);
    let hi = opts.max !== undefined ? opts.max : vmax;
    if (hi === lo) hi = lo + 1;
    const step = binStep(hi - lo, 4);
    hi = Math.ceil(hi / step) * step;
    lo = Math.floor(lo / step) * step;
    const labels = []; for (let v = lo; v <= hi + step / 2; v += step) labels.push(v);
    const padL = Math.max(...labels.map((v) => ctx.measureText(fmtUnit(v, opts.unit)).width)) + 12;
    const padR = 8, padT = 8, padB = 20;
    const X = (t) => padL + (t - tmin) / (tmax - tmin || 1) * (w - padL - padR);
    const Y = (v) => padT + (1 - (v - lo) / (hi - lo)) * (height - padT - padB);
    // grid & axes (recessive)
    ctx.strokeStyle = css('--grid'); ctx.lineWidth = 1; ctx.fillStyle = css('--muted'); ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    for (const v of labels) { const y = Math.round(Y(v)) + 0.5; ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke(); ctx.fillText(fmtUnit(v, opts.unit), padL - 6, y); }
    const span = tmax - tmin;
    const fmtT = (t) => { const d = new Date(t * 1000); return span > 2 * 86400 ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
    ctx.textAlign = 'center'; ctx.textBaseline = 'top';
    const nt = Math.max(2, Math.floor((w - padL) / 110));
    for (let i = 0; i <= nt; i++) { const t = tmin + span * i / nt; ctx.fillText(fmtT(t), Math.min(Math.max(X(t), padL + 20), w - 24), height - padB + 5); }
    // series
    series.forEach((s, i) => {
      if (hidden.has(i)) return;
      const color = s.color || seriesColor(i);
      ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.lineJoin = 'round';
      let started = false; ctx.beginPath();
      const segs = []; let cur = [];
      for (const [t, v] of s.points) {
        if (v === null) { if (cur.length) segs.push(cur); cur = []; started = false; continue; }
        const x = X(t), y = Y(v);
        if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
        cur.push([x, y]);
      }
      if (cur.length) segs.push(cur);
      ctx.stroke();
      if (opts.area !== false && vis.length <= 2) {
        ctx.globalAlpha = 0.10; ctx.fillStyle = color;
        for (const sg of segs) { ctx.beginPath(); ctx.moveTo(sg[0][0], Y(Math.max(lo, 0))); sg.forEach(([x, y]) => ctx.lineTo(x, y)); ctx.lineTo(sg[sg.length - 1][0], Y(Math.max(lo, 0))); ctx.closePath(); ctx.fill(); }
        ctx.globalAlpha = 1;
      }
    });
    geo = { X, Y, tmin, tmax, padL, padR, w };
    if (hoverX !== null) crosshair();
  };

  const crosshair = () => {
    if (!geo) return;
    const { tmin, tmax, padL, padR, w } = geo;
    const t = tmin + (hoverX - padL) / (w - padL - padR) * (tmax - tmin);
    const ctx = canvas.getContext('2d');
    let nearestT = null;
    const rows = [];
    series.forEach((s, i) => {
      if (hidden.has(i) || !s.points.length) return;
      let best = s.points[0];
      for (const p of s.points) if (Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p;
      nearestT = best[0];
      rows.push([s.name, best[1], s.color || seriesColor(i)]);
      if (best[1] !== null) { ctx.fillStyle = s.color || seriesColor(i); ctx.strokeStyle = css('--panel'); ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(geo.X(best[0]), geo.Y(best[1]), 4, 0, 7); ctx.fill(); ctx.stroke(); }
    });
    if (nearestT === null) return;
    const x = Math.round(geo.X(nearestT)) + 0.5;
    ctx.strokeStyle = css('--border-2'); ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(x, 8); ctx.lineTo(x, height - 20); ctx.stroke();
    tip.innerHTML = '';
    tip.append(h('div', { class: 't' }, new Date(nearestT * 1000).toLocaleString()),
      ...rows.map(([n, v, c]) => h('div', { class: 'r' }, h('span', null, h('i', { style: { background: c } }), ' ', n), h('b', null, v === null ? 'no data' : fmtUnit(v, opts.unit)))));
    tip.classList.remove('hidden');
    const tw = tip.offsetWidth;
    tip.style.left = (x + 14 + tw > geo.w ? x - tw - 14 : x + 14) + 'px';
    tip.style.top = '6px';
  };
  canvas.addEventListener('mousemove', (e) => { const r = canvas.getBoundingClientRect(); hoverX = e.clientX - r.left; draw(); });
  canvas.addEventListener('mouseleave', () => { hoverX = null; tip.classList.add('hidden'); draw(); });
  const ro = new ResizeObserver(() => draw());
  ro.observe(box);
  drawLegend(); draw();
  window.addEventListener('fr0ntier:theme', draw);
  return { update(s) { series = s; drawLegend(); draw(); }, el: box };
}

/** fetch series from the TSDB and convert to chart series */
export async function querySeries(defs, range = '1h', points = 360) {
  const qs = new URLSearchParams({ range, points: String(points) });
  defs.forEach((d) => { if (d.key) qs.append('key', d.key); });
  const res = await GET('/monitor/query?' + qs.toString());
  return defs.map((d, i) => {
    const s = res.series.find((x) => x.key === d.key);
    return { name: d.name, color: d.color, points: s && s.points ? s.points.map((p) => [p.t, p.v === null ? null : p.v * (d.scale || 1)]) : [] };
  });
}

/** metric chart: auto-refreshing chart card body */
export function metricChart(el, defs, { unit, range = '1h', height = 200, min, max } = {}) {
  const ch = lineChart(el, { series: [], unit, height, min, max });
  let r = range;
  const load = async () => ch.update(await querySeries(defs, r));
  load();
  return { reload: load, setRange(x) { r = x; load(); }, setDefs(d) { defs = d; load(); } };
}

/** gauge: semicircle meter (value 0-100) with status colour */
export function gauge(label, value, text, thresholds = [70, 90]) {
  const v = Math.max(0, Math.min(100, value || 0));
  const col = v >= thresholds[1] ? 'var(--crit)' : v >= thresholds[0] ? 'var(--warn)' : 'var(--accent)';
  const a = Math.PI * (1 - v / 100);
  const x = 60 + 46 * Math.cos(a), y = 62 - 46 * Math.sin(a);
  const svg = `<svg viewBox="0 0 120 72" aria-hidden="true"><path d="M14 62a46 46 0 0 1 92 0" fill="none" stroke="var(--panel-3)" stroke-width="9" stroke-linecap="round"/>` +
    (v > 0 ? `<path d="M14 62A46 46 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)}" fill="none" stroke="${col}" stroke-width="9" stroke-linecap="round"/>` : '') +
    `<text x="60" y="58" text-anchor="middle" font-size="17" font-weight="650" fill="var(--text)">${text}</text></svg>`;
  return h('div', { class: 'gauge', role: 'meter', 'aria-valuenow': v.toFixed(0), 'aria-label': label }, h('div', { html: svg, style: { width: '100%', display: 'grid', justifyItems: 'center' } }), h('div', { class: 'gl' }, label));
}

/** horizontal bar list (top-N) */
export function barList(items, { unit, max } = {}) {
  const m = max || Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return h('div', { class: 'empty' }, 'No data');
  return h('div', null, items.map((i) => h('div', { class: 'list-row', title: i.title || i.label },
    h('div', { class: 'grow' }, h('div', { style: { display: 'flex', justifyContent: 'space-between', gap: '8px', marginBottom: '4px' } },
      h('span', { class: 'ellipsis', style: { maxWidth: '75%' } }, i.label), h('b', { style: { fontVariantNumeric: 'tabular-nums' } }, fmtUnit(i.value, unit))),
    h('div', { class: 'bar' }, h('i', { style: { width: (i.value / m * 100).toFixed(1) + '%' } }))))));
}

/** vertical bars for hourly data (two series side by side) */
export function hourBars(el, hours, keys, names, height = 180) {
  const series = keys.map((k, i) => ({ name: names[i], points: hours.map((p) => [p.time, p[k]]) }));
  return lineChart(el, { series, unit: '', height, area: true, forceLegend: true });
}
