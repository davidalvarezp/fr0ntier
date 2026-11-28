// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// fr0ntier web UI core: API client, DOM helpers, formatting, overlays, router.
// Author: dap - https://davidalvarezp.com - AGPL-3.0

export const state = { me: null, csrf: '', commit: null, options: null, sections: null };

// ---------------------------------------------------------------- DOM
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'html') el.innerHTML = v;
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else el.setAttribute(k, v === true ? '' : v);
    }
  }
  append(el, kids);
  return el;
}
function append(el, kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false) continue;
    if (Array.isArray(k)) append(el, k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}
export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

// ---------------------------------------------------------------- icons (stroke, 24x24)
const P = {
  dashboard: 'M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z',
  network: 'M12 2v6M5 12H2m20 0h-3M12 22v-6M7 7l2 2m6 6 2 2m0-10-2 2m-6 6-2 2M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
  shield: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z',
  lock: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  terminal: 'M4 17l6-6-6-6M12 19h8',
  chev: 'M9 18l6-6-6-6',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2m0 18v2M4.2 4.2l1.4 1.4m12.8 12.8 1.4 1.4M1 12h2m18 0h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z',
  menu: 'M3 6h18M3 12h18M3 18h18',
  check: 'M20 6 9 17l-5-5',
  upload: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12',
  download: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
  plus: 'M12 5v14M5 12h14',
  edit: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4z',
  trash: 'M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6',
  x: 'M18 6 6 18M6 6l12 12',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15',
  logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9',
  user: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
  key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3',
  git: 'M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9',
  play: 'M5 3l14 9-14 9z',
  pause: 'M6 4h4v16H6zM14 4h4v16h-4z',
  eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  qr: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h-3zM20 14v3M14 20h3M20 20h1',
  grip: 'M9 5h.01M9 12h.01M9 19h.01M15 5h.01M15 12h.01M15 19h.01',
  users: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8',
  mail: 'M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM22 6l-10 7L2 6',
  unlock: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 7.9-1',
  globe: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20z',
  power: 'M18.4 6.6a9 9 0 1 1-12.8 0M12 2v10',
  send: 'M22 2 11 13M22 2l-7 20-4-9-9-4z',
  cert: 'M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h7M14 3l6 6M14 3v6h6M20 9v3M18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM16.5 20.5 15 23l3-1 3 1-1.5-2.5',
  alert: 'M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01',
};
export function icon(name, cls) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  if (cls) svg.setAttribute('class', cls);
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', P[name] || P.dashboard);
  svg.appendChild(p);
  return svg;
}

// ---------------------------------------------------------------- API
export class ApiError extends Error {
  constructor(status, body) { super(body?.error || `HTTP ${status}`); this.status = status; this.body = body; }
  get details() { return Array.isArray(this.body?.details) ? this.body.details : []; }
}
export async function api(method, path, body, opts = {}) {
  const headers = { Accept: 'application/json' };
  let payload = body;
  if (body !== undefined && !(body instanceof Blob) && !(body instanceof ArrayBuffer) && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  if (method !== 'GET') headers['X-CSRF-Token'] = state.csrf;
  const res = await fetch('/api/v1' + path, { method, headers, body: payload, credentials: 'same-origin' });
  if (opts.raw) return res;
  let data = null;
  const ct = res.headers.get('Content-Type') || '';
  if (ct.includes('json')) data = await res.json().catch(() => null);
  else data = await res.text();
  if (!res.ok) {
    const err = new ApiError(res.status, data);
    if (res.status === 401 && !opts.noAuthRedirect) window.dispatchEvent(new CustomEvent('fr0ntier:logout'));
    if (res.status === 428) window.dispatchEvent(new CustomEvent('fr0ntier:mustchange'));
    throw err;
  }
  return data;
}
export const GET = (p, o) => api('GET', p, undefined, o);
export const POST = (p, b, o) => api('POST', p, b ?? {}, o);
export const PUT = (p, b) => api('PUT', p, b);
export const DEL = (p) => api('DELETE', p);

export async function download(path, fallbackName) {
  const res = await api('GET', path, undefined, { raw: true });
  if (!res.ok) { const b = await res.json().catch(() => ({})); throw new ApiError(res.status, b); }
  const blob = await res.blob();
  const cd = res.headers.get('Content-Disposition') || '';
  const m = cd.match(/filename="([^"]+)"/);
  saveBlob(blob, m ? m[1] : fallbackName);
}
export function saveBlob(blob, name) {
  const a = h('a', { href: URL.createObjectURL(blob), download: name });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
export function can(level) {
  const r = state.me?.role;
  if (level === 'super') return r === 'superadmin';
  if (level === 'write') return r === 'superadmin' || r === 'admin';
  return !!r;
}

// ---------------------------------------------------------------- formatting
export function fmtBits(v) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  const u = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps']; let i = 0;
  while (Math.abs(v) >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
export function fmtBytes(v) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
export function fmtNum(v, d = 0) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  if (Math.abs(v) >= 1e6) return (v / 1e6).toFixed(1) + 'M';
  if (Math.abs(v) >= 1e4) return (v / 1e3).toFixed(1) + 'k';
  return Number(v).toLocaleString(undefined, { maximumFractionDigits: d });
}
export function fmtDur(sec) {
  if (!sec && sec !== 0) return '–';
  sec = Math.floor(sec);
  const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if (d) return `${d}d ${hh}h`;
  if (hh) return `${hh}h ${m}m`;
  if (m) return `${m}m ${sec % 60}s`;
  return `${sec}s`;
}
export function fmtTime(t, withDate = true) {
  if (!t) return '–';
  const d = typeof t === 'number' ? new Date(t * 1000) : new Date(t);
  if (isNaN(d) || d.getFullYear() < 2000) return '–';
  return withDate ? d.toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
export function ago(t) {
  const d = typeof t === 'number' ? t * 1000 : new Date(t).getTime();
  if (!d || d < 946684800000) return 'never';
  return fmtDur((Date.now() - d) / 1000) + ' ago';
}
export function fmtUnit(v, unit) {
  switch (unit) {
    case 'bps': return fmtBits(v);
    case 'bytes': return fmtBytes(v);
    case 'Bps': return fmtBytes(v) + '/s';
    case '%': return v == null ? '–' : v.toFixed(1) + '%';
    case 'C': return v == null ? '–' : v.toFixed(1) + ' °C';
    case 'ms': return v == null ? '–' : v.toFixed(1) + ' ms';
    case 'pps': return fmtNum(v, 1) + ' pps';
    case 'qps': return fmtNum(v, 1) + ' q/s';
    default: return fmtNum(v, 2);
  }
}

// ---------------------------------------------------------------- overlays
export function toast(msg, kind = 'ok', ms = 4200) {
  let box = $('.toasts');
  if (!box) { box = h('div', { class: 'toasts' }); document.body.appendChild(box); }
  const t = h('div', { class: 'toast ' + (kind === 'ok' ? '' : kind) }, msg);
  box.appendChild(t);
  setTimeout(() => t.remove(), ms);
}
export function errToast(e) { toast(e?.message || String(e), 'err', 6500); }

export function drawer({ title, sub, body, foot, wide, onClose }) {
  const back = h('div', { class: 'drawer-back' });
  const close = () => { back.remove(); d.remove(); document.removeEventListener('keydown', esc); onClose && onClose(); };
  const esc = (e) => { if (e.key === 'Escape') close(); };
  const d = h('aside', { class: 'drawer' + (wide ? ' wide' : ''), role: 'dialog', 'aria-label': title },
    h('div', { class: 'drawer-head' }, h('div', { style: { flex: 1 } }, h('h2', null, title), sub ? h('div', { class: 'muted', style: { fontSize: '12px' } }, sub) : null),
      h('button', { class: 'iconbtn', onclick: close, 'aria-label': 'Close' }, icon('x'))),
    h('div', { class: 'drawer-body' }, body),
    foot ? h('div', { class: 'drawer-foot' }, foot) : null);
  back.addEventListener('click', close);
  document.addEventListener('keydown', esc);
  document.body.append(back, d);
  return { close, el: d };
}
export function modal({ title, body, foot }) {
  const back = h('div', { class: 'modal-back' });
  const close = () => { back.remove(); m.remove(); };
  const m = h('div', { class: 'modal', role: 'dialog' },
    h('div', { class: 'drawer-head' }, h('h2', { style: { flex: 1 } }, title), h('button', { class: 'iconbtn', onclick: close }, icon('x'))),
    h('div', { class: 'drawer-body' }, body), foot ? h('div', { class: 'drawer-foot' }, foot) : null);
  back.addEventListener('click', close);
  document.body.append(back, m);
  return { close, el: m };
}
export function confirmDialog(title, text, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    let m;
    const done = (v) => { m.close(); resolve(v); };
    m = modal({ title, body: h('p', { style: { margin: 0, color: 'var(--text-2)' } }, text),
      foot: [h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'), h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), onclick: () => done(true) }, okLabel)] });
  });
}
export function badge(text, kind = '') { return h('span', { class: 'badge ' + kind }, text); }
export function chips(list) {
  if (!list || !list.length) return h('span', { class: 'muted' }, '–');
  return list.map((x) => h('span', { class: 'chip' }, x));
}
export function loading() { return h('div', { class: 'loading' }, h('span', { class: 'loader' })); }
export function errBox(e) {
  const d = e?.details || [];
  return h('div', { class: 'errbox' }, h('b', null, e?.message || 'Error'), d.length ? h('ul', null, d.map((x) => h('li', null, h('code', null, x.path), ': ', x.message))) : null);
}

// ---------------------------------------------------------------- router
const routes = new Map();
let currentCleanup = null;
export function route(path, render) { routes.set(path, render); }
export function navigate(path) { if (location.hash !== '#' + path) location.hash = path; else renderRoute(); }
export function onCleanup(fn) { const prev = currentCleanup; currentCleanup = () => { prev && prev(); fn(); }; }
export function every(ms, fn) {
  let alive = true; let t;
  const tick = async () => { if (!alive) return; if (!document.hidden) { try { await fn(); } catch (e) { /* keep polling */ } } t = setTimeout(tick, ms); };
  t = setTimeout(tick, ms);
  onCleanup(() => { alive = false; clearTimeout(t); });
}
export async function renderRoute() {
  const path = (location.hash || '#/dashboard').slice(1);
  if (currentCleanup) { try { currentCleanup(); } catch (e) { /* ignore */ } currentCleanup = null; }
  let render = routes.get(path);
  if (!render) {
    const base = [...routes.keys()].find((k) => path.startsWith(k + '/'));
    render = base ? routes.get(base) : routes.get('/dashboard');
  }
  const main = $('#main');
  clear(main);
  const page = h('div', { class: 'page' });
  main.appendChild(page);
  main.scrollTop = 0;
  window.dispatchEvent(new CustomEvent('fr0ntier:route', { detail: path }));
  try { await render(page, path); } catch (e) { page.appendChild(errBox(e)); console.error(e); }
}
export function pageHead(title, sub, ...actions) {
  return h('div', { class: 'page-head' }, h('div', null, h('h1', null, title), sub ? h('div', { class: 'sub' }, sub) : null), h('div', { class: 'grow' }), ...actions);
}
export function tabs(items, onSelect, active) {
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const btns = items.map(([id, label]) => {
    const b = h('button', { role: 'tab', class: id === active ? 'active' : '', onclick: () => { btns.forEach((x) => x.classList.remove('active')); b.classList.add('active'); onSelect(id); } }, label);
    return b;
  });
  bar.append(...btns);
  return bar;
}
export function seg(items, active, onSelect) {
  const s = h('div', { class: 'seg' });
  const btns = items.map(([id, label]) => h('button', { class: id === active ? 'active' : '', onclick: () => { btns.forEach((b) => b.classList.remove('active')); btns.find((b) => b.dataset.id === id).classList.add('active'); onSelect(id); }, 'data-id': id }, label));
  s.append(...btns);
  return s;
}
export function card(title, body, ...actions) {
  return h('section', { class: 'card' }, title ? h('div', { class: 'card-head' }, h('h3', null, title), h('div', { class: 'grow' }), ...actions) : null, body);
}
export async function refreshOptions() { state.options = await GET('/meta/options'); return state.options; }
export function getPath(o, p) { return p.split('.').reduce((a, k) => (a == null ? undefined : a[k]), o); }
export function setPath(o, p, v) { const ks = p.split('.'); let c = o; ks.slice(0, -1).forEach((k) => { if (c[k] == null || typeof c[k] !== 'object') c[k] = {}; c = c[k]; }); c[ks[ks.length - 1]] = v; }
export function storage(k, v) {
  try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; }
  return v;
}
