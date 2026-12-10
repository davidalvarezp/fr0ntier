// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// fr0ntier web UI entry point.
import { h, $, icon, clear, state, GET, POST, toast, errToast, drawer, route, renderRoute, navigate, onCleanup, storage, badge, fmtTime, errBox, confirmDialog, modal, loading } from './core.js';
import { buildForm } from './ui.js';
import { terminalPage } from './terminal.js';
import * as dash from './pages/dashboard.js';
import * as net from './pages/network.js';
import * as pol from './pages/policy.js';
import * as vpn from './pages/vpn.js';
import * as usr from './pages/users.js';
import * as prx from './pages/proxy.js';
import * as mon from './pages/monitor.js';
import * as sys from './pages/system.js';
import * as upd from './pages/update.js';

const NAV = [
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard', path: '/dashboard' },
  { id: 'network', label: 'Network', icon: 'network', items: [
    ['/network/interfaces', 'Interfaces'], ['/network/zones', 'Zones'], ['/network/routes', 'Static Routes'],
    ['/network/dhcp', 'DHCP Server'], ['/network/dns', 'DNS Server'], ['/network/dns-filter', 'DNS Filtering'], ['/network/proxy', 'Reverse Proxy']] },
  { id: 'policy', label: 'Policy & Objects', icon: 'shield', items: [
    ['/policy/firewall', 'Firewall Policy'], ['/policy/dnat', 'Port Forwarding'], ['/policy/snat', 'Source NAT'],
    ['/policy/addresses', 'Addresses'], ['/policy/address-groups', 'Address Groups'], ['/policy/services', 'Services'],
    ['/policy/service-groups', 'Service Groups'], ['/policy/schedules', 'Schedules'], ['/policy/lookup', 'Policy Lookup'], ['/policy/analyzer', 'Rule Analyzer']] },
  { id: 'vpn', label: 'VPN', icon: 'lock', items: [['/vpn/wireguard', 'WireGuard'], ['/vpn/openvpn', 'OpenVPN'], ['/vpn/ipsec', 'IPsec'], ['/vpn/sessions', 'Remote Sessions'], ['/vpn/status', 'Tunnel Status']] },
  { id: 'users', label: 'User & Authentication', icon: 'users', items: [['/users/local', 'Users'], ['/users/groups', 'User Groups'], ['/users/settings', 'Authentication Settings']] },
  { id: 'monitor', label: 'Monitoring', icon: 'activity', items: [
    ['/monitor/overview', 'Overview'], ['/monitor/traffic', 'Interface Traffic'], ['/monitor/sessions', 'Sessions'], ['/monitor/talkers', 'Top Talkers'],
    ['/monitor/firewall-log', 'Firewall Log'], ['/monitor/dns', 'DNS Analytics'], ['/monitor/health', 'System Health'], ['/monitor/gateways', 'WAN Gateways'],
    ['/monitor/alerts', 'Alerts'], ['/monitor/events', 'Events & Audit'], ['/monitor/explorer', 'Metrics Explorer'], ['/monitor/exporters', 'Exporters & Notifications']] },
  { id: 'system', label: 'System', icon: 'settings', items: [
    ['/system/settings', 'Settings'], ['/system/admins', 'Administrators'], ['/system/email', 'E-mail Server'], ['/system/versions', 'Configuration Versions'],
    ['/system/backup', 'Backup & Restore'], ['/system/updates', 'Updates'], ['/system/services', 'Services'], ['/system/diagnostics', 'Diagnostics'], ['/system/about', 'About']] },
  { id: 'terminal', label: 'CLI Console', icon: 'terminal', path: '/terminal' },
];

function registerRoutes() {
  route('/dashboard', dash.dashboard);
  route('/network/interfaces', net.interfaces); route('/network/zones', net.zones); route('/network/routes', net.routes);
  route('/network/dhcp', net.dhcp); route('/network/dns', net.dnsServer); route('/network/dns-filter', net.dnsFilter); route('/network/proxy', prx.reverseProxy);
  route('/policy/firewall', pol.policies); route('/policy/dnat', pol.dnat); route('/policy/snat', pol.snat);
  route('/policy/addresses', pol.addresses); route('/policy/address-groups', pol.addressGroups); route('/policy/services', pol.services);
  route('/policy/service-groups', pol.serviceGroups); route('/policy/schedules', pol.schedules); route('/policy/lookup', pol.lookup); route('/policy/analyzer', pol.analyzer);
  route('/vpn/wireguard', vpn.wireguard); route('/vpn/openvpn', vpn.openvpn); route('/vpn/ipsec', vpn.ipsec); route('/vpn/sessions', vpn.sessions); route('/vpn/status', vpn.status);
  route('/users/local', usr.users); route('/users/groups', usr.userGroups); route('/users/settings', usr.authSettings); route('/system/email', usr.emailServer);
  route('/monitor/overview', mon.overview); route('/monitor/traffic', mon.traffic); route('/monitor/sessions', mon.sessions); route('/monitor/talkers', mon.talkers);
  route('/monitor/firewall-log', mon.firewallLog); route('/monitor/dns', mon.dnsAnalytics); route('/monitor/health', mon.health); route('/monitor/gateways', mon.gateways);
  route('/monitor/alerts', mon.alerts); route('/monitor/events', mon.events); route('/monitor/explorer', mon.explorer); route('/monitor/exporters', mon.exporters);
  route('/system/settings', sys.settings); route('/system/admins', sys.admins); route('/system/versions', sys.versions); route('/system/backup', sys.backup);
  route('/system/updates', upd.updates);
  route('/system/services', sys.services); route('/system/diagnostics', sys.diagnostics); route('/system/about', sys.about);
  route('/terminal', async (page) => { const cleanup = await terminalPage(page); onCleanup(cleanup); });
}

// ---------------------------------------------------------------- theme
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  storage('fr0ntier-theme', t);
  const b = $('#themebtn');
  if (b) { clear(b).appendChild(icon(t === 'dark' ? 'sun' : 'moon')); b.title = t === 'dark' ? 'Light theme' : 'Dark theme'; }
  window.dispatchEvent(new Event('fr0ntier:theme'));
}
applyTheme(storage('fr0ntier-theme') || 'dark');

// ---------------------------------------------------------------- login
function loginView(msg) {
  document.body.className = '';
  const app = $('#root');
  clear(app);
  const user = h('input', { name: 'username', autocomplete: 'username', placeholder: 'admin', required: true, autofocus: true });
  const pass = h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const totp = h('input', { name: 'totp', inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '6-digit code', maxlength: 6 });
  const totpRow = h('label', { class: 'field hidden' }, h('span', { class: 'field-label' }, 'Two-factor code'), totp);
  const err = h('div');
  const btn = h('button', { class: 'btn primary', type: 'submit', style: { height: '38px' } }, 'Log in');
  const banner = h('div', { class: 'note hidden', style: { whiteSpace: 'pre-wrap' } });
  const meta = h('span');
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault(); clear(err); btn.disabled = true;
    try {
      const r = await POST('/auth/login', { username: user.value, password: pass.value, totp: totp.value }, { noAuthRedirect: true });
      state.csrf = r.csrf;
      await boot();
    } catch (ex) {
      if (ex.body?.totp_required) { totpRow.classList.remove('hidden'); totp.focus(); }
      else err.appendChild(h('div', { class: 'errbox' }, ex.message));
    } finally { btn.disabled = false; }
  } }, h('label', { class: 'field' }, h('span', { class: 'field-label' }, 'Username'), user),
  h('label', { class: 'field' }, h('span', { class: 'field-label' }, 'Password'), pass), totpRow, err, btn);
  app.appendChild(h('div', { class: 'login' }, h('div', { class: 'login-card' },
    h('div', { class: 'logo' }, h('img', { src: '/img/logo.svg', alt: '' }), h('div', null, h('b', null, 'fr0ntier'), h('span', null, 'Next-generation firewall'))),
    msg ? h('div', { class: 'note accent', style: { marginBottom: '14px' } }, msg) : null, banner, form,
    h('div', { class: 'login-foot' }, meta, h('span', null, h('button', { class: 'btn ghost sm', type: 'button', onclick: () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark') }, 'Theme')))),
    h('footer', { class: 'login-attrib' }, h('b', null, 'fr0ntier'), h('span', { class: 'sep' }, '|'), 'By ',
      h('a', { href: 'https://davidalvarezp.com', target: '_blank', rel: 'noopener' }, 'dap'))));
  GET('/meta/public', { noAuthRedirect: true }).then((m) => {
    meta.textContent = `v${m.version} · ${m.license}`;
    if (m.banner) { banner.textContent = m.banner; banner.classList.remove('hidden'); }
  }).catch(() => {});
}

// ---------------------------------------------------------------- shell
// Sidebar navigation. The groups work as an accordion: they all start collapsed,
// opening one closes the others, and navigating to a page opens only the group
// that holds it. The head of the group in use stays highlighted when collapsed.
function navEl() {
  const side = h('nav', { class: 'sidebar', 'aria-label': 'Main navigation' });
  const groups = [];
  const openOnly = (grp) => {
    for (const g of groups) {
      const on = g === grp;
      g.classList.toggle('open', on);
      g.querySelector('.nav-head')?.setAttribute('aria-expanded', on ? 'true' : 'false');
    }
  };
  for (const g of NAV) {
    if (g.path) {
      side.appendChild(h('div', { class: 'nav-group' }, h('a', { class: 'nav-head', href: '#' + g.path, 'data-path': g.path, title: g.label, onclick: () => openOnly(null) }, icon(g.icon), h('span', null, g.label))));
      continue;
    }
    const grp = h('div', { class: 'nav-group', 'data-group': g.id });
    grp.append(h('button', { class: 'nav-head', type: 'button', title: g.label, 'aria-expanded': 'false',
      onclick: () => openOnly(grp.classList.contains('open') ? null : grp) },
      icon(g.icon), h('span', null, g.label), icon('chev', 'chev')),
    h('div', { class: 'nav-items', 'data-label': g.label }, g.items.map(([p, l]) => h('a', { href: '#' + p, 'data-path': p }, l))));
    groups.push(grp);
    side.appendChild(grp);
  }
  let first = true;
  window.addEventListener('fr0ntier:route', (e) => {
    side.querySelectorAll('[data-path]').forEach((a) => a.classList.toggle('active', a.dataset.path === e.detail));
    const grp = side.querySelector(`[data-path="${e.detail}"]`)?.closest('[data-group]') || null;
    groups.forEach((g) => g.classList.toggle('current', g === grp));
    // on entry everything stays collapsed; afterwards the page's group is the only open one
    if (!first) openOnly(grp);
    else if (!grp) openOnly(null);
    first = false;
    if (document.getElementById('app')?.classList.contains('collapsed')) openOnly(null);
  });
  // collapsed sidebar: close the fly-out when clicking anywhere else
  document.addEventListener('click', (e) => {
    if (document.getElementById('app')?.classList.contains('collapsed') && !side.contains(e.target)) openOnly(null);
  });
  return side;
}

// Attribution required by the additional terms of the license (AGPL-3.0 section 7(b), see NOTICE).
// It is also the interface's "Appropriate Legal Notices" (copyright, no warranty, license, source).
export function attribution(cls) {
  return h('footer', { class: cls },
    h('span', { class: 'attrib' }, h('b', null, 'fr0ntier'), h('span', { class: 'sep' }, '|'), 'By ',
      h('a', { href: 'https://davidalvarezp.com', target: '_blank', rel: 'noopener' }, 'dap')),
    h('span', { class: 'legal' }, 'Free software under the AGPL-3.0 with no warranty · ',
      h('a', { href: '#/system/about' }, 'License & source')));
}

function shell() {
  const root = $('#root');
  clear(root);
  const commitBtn = h('button', { class: 'commitbtn', id: 'commitbtn', onclick: openCommit, title: 'Review and commit the candidate configuration' }, icon('check'), h('span', null, 'Commit'), h('span', { class: 'count hidden' }));
  const userBtn = h('button', { class: 'userbtn', 'aria-haspopup': 'menu' }, h('span', { class: 'avatar' }, state.me.user.slice(0, 2)), h('span', null, state.me.user));
  let menu = null;
  userBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (menu) { menu.remove(); menu = null; return; }
    menu = h('div', { class: 'menu', role: 'menu' },
      h('div', { class: 'meta' }, `${state.me.user} · ${state.me.role}`),
      h('button', { onclick: () => { navigate('/system/admins'); } }, icon('user'), 'My account & 2FA'),
      h('button', { onclick: () => passwordDialog(false) }, icon('key'), 'Change password'),
      h('hr'),
      h('button', { onclick: logout }, icon('logout'), 'Log out'));
    userBtn.parentElement.appendChild(menu);
  });
  document.addEventListener('click', () => { if (menu) { menu.remove(); menu = null; } });
  const app = h('div', { id: 'app', class: storage('fr0ntier-collapsed') === '1' ? 'collapsed' : '' },
    h('header', { class: 'topbar' },
      h('div', { class: 'brand' }, h('img', { src: '/img/logo.svg', alt: '' }), h('div', null, h('b', null, 'fr0ntier'), h('small', null, 'Firewall'))),
      h('button', { class: 'iconbtn', title: 'Toggle menu', onclick: () => { const a = $('#app'); a.classList.toggle('collapsed'); storage('fr0ntier-collapsed', a.classList.contains('collapsed') ? '1' : '0'); a.querySelectorAll('.nav-group.open').forEach((g) => g.classList.remove('open')); } }, icon('menu')),
      h('div', { class: 'top-host' }, h('span', { class: 'dot' }), h('b', null, state.me.hostname), h('span', { class: 'muted' }, 'v' + state.me.version)),
      h('div', { class: 'top-spacer' }),
      h('span', { id: 'lockpill' }),
      h('span', { id: 'updpill' }),
      h('div', { class: 'top-actions' }, commitBtn,
        h('button', { class: 'iconbtn', title: 'CLI console', onclick: () => navigate('/terminal') }, icon('terminal')),
        h('button', { class: 'iconbtn', id: 'themebtn', onclick: () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark') }),
        h('div', { class: 'usermenu' }, userBtn))),
    navEl(),
    h('main', { id: 'mainwrap' }, h('div', { id: 'banner' }), h('div', { id: 'main' }), attribution('app-foot')));
  root.appendChild(app);
  applyTheme(document.documentElement.dataset.theme);
  updatePill();
}

// a discreet pill in the top bar when a new release is available
async function updatePill() {
  try {
    const st = await GET('/system/update');
    const pill = $('#updpill');
    if (pill && st.available) {
      clear(pill).append(h('button', { class: 'pill-update', title: 'A new fr0ntier release is available', onclick: () => navigate('/system/updates') }, icon('download'), 'v' + st.latest.version));
    }
  } catch (e) { /* the updater is optional */ }
}

async function logout() {
  try { await POST('/auth/logout'); } catch (e) { /* ignore */ }
  state.me = null;
  loginView('You have been logged out.');
}

function passwordDialog(forced) {
  const f = buildForm([
    { k: 'old', label: 'Current password', type: 'password', full: true },
    { k: 'new', label: 'New password', type: 'password', full: true, help: 'At least 10 characters mixing three of: lowercase, uppercase, digits, symbols.' },
    { k: 'confirm', label: 'Repeat new password', type: 'password', full: true }], {});
  const m = modal({ title: forced ? 'Password change required' : 'Change password', body: [forced ? h('div', { class: 'note accent', style: { marginBottom: '10px' } }, 'For security, choose a new password before continuing.') : null, f.el],
    foot: [forced ? null : h('button', { class: 'btn', onclick: () => m.close() }, 'Cancel'), h('button', { class: 'btn primary', onclick: async () => {
      const v = f.value();
      if (v.new !== v.confirm) { f.setErrors({ message: 'Passwords do not match' }); return; }
      try { await POST('/auth/password', { old: v.old, new: v.new }); m.close(); toast('Password changed'); if (forced) boot(); } catch (e) { f.setErrors(e); }
    } }, 'Change password')] });
}

// ---------------------------------------------------------------- commit workflow
let pollTimer = null;
async function pollStatus() {
  try {
    const s = await GET('/commit/status');
    state.commit = s;
    const b = $('#commitbtn');
    if (b) {
      b.classList.toggle('dirty', s.dirty);
      const c = b.querySelector('.count');
      c.textContent = s.changes; c.classList.toggle('hidden', !s.dirty);
    }
    const lp = $('#lockpill');
    if (lp) { clear(lp); if (s.lock) lp.appendChild(h('span', { class: 'lockpill', title: s.lock.comment || '' }, `locked by ${s.lock.user}`)); }
    renderBanner(s);
  } catch (e) { /* offline */ }
}
let countdown = null;
function renderBanner(s) {
  const host = $('#banner');
  if (!host) return;
  clearInterval(countdown);
  clear(host);
  if (!s.pending) return;
  const timer = h('span', { class: 'timer' });
  const skew = new Date(s.server_time).getTime() - Date.now();
  const tick = () => {
    const left = Math.max(0, Math.floor((new Date(s.pending.deadline).getTime() - (Date.now() + skew)) / 1000));
    timer.textContent = `${String(Math.floor(left / 60)).padStart(2, '0')}:${String(left % 60).padStart(2, '0')}`;
    if (left <= 0) { clearInterval(countdown); setTimeout(pollStatus, 3000); }
  };
  tick(); countdown = setInterval(tick, 1000);
  host.appendChild(h('div', { class: 'banner' }, icon('alert'),
    h('div', { style: { flex: 1 } }, h('b', null, `Commit v${s.pending.version} is awaiting confirmation. `),
      `If you do not confirm, the firewall automatically rolls back to v${s.pending.previous} in `, timer, '.'),
    h('button', { class: 'btn danger', onclick: async () => {
      if (!(await confirmDialog('Roll back now', `Restore v${s.pending.previous} immediately?`, 'Roll back', true))) return;
      try { await POST(`/versions/${s.pending.previous}/rollback`); toast('Rolled back'); pollStatus(); renderRoute(); } catch (e) { errToast(e); }
    } }, 'Roll back now'),
    h('button', { class: 'btn primary', onclick: async () => { try { await POST('/commit/confirm'); toast('Commit confirmed'); pollStatus(); } catch (e) { errToast(e); } } }, icon('check'), 'Confirm changes')));
}

function diffView(text) {
  const box = h('div', { class: 'diff' });
  for (const l of (text || '').split('\n')) {
    let cls = '';
    if (l.startsWith('+++') || l.startsWith('---')) cls = 'hunk';
    else if (l.startsWith('+')) cls = 'add';
    else if (l.startsWith('-')) cls = 'del';
    else if (l.startsWith('@@')) cls = 'hunk';
    box.appendChild(h('div', { class: cls }, l || ' '));
  }
  return box;
}
export { diffView };

async function openCommit() {
  const body = h('div', null, loading());
  const comment = h('input', { placeholder: 'Describe the change (recommended)', maxlength: 200 });
  const settings = state.commit?.settings || { confirm_by_default: true, confirm_timeout_min: 5 };
  const confirmT = h('input', { type: 'checkbox', checked: settings.confirm_by_default });
  const minutes = h('input', { type: 'number', min: 1, max: 120, value: settings.confirm_timeout_min, style: { width: '80px' } });
  const commitBtn = h('button', { class: 'btn primary', disabled: true }, icon('check'), 'Commit');
  const discard = h('button', { class: 'btn danger' }, 'Discard changes');
  const d = drawer({ title: 'Review & commit', sub: 'Candidate configuration vs. running configuration', wide: true, body,
    foot: [discard, h('div', { style: { flex: 1 } }),
      h('label', { class: 'switch', title: 'Automatic rollback unless confirmed' }, confirmT, h('span', { class: 'track' }), h('span', null, 'Commit-confirmed, rollback after')), minutes, h('span', { class: 'muted' }, 'min'),
      h('div', { style: { width: '320px' } }, comment), commitBtn] });
  discard.addEventListener('click', async () => {
    if (!(await confirmDialog('Discard candidate', 'All uncommitted changes will be lost.', 'Discard', true))) return;
    try { await POST('/commit/discard'); toast('Candidate discarded'); d.close(); pollStatus(); renderRoute(); } catch (e) { errToast(e); }
  });
  commitBtn.addEventListener('click', async () => {
    commitBtn.disabled = true;
    commitBtn.replaceChildren(h('span', { class: 'loader' }), 'Applying…');
    try {
      const r = await POST('/commit', { comment: comment.value, confirm_min: confirmT.checked ? Number(minutes.value) : 0 });
      d.close();
      toast(`Configuration committed as v${r.version.id}`);
      (r.notes || []).forEach((n) => toast(n, 'warn', 9000));
      pollStatus(); renderRoute();
    } catch (e) {
      clear(body).appendChild(errBox(e));
      commitBtn.disabled = false; commitBtn.replaceChildren(icon('check'), 'Commit');
    }
  });
  try {
    const { preview: p, findings } = await GET('/commit/preview');
    clear(body);
    if (!p.changes.length) body.appendChild(h('div', { class: 'note' }, 'The candidate is identical to the running configuration. You can still commit to re-apply it.'));
    if (!p.valid) body.appendChild(errBox({ message: 'The candidate configuration is not valid', details: p.errors }));
    if (p.changes.length) {
      body.appendChild(h('h3', { style: { margin: '4px 0 10px' } }, `Changes (${p.changes.length})`));
      body.appendChild(h('div', { class: 'card' }, h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
        h('thead', null, h('tr', null, h('th', null, 'Change'), h('th', null, 'Section'), h('th', null, 'Object'), h('th', null, 'Details'))),
        h('tbody', null, p.changes.map((c) => h('tr', null,
          h('td', null, badge(c.kind, c.kind === 'added' ? 'ok' : c.kind === 'removed' ? 'crit' : c.kind === 'reordered' ? 'info' : 'warn')),
          h('td', null, c.title), h('td', null, h('code', null, c.key || '–')),
          h('td', null, (c.fields || []).slice(0, 8).map((f) => h('div', { class: 'mono', style: { fontSize: '11.5px' } }, h('b', null, f.field), ': ', h('span', { class: 'muted' }, (f.old || '∅').slice(0, 60)), ' → ', (f.new || '∅').slice(0, 60)))))))))));
    }
    if (p.journal?.length) {
      body.appendChild(h('details', { class: 'file mt' }, h('summary', null, `Change journal (${p.journal.length} edits)`),
        h('div', { class: 'card-body' }, p.journal.slice(-50).reverse().map((j) => h('div', { class: 'mono', style: { fontSize: '12px', padding: '2px 0' } }, `${fmtTime(j.time)}  ${j.user}  ${j.op}  ${j.section} ${j.key || ''}`)))));
    }
    const crit = findings.filter((f) => f.severity !== 'info');
    if (crit.length) {
      body.appendChild(h('h3', { style: { margin: '18px 0 10px' } }, `Rule analysis (${crit.length})`));
      body.appendChild(h('div', { class: 'card' }, crit.map((f) => h('div', { class: 'list-row' }, badge(f.severity, f.severity === 'critical' ? 'crit' : 'warn'), h('div', { class: 'grow' }, f.message)))));
    }
    if (p.notes?.length) body.appendChild(h('div', { class: 'note mt' }, p.notes.map((n) => h('div', null, '• ', n))));
    if (p.files?.length) {
      body.appendChild(h('h3', { style: { margin: '18px 0 10px' } }, `System files to apply (${p.files.length})`));
      p.files.forEach((f) => body.appendChild(h('details', { class: 'file' }, h('summary', null, badge(f.status, f.status === 'added' ? 'ok' : f.status === 'removed' ? 'crit' : 'warn'), f.path, h('span', { class: 'muted' }, f.group)), f.diff ? diffView(f.diff) : null)));
    }
    commitBtn.disabled = !p.valid;
  } catch (e) { clear(body).appendChild(errBox(e)); }
}

// ---------------------------------------------------------------- boot
async function boot() {
  try {
    state.me = await GET('/auth/me', { noAuthRedirect: true });
    state.csrf = state.me.csrf;
  } catch (e) { loginView(); return; }
  if (state.me.must_change) { shell(); passwordDialog(true); return; }
  try { state.sections = await GET('/meta/sections'); state.options = await GET('/meta/options'); } catch (e) { /* ignore */ }
  shell();
  if (!registered) { registerRoutes(); registered = true; window.addEventListener('hashchange', renderRoute); }
  renderRoute();
  pollStatus();
  clearInterval(pollTimer);
  pollTimer = setInterval(pollStatus, 8000);
}
let registered = false;
window.addEventListener('fr0ntier:changed', pollStatus);
window.addEventListener('fr0ntier:logout', () => { if (state.me) { state.me = null; loginView('Your session expired. Please log in again.'); } });
window.addEventListener('fr0ntier:mustchange', () => passwordDialog(true));
boot();
