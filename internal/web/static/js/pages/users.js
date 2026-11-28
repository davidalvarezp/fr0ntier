// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// User & Authentication: remote users, user groups, authentication settings.
import { h, clear, GET, POST, badge, chips, ago, toast, errToast, can, icon, modal, download, state, refreshOptions, pageHead } from '../core.js';
import { crudPage, objectForm, suggestions } from '../ui.js';

const TWO_FA = { none: ['none', 'muted'], totp: ['authenticator', 'ok'], email: ['e-mail code', 'info'] };

function randomPassword(n = 16) {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%';
  const b = new Uint32Array(n);
  crypto.getRandomValues(b);
  return [...b].map((x) => a[x % a.length]).join('');
}

async function showAuthenticator(name) {
  try {
    const r = await GET(`/vpn/users/${encodeURIComponent(name)}/totp`);
    const qr = h('div', { class: 'qr' });
    qr.innerHTML = r.qr_svg; // generated server-side from a fixed-size alphabet (SVG path only)
    modal({ title: `Authenticator · ${name}`, body: h('div', { class: 'stack' },
      h('p', null, 'Scan with Google Authenticator, Microsoft Authenticator, Aegis, 2FAS or any TOTP app. The key becomes active when the configuration is committed.'),
      h('div', { style: { display: 'flex', gap: '18px', alignItems: 'center', flexWrap: 'wrap' } }, qr,
        h('dl', { class: 'kv' }, h('dt', null, 'Issuer'), h('dd', null, r.issuer), h('dt', null, 'Account'), h('dd', null, r.user),
          h('dt', null, 'Key'), h('dd', { class: 'mono', style: { wordBreak: 'break-all' } }, r.secret.replace(/(.{4})/g, '$1 ').trim()))),
      h('p', { class: 'muted' }, 'Treat this key like a password: anybody holding it can generate valid codes.')) });
  } catch (e) { errToast(e); }
}

async function sendActivation(u) {
  const servers = suggestions('openvpn_servers');
  const sel = h('select', null, h('option', { value: '' }, 'Do not attach a profile'), servers.map((s) => h('option', { value: s }, `Attach the ${s} profile`)));
  const go = h('button', { class: 'btn primary' }, icon('send'), 'Send');
  const m = modal({ title: `Send access e-mail · ${u.name}`, body: h('div', { class: 'stack' },
    h('p', null, `The e-mail goes to `, h('b', null, u.email || '(no address)'), ' with connection instructions', u.two_factor === 'totp' ? ' and the authenticator QR code.' : '.'),
    h('label', { class: 'field' }, h('span', { class: 'field-label' }, 'VPN profile'), sel,
      h('span', { class: 'field-help' }, 'A profile with a personal certificate contains the user\'s private key; e-mail is convenient but not end-to-end secure.'))),
  foot: [go] });
  go.addEventListener('click', async () => {
    go.disabled = true;
    try { const r = await POST(`/vpn/users/${encodeURIComponent(u.name)}/activation`, { instance: sel.value }); toast(r.status); m.close(); } catch (e) { errToast(e); go.disabled = false; }
  });
}

function profileMenu(u) {
  const servers = suggestions('openvpn_servers');
  if (!servers.length) return null;
  return h('button', { class: 'btn sm ghost', title: 'Download VPN profile', onclick: async (e) => {
    e.stopPropagation();
    const pick = servers.length === 1 ? servers[0] : await new Promise((res) => {
      const m = modal({ title: 'Download VPN profile', body: h('div', { class: 'stack' }, servers.map((s) => h('button', { class: 'btn', onclick: () => { m.close(); res(s); } }, icon('download'), s))) });
    });
    if (pick) download(`/tools/ovpn-profile?instance=${encodeURIComponent(pick)}&user=${encodeURIComponent(u.name)}`, `${pick}-${u.name}.ovpn`).catch(errToast);
  } }, icon('download'));
}

export async function users(page) {
  let st = {};
  await crudPage(page, {
    title: 'Users', sub: 'Remote-access users for OpenVPN with password and two-factor authentication (authenticator app or e-mail code). Group membership drives VPN access and identity-based policies.',
    section: 'users', itemLabel: 'User', newLabel: 'Create user', wide: true, clone: false,
    afterLoad: async () => { try { st = Object.fromEntries((await GET('/vpn/users/state')).map((x) => [x.user, x])); } catch { st = {}; } },
    columns: [
      { label: 'User', k: 'name', render: (u) => h('div', null, h('b', null, u.name), u.full_name ? h('div', { class: 'muted small' }, u.full_name) : null) },
      { label: 'E-mail', k: 'email', render: (u) => u.email || h('span', { class: 'muted' }, '–') },
      { label: 'Two-factor', k: 'two_factor', render: (u) => badge(...(TWO_FA[u.two_factor] || [u.two_factor, ''])) },
      { label: 'Groups', render: (u) => chips(u.groups) },
      { label: 'Status', sortValue: (u) => (u.enabled ? 1 : 0), render: (u) => {
        const s = st[u.name] || {};
        if (!u.enabled) return badge('disabled', 'muted');
        if (u.expires && new Date(u.expires + 'T23:59:59') < new Date()) return badge('expired', 'warn');
        if (s.locked_until) return badge('locked', 'crit');
        return s.sessions ? badge(`online · ${s.sessions}`, 'ok') : badge('active', 'info');
      } },
      { label: 'Last login', sortValue: (u) => st[u.name]?.last_login || '', render: (u) => (st[u.name]?.last_login ? h('span', { title: st[u.name].last_ip || '' }, ago(st[u.name].last_login)) : h('span', { class: 'muted' }, 'never')) },
      { label: 'Expires', k: 'expires', render: (u) => u.expires || h('span', { class: 'muted' }, 'never') }],
    defaults: () => ({ name: '', enabled: true, two_factor: 'totp', groups: [], password: randomPassword() }),
    rowActions: (u, reload) => [
      u.two_factor === 'totp' && can('write') ? h('button', { class: 'btn sm ghost', title: 'Authenticator QR code', onclick: () => showAuthenticator(u.name) }, icon('qr')) : null,
      u.email && can('write') ? h('button', { class: 'btn sm ghost', title: 'Send access e-mail', onclick: () => sendActivation(u) }, icon('mail')) : null,
      can('write') ? profileMenu(u) : null,
      st[u.name]?.locked_until && can('write') ? h('button', { class: 'btn sm ghost', title: 'Unlock', onclick: async () => { try { await POST(`/vpn/users/${encodeURIComponent(u.name)}/unlock`); toast('Unlocked'); await reload(); } catch (e) { errToast(e); } } }, icon('unlock')) : null],
    beforeSave: (v) => { if (!v.password) delete v.password; delete v.totp_secret; return v; },
    fields: (obj, creating) => [
      { k: 'name', label: 'User name', keyField: true, required: true, group: 'Account', placeholder: 'ana.garcia' },
      { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Account' },
      { k: 'full_name', label: 'Full name', group: 'Account' },
      { k: 'email', label: 'E-mail', group: 'Account', placeholder: 'ana@example.org', help: 'Used for e-mail codes and the access e-mail.' },
      { k: 'password', label: creating ? 'Password' : 'New password', type: 'password', group: 'Account', required: creating,
        placeholder: creating ? '' : 'leave empty to keep the current password',
        button: { label: 'Generate', onclick: (f) => { const p = randomPassword(); f.set('password', p); navigator.clipboard?.writeText(p).then(() => toast('Password generated and copied to the clipboard')).catch(() => {}); } } },
      { k: 'expires', label: 'Account expires', type: 'date', group: 'Account', help: 'Empty = never.' },
      { k: 'two_factor', label: 'Two-factor authentication', type: 'select', group: 'Two-factor authentication',
        options: [['totp', 'Authenticator app (TOTP)'], ['email', 'Code sent by e-mail'], ['none', 'None (password only)']],
        help: 'Authenticator: the QR code is available from the user list once saved. E-mail: requires the e-mail server (System › E-mail Server).' },
      { k: 'groups', label: 'User groups', type: 'checks', group: 'Access', full: true, options: () => suggestions('user_groups'),
        emptyText: 'No user groups yet - create them in User & Authentication › User Groups.' },
      { k: 'vpn_address', label: 'Fixed VPN address', group: 'Access', placeholder: 'optional, e.g. 10.8.0.50', help: 'Always give this tunnel address to the user (inside an OpenVPN server network).' },
      { k: 'description', label: 'Description', group: 'Access' }],
  });
}

export async function userGroups(page) {
  let members = {};
  await crudPage(page, {
    title: 'User Groups', sub: 'Groups select which users may connect to each OpenVPN server and are matched by identity-based firewall policies.',
    section: 'user_groups', itemLabel: 'User group', newLabel: 'Create group',
    afterLoad: async () => {
      const us = await GET('/config/users');
      members = {};
      for (const u of us) for (const g of u.groups || []) (members[g] = members[g] || []).push(u.name);
    },
    columns: [{ label: 'Group', k: 'name', render: (g) => h('b', null, g.name) }, { label: 'Description', k: 'description' },
      { label: 'Members', sortValue: (g) => (members[g.name] || []).length, render: (g) => ((members[g.name] || []).length ? chips(members[g.name]) : h('span', { class: 'muted' }, 'no members')) }],
    fields: [{ k: 'name', label: 'Name', keyField: true, required: true, placeholder: 'sales', help: 'Letters, digits, - and _.' }, { k: 'description', label: 'Description' }],
  });
}

export async function authSettings(page) {
  page.appendChild(pageHead('Authentication Settings', 'Password policy, lockout and two-factor options for remote users. Administrators have their own settings in System › Settings.'));
  const host = h('div');
  page.appendChild(host);
  await objectForm(host, { section: 'authentication', fields: [
    { k: 'password_min_length', label: 'Minimum password length', type: 'number', group: 'Passwords', min: 6, max: 64 },
    { k: 'lockout_attempts', label: 'Lockout after failed attempts', type: 'number', group: 'Lockout', min: 0, max: 100, help: '0 disables the lockout.' },
    { k: 'lockout_minutes', label: 'Lockout duration (minutes)', type: 'number', group: 'Lockout', min: 1, max: 1440 },
    { k: 'totp_issuer', label: 'Authenticator issuer name', group: 'Two-factor', help: 'Shown next to the account in authenticator apps.' },
    { k: 'email_code_length', label: 'E-mail code length', type: 'number', group: 'Two-factor', min: 6, max: 10 },
    { k: 'email_code_ttl_sec', label: 'E-mail code validity (seconds)', type: 'number', group: 'Two-factor', min: 60, max: 1800 }] });
}

export async function emailServer(page) {
  page.appendChild(pageHead('E-mail Server', 'Outgoing SMTP server for e-mail verification codes, VPN access e-mails and alert notifications.'));
  const host = h('div');
  page.appendChild(host);
  await objectForm(host, { section: 'email', fields: [
    { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Server' },
    { k: 'host', label: 'SMTP server', group: 'Server', placeholder: 'smtp.example.org' },
    { k: 'port', label: 'Port', type: 'number', group: 'Server', min: 1, max: 65535 },
    { k: 'security', label: 'Security', type: 'select', group: 'Server', options: [['starttls', 'STARTTLS (port 587)'], ['tls', 'TLS (port 465)'], ['none', 'None (port 25, local relay only)']] },
    { k: 'username', label: 'User name', group: 'Authentication', placeholder: 'optional' },
    { k: 'password', label: 'Password', type: 'password', group: 'Authentication' },
    { k: 'from', label: 'Sender address', group: 'Sender', placeholder: 'firewall@example.org' },
    { k: 'from_name', label: 'Sender name', group: 'Sender', placeholder: 'fr0ntier firewall' }] });
  const to = h('input', { type: 'email', placeholder: 'you@example.org', value: state.me?.email || '' });
  const btn = h('button', { class: 'btn' }, icon('send'), 'Send test e-mail');
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    try { await POST('/system/email/test', { to: to.value }); toast('Test e-mail sent to ' + to.value); } catch (e) { errToast(e); } finally { btn.disabled = false; }
  });
  page.appendChild(h('div', { class: 'card mt' }, h('div', { class: 'card-head' }, h('h3', null, 'Test')),
    h('div', { class: 'card-body' }, h('p', { class: 'muted' }, 'Sends a message with the settings saved in the candidate configuration (save first, commit not required).'),
      h('div', { class: 'btn-row' }, to, btn))));
}

export { clear, refreshOptions };
