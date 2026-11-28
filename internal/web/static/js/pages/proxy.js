// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// Reverse proxy: publish internal web services by host name (nginx + Let's Encrypt).
import { h, clear, GET, POST, PUT, badge, chips, toast, errToast, can, icon, drawer, card, refreshOptions } from '../core.js';
import { crudPage, buildForm, table } from '../ui.js';

const TLS = { acme: ["Let's Encrypt", 'ok'], self_signed: ['self-signed', 'warn'], custom: ['custom', 'info'], none: ['HTTP only', 'muted'] };

function certBadge(st) {
  if (!st) return h('span', { class: 'muted' }, '–');
  if (st.tls === 'none') return h('span', { class: 'muted' }, '–');
  if (st.error) return badge('not installed', 'muted');
  if (st.acme_pending) return badge('requesting…', 'warn');
  if (!st.covers) return badge('name mismatch', 'crit');
  const kind = st.days_left < 7 ? 'crit' : st.days_left < 21 ? 'warn' : 'ok';
  return h('span', { title: `${st.subject} · issued by ${st.issuer}` }, badge(`${st.days_left} days`, kind));
}

const settingsFields = [
  { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enable the reverse proxy' },
  { k: 'interfaces', label: 'Listen on interfaces / zones', type: 'tags', suggest: 'intf', help: 'HTTP and HTTPS are opened on these (usually WAN). Use "any" for every interface.' },
  { k: 'http_port', label: 'HTTP port', type: 'number', min: 1, max: 65535 },
  { k: 'https_port', label: 'HTTPS port', type: 'number', min: 1, max: 65535 },
  { k: 'acme_email', label: "Let's Encrypt e-mail", placeholder: 'admin@example.org', help: 'Expiry warnings from Let\'s Encrypt. Required for automatic certificates.' },
  { k: 'acme_staging', label: 'Testing', type: 'toggle', toggleLabel: "Use the Let's Encrypt staging environment (untrusted test certificates)" },
];

async function openSettings(onSaved) {
  await refreshOptions();
  const cur = await GET('/config/proxy.settings');
  const form = buildForm(settingsFields, cur);
  const save = h('button', { class: 'btn primary', disabled: !can('write') }, 'Save');
  const d = drawer({ title: 'Reverse proxy settings', sub: 'Changes are staged in the candidate configuration until you commit.', body: form.el,
    foot: [h('button', { class: 'btn', onclick: () => d.close() }, 'Cancel'), save] });
  save.addEventListener('click', async () => {
    save.disabled = true;
    try { await PUT('/config/proxy.settings', form.value()); toast('Saved (pending commit)'); d.close(); window.dispatchEvent(new Event('fr0ntier:changed')); onSaved && onSaved(); }
    catch (e) { form.setErrors(e); } finally { save.disabled = false; }
  });
}

export async function reverseProxy(page) {
  let certs = {};
  let settings = {};
  const banner = h('div');
  const certHost = h('div', { class: 'mt' });
  const loadCerts = async () => {
    const list = await GET('/proxy/certs');
    certs = Object.fromEntries(list.map((c) => [c.host, c]));
    clear(certHost).append(card('Certificates', table({ columns: [
      { label: 'Host', k: 'host', render: (c) => h('b', null, c.host) },
      { label: 'Domains', render: (c) => chips(c.domains), sort: false },
      { label: 'Type', k: 'tls', render: (c) => badge(...(TLS[c.tls] || [c.tls, ''])) },
      { label: 'Issuer', k: 'issuer', render: (c) => c.issuer || h('span', { class: 'muted' }, c.error || '–') },
      { label: 'Expires', sortValue: (c) => c.days_left, render: (c) => (c.not_after && !c.error ? new Date(c.not_after).toLocaleDateString() : '–') },
      { label: 'Status', render: (c) => certBadge(c) }],
    rows: list, empty: 'No proxy hosts committed yet' }),
    can('write') ? h('button', { class: 'btn sm', onclick: async () => { try { const r = await POST('/proxy/certs/renew'); toast(r.status); } catch (e) { errToast(e); } } }, icon('refresh'), "Request / renew Let's Encrypt") : null));
  };
  const loadSettings = async () => {
    settings = await GET('/config/proxy.settings');
    clear(banner);
    if (!settings.enabled) {
      banner.append(h('div', { class: 'note mb' }, icon('alert'), ' The reverse proxy is disabled. Open ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); openSettings(refresh); } }, 'Settings'), ' to enable it and choose where it listens.'));
    } else {
      banner.append(h('div', { class: 'muted mb small' }, `Listening on ${(settings.interfaces || []).join(', ') || '–'} · HTTP ${settings.http_port} · HTTPS ${settings.https_port}`,
        settings.acme_staging ? h('span', null, ' · ', badge("Let's Encrypt staging", 'warn')) : null));
    }
  };
  let crud;
  const refresh = async () => { await loadSettings(); await loadCerts(); crud && (await crud.reload()); };
  await loadSettings();
  try { await loadCerts(); } catch { /* not committed yet */ }
  crud = await crudPage(page, {
    title: 'Reverse Proxy', sub: 'Publish internal web services under your domain names with automatic HTTPS (nginx and Let\'s Encrypt). Point the DNS names to the firewall WAN address.',
    section: 'proxy.hosts', itemLabel: 'Proxy host', newLabel: 'Add proxy host', wide: true,
    headActions: () => [h('button', { class: 'btn', onclick: () => openSettings(refresh) }, icon('settings'), 'Settings')],
    below: certHost,
    columns: [
      { label: 'Host', k: 'name', render: (r) => h('div', null, h('b', null, r.name), r.description ? h('div', { class: 'muted small' }, r.description) : null) },
      { label: 'Domains', render: (r) => h('div', { class: 'mt-xs' }, r.domains.map((d) => h('a', { href: `${r.tls === 'none' ? 'http' : 'https'}://${d}`, target: '_blank', rel: 'noopener', class: 'mono small' }, d))), sort: false },
      { label: 'Forward to', render: (r) => h('div', { class: 'mono small' }, r.upstreams.map((u) => h('div', null, u))), sort: false },
      { label: 'TLS', k: 'tls', render: (r) => badge(...(TLS[r.tls] || [r.tls, ''])) },
      { label: 'Certificate', render: (r) => certBadge(certs[r.name]), sort: false },
      { label: 'Access', render: (r) => h('div', { class: 'mt-xs' }, r.allow_from.length ? badge(`${r.allow_from.length} source${r.allow_from.length > 1 ? 's' : ''}`, 'info') : badge('public', 'muted'),
        r.basic_auth.length ? badge('password', 'info') : null), sort: false },
      { label: 'Status', render: (r) => (r.enabled ? badge('enabled', 'ok') : badge('disabled', 'muted')) }],
    defaults: () => ({ name: '', domains: [], upstreams: [], allow_from: [], basic_auth: [], headers: [] }),
    beforeSave: (v) => { if (v.tls !== 'custom') { v.certificate = ''; v.private_key = ''; } return v; },
    fields: [
      { k: 'name', label: 'Name', keyField: true, required: true, group: 'Site', placeholder: 'nextcloud', help: 'Lowercase letters, digits and -.' },
      { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Site' },
      { k: 'domains', label: 'Domain names', type: 'tags', group: 'Site', placeholder: 'cloud.example.org', help: 'Public names that point to the firewall.' },
      { k: 'description', label: 'Description', group: 'Site', full: true },
      { k: 'upstreams', label: 'Forward to', type: 'tags', group: 'Destination', placeholder: 'http://192.168.10.5:8080', help: 'Internal server(s): http:// or https://, host and port. Several = load balancing.' },
      { k: 'balance', label: 'Load balancing', type: 'select', group: 'Destination', options: [['round_robin', 'Round robin'], ['least_conn', 'Least connections'], ['ip_hash', 'Sticky (client IP)']], show: (o) => (o.upstreams || []).length > 1 },
      { k: 'websockets', label: 'WebSockets', type: 'toggle', toggleLabel: 'Allow WebSocket connections', group: 'Destination' },
      { k: 'verify_upstream_tls', label: 'Upstream certificate', type: 'toggle', toggleLabel: 'Verify the internal server certificate', group: 'Destination', show: (o) => (o.upstreams || []).some((u) => u.startsWith('https://')), help: 'Leave off for internal servers with self-signed certificates.' },
      { k: 'timeout_sec', label: 'Timeout (seconds)', type: 'number', min: 1, max: 3600, group: 'Destination' },
      { k: 'max_body_mb', label: 'Max upload (MB)', type: 'number', min: 0, max: 10240, group: 'Destination', help: '0 = unlimited.' },
      { k: 'tls', label: 'Certificate', type: 'select', group: 'HTTPS', options: [['acme', "Let's Encrypt (automatic, free)"], ['custom', 'Upload my certificate'], ['self_signed', 'Self-signed (testing / internal)'], ['none', 'None - HTTP only']] },
      { k: 'force_https', label: 'Redirect', type: 'toggle', toggleLabel: 'Redirect HTTP to HTTPS', group: 'HTTPS', show: (o) => o.tls !== 'none' },
      { k: 'hsts', label: 'HSTS', type: 'toggle', toggleLabel: 'Tell browsers to always use HTTPS', group: 'HTTPS', show: (o) => o.tls !== 'none' },
      { k: 'http2', label: 'HTTP/2', type: 'toggle', toggleLabel: 'Enable HTTP/2', group: 'HTTPS', show: (o) => o.tls !== 'none' },
      { k: 'certificate', label: 'Certificate (PEM, with chain)', type: 'textarea', rows: 6, group: 'HTTPS', full: true, show: (o) => o.tls === 'custom', placeholder: '-----BEGIN CERTIFICATE-----' },
      { k: 'private_key', label: 'Private key (PEM)', type: 'textarea', rows: 5, group: 'HTTPS', full: true, show: (o) => o.tls === 'custom', placeholder: '-----BEGIN PRIVATE KEY-----' },
      { k: 'allow_from', label: 'Allowed sources', type: 'tags', suggest: 'addresses', group: 'Access control', help: 'Empty = anybody. Address objects, IPs, CIDRs or ranges.' },
      { k: 'basic_auth', label: 'Password protection', type: 'tags', group: 'Access control', placeholder: 'user:password', help: 'Optional user:password entries (passwords are hashed when saved).' },
      { k: 'headers', label: 'Extra response headers', type: 'tags', group: 'Advanced', placeholder: 'X-Frame-Options: SAMEORIGIN' },
      { k: 'advanced', label: 'Custom nginx directives (location /)', type: 'textarea', rows: 4, group: 'Advanced', full: true, placeholder: 'proxy_buffering off;', help: 'Checked with nginx -t when you commit.' }],
  });
  page.insertBefore(banner, page.children[1]);
}
