// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, card, badge, chips, fmtBytes, ago, pageHead, toast, errToast, can, every, icon, modal, download, saveBlob } from '../core.js';
import { crudPage, table, yesNo, suggestions } from '../ui.js';

function nextIP(tunnelAddr, peers) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(tunnelAddr || '');
  if (!m) return '';
  const used = new Set(peers.flatMap((p) => p.allowed_ips || []).map((a) => a.split('/')[0]));
  used.add(tunnelAddr.split('/')[0]);
  for (let i = 2; i < 255; i++) { const ip = `${m[1]}.${m[2]}.${m[3]}.${i}`; if (!used.has(ip)) return ip + '/32'; }
  return '';
}

async function showClientConfig(tunnel, peer) {
  try {
    const r = await GET(`/tools/wg-client?tunnel=${encodeURIComponent(tunnel)}&peer=${encodeURIComponent(peer)}&full=1`);
    const pre = h('pre', { class: 'out', style: { flex: 1, maxHeight: '320px' } }, r.config);
    modal({ title: `WireGuard client · ${peer}`, body: h('div', null,
      h('div', { style: { display: 'flex', gap: '16px', alignItems: 'flex-start', flexWrap: 'wrap' } }, h('div', { class: 'qr', html: r.qr_svg }), pre),
      h('div', { class: 'note mt' }, 'Scan with the WireGuard mobile app, or download the .conf. The tunnel must be committed and "Public host" set for the endpoint.')),
    foot: [h('button', { class: 'btn', onclick: () => navigator.clipboard?.writeText(r.config).then(() => toast('Copied')) }, 'Copy'),
      h('button', { class: 'btn primary', onclick: () => saveBlob(new Blob([r.config], { type: 'text/plain' }), `${tunnel}-${peer}.conf`) }, icon('download'), 'Download .conf')] }).el.style.width = 'min(820px,95vw)';
  } catch (e) { errToast(e); }
}

const peerFields = [
  { k: 'name', label: 'Name' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled' },
  { k: 'public_key', label: 'Public key', full: true }, { k: 'preshared_key', label: 'Preshared key (optional)', type: 'password', full: true },
  { k: 'private_key', label: 'Peer private key (kept only to export the client config)', type: 'password', full: true },
  { k: 'endpoint', label: 'Endpoint (host:port)', placeholder: 'vps.example.com:51820 - empty for road warriors' },
  { k: 'keepalive', label: 'Persistent keepalive (s)', type: 'number' },
  { k: 'allowed_ips', label: 'Allowed IPs', type: 'tags', help: 'Road warrior: its tunnel IP /32. Site/VPS: remote subnets or 0.0.0.0/0.' },
  { k: 'route_allowed_ips', label: 'Routing', type: 'toggle', toggleLabel: 'Install routes for allowed IPs' }];

export async function wireguard(page) {
  await crudPage(page, {
    title: 'WireGuard', sub: 'Fast kernel VPN: road warriors, site-to-site, or a tunnel used as WAN (e.g. to a VPS).', section: 'wireguard', itemLabel: 'Tunnel', newLabel: 'Create tunnel', wide: true,
    columns: [{ label: 'Interface', k: 'name', render: (r) => h('b', { class: 'mono' }, r.name) }, { label: 'Role', k: 'role', render: (r) => badge(r.role.toUpperCase(), r.role === 'wan' ? 'warn' : 'info') },
      { label: 'Address', render: (r) => chips(r.addresses) }, { label: 'Port', k: 'listen_port', num: true },
      { label: 'Peers', render: (r) => `${r.peers.filter((p) => p.enabled).length} / ${r.peers.length}` },
      { label: 'Default route', render: (r) => (r.default_route ? badge('WAN', 'warn') : h('span', { class: 'muted' }, '–')) }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: () => ({ name: 'wg0', addresses: ['10.66.0.1/24'], allow_access: ['ping', 'dns'], peers: [] }),
    fields: (obj) => [
      { k: 'name', label: 'Interface name', keyField: true, group: 'Tunnel' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Tunnel' },
      { k: 'description', label: 'Description', group: 'Tunnel' }, { k: 'role', label: 'Role', type: 'select', options: [['vpn', 'VPN'], ['wan', 'WAN (Internet via tunnel)'], ['lan', 'LAN'], ['dmz', 'DMZ']], group: 'Tunnel' },
      { k: 'private_key', label: 'Private key', type: 'password', group: 'Tunnel', full: true,
        button: { label: 'Generate', onclick: async (f) => { const k = await POST('/tools/wg-keygen'); f.set('private_key', k.private_key); toast('Public key: ' + k.public_key, 'ok', 10000); } } },
      { k: 'listen_port', label: 'Listen port', type: 'number', group: 'Tunnel' }, { k: 'mtu', label: 'MTU', type: 'number', group: 'Tunnel' },
      { k: 'addresses', label: 'Tunnel addresses', type: 'tags', group: 'Tunnel' },
      { k: 'allow_access', label: 'Administrative access', type: 'checks', options: ['https', 'ssh', 'ping', 'dns', 'ntp'], group: 'Tunnel' },
      { k: 'default_route', label: 'Default route', type: 'toggle', toggleLabel: 'Send all Internet traffic through this tunnel (WAN over WireGuard)', group: 'Routing' },
      { k: 'metric', label: 'Route metric', type: 'number', group: 'Routing', show: (o) => o.default_route },
      { k: 'underlay', label: 'Underlay interface', type: 'select', options: () => ['', ...(window.__phys || [])], group: 'Routing', show: (o) => o.default_route, help: 'Link used to reach the peer endpoint (gets a host route).' },
      { k: 'public_host', label: 'Public host for clients', group: 'Client export', placeholder: 'vpn.example.org or public IP' },
      { k: 'client_dns', label: 'DNS for clients', type: 'tags', group: 'Client export', help: 'Empty = tunnel address of the firewall' },
      { k: 'peers', label: 'Peers', type: 'subtable', group: 'Peers', itemLabel: 'peer', fields: peerFields, template: { name: '', enabled: true, allowed_ips: [], keepalive: 25, route_allowed_ips: false },
        columns: [{ label: 'Name', k: 'name' }, { label: 'Endpoint', k: 'endpoint' }, { label: 'Allowed IPs', k: 'allowed_ips' }, { label: 'Enabled', k: 'enabled' }],
        extraButtons: (rows, add) => h('button', { type: 'button', class: 'btn sm', onclick: async () => {
          const k = await POST('/tools/wg-keygen');
          const addr = (obj.addresses || [])[0];
          add({ name: 'client' + (rows.length + 1), enabled: true, public_key: k.public_key, private_key: k.private_key, preshared_key: k.preshared_key, allowed_ips: [nextIP(addr, rows)].filter(Boolean), keepalive: 25, route_allowed_ips: false, endpoint: '' });
          toast('Road-warrior peer generated - save and commit, then export its config');
        } }, icon('key'), 'Add road warrior'),
        rowActions: (p) => (p.private_key ? h('button', { type: 'button', class: 'btn sm ghost', title: 'Client config / QR', onclick: () => showClientConfig(obj.name, p.name) }, icon('qr')) : null) }],
    afterLoad: async () => { const o = await GET('/meta/options'); window.__phys = o.physical; },
  });
}

const AUTH_LABEL = { certificate: 'certificate', password: 'user + password', 'certificate+password': 'certificate + user' };

export async function openvpn(page) {
  await crudPage(page, {
    title: 'OpenVPN', sub: 'Remote-access VPN with local users, groups and two-factor authentication (authenticator app or e-mail code), or site/device tunnels with certificates. Built-in CA (ECDSA, tls-crypt, CRL).',
    section: 'openvpn', itemLabel: 'OpenVPN instance', newLabel: 'Create instance', wide: true,
    columns: [{ label: 'Interface', k: 'name', render: (r) => h('b', { class: 'mono' }, r.name) }, { label: 'Mode', k: 'mode', render: (r) => badge(r.mode, 'info') },
      { label: 'Listen', render: (r) => (r.mode === 'server' ? `${r.proto}/${r.port}` : '–') }, { label: 'Tunnel network', k: 'network', render: (r) => (r.mode === 'server' ? r.network : '–') },
      { label: 'Authentication', render: (r) => (r.mode === 'server' ? badge(AUTH_LABEL[r.auth] || r.auth, r.auth === 'certificate' ? 'muted' : 'ok') : '–') },
      { label: 'Users', render: (r) => (r.mode !== 'server' ? '–' : r.auth === 'certificate' ? `${r.clients.length} certificate${r.clients.length === 1 ? '' : 's'}` : (r.user_groups.length ? chips(r.user_groups) : h('span', { class: 'muted' }, 'all users'))) },
      { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: (rows) => ({ name: 'ovpn' + (rows.length + 1), network: `10.${8 + rows.length}.0.0/24`, push_dns: true, clients: [], user_groups: [] }),
    fields: (obj) => [
      { k: 'name', label: 'Interface name', keyField: true, group: 'Instance' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Instance' },
      { k: 'mode', label: 'Mode', type: 'select', options: [['server', 'Server (remote access)'], ['client', 'Client (connect to provider / site)']], group: 'Instance' },
      { k: 'role', label: 'Role', type: 'select', options: ['vpn', 'wan', 'lan'], group: 'Instance' }, { k: 'description', label: 'Description', group: 'Instance' },
      { k: 'auth', label: 'Authentication', type: 'select', group: 'Users & authentication', show: (o) => o.mode === 'server',
        options: [['certificate+password', 'Personal certificate + user password (+ 2FA) - recommended'], ['password', 'User password (+ 2FA), no client certificate'], ['certificate', 'Device certificates only']],
        help: 'Two-factor authentication is set per user (User & Authentication › Users).' },
      { k: 'user_groups', label: 'Allowed user groups', type: 'checks', group: 'Users & authentication', full: true, options: () => suggestions('user_groups'),
        emptyText: 'No user groups yet - every enabled user may connect.', show: (o) => o.mode === 'server' && o.auth !== 'certificate', help: 'None selected = every enabled user.' },
      { k: 'session_hours', label: 'Re-authenticate every (hours)', type: 'number', min: 1, max: 720, group: 'Users & authentication', show: (o) => o.mode === 'server' && o.auth !== 'certificate',
        help: 'Within this time reconnections use a session token: no password or code is asked again.' },
      { k: 'multiple_logins', label: 'Concurrent sessions', type: 'toggle', toggleLabel: 'Allow several sessions per user', group: 'Users & authentication', show: (o) => o.mode === 'server' && o.auth !== 'certificate' },
      { k: 'proto', label: 'Protocol', type: 'select', options: ['udp', 'tcp'], group: 'Server', show: (o) => o.mode === 'server' }, { k: 'port', label: 'Port', type: 'number', group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'network', label: 'Tunnel network', group: 'Server', show: (o) => o.mode === 'server' }, { k: 'cipher', label: 'Data cipher', type: 'select', options: ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'], group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'push_routes', label: 'Push routes', type: 'tags', group: 'Server', show: (o) => o.mode === 'server', help: 'Networks reachable through the tunnel (split tunnel).' },
      { k: 'push_dns', label: 'DNS', type: 'toggle', toggleLabel: 'Push the firewall DNS', group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'redirect_gateway', label: 'Full tunnel', type: 'toggle', toggleLabel: 'Send all client traffic through the VPN', group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'client_to_client', label: 'Client to client', type: 'toggle', toggleLabel: 'Allow VPN clients to reach each other', group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'public_host', label: 'Public host for profiles', group: 'Server', show: (o) => o.mode === 'server', placeholder: 'vpn.example.org' }, { k: 'max_clients', label: 'Max clients', type: 'number', group: 'Server', show: (o) => o.mode === 'server' },
      { k: 'clients', label: 'Device certificates', type: 'subtable', group: 'Certificates', show: (o) => o.mode === 'server' && o.auth === 'certificate', itemLabel: 'certificate',
        fields: [{ k: 'name', label: 'Name (certificate CN)' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled (disabled = revoked)' }], template: { name: '', enabled: true },
        columns: [{ label: 'Name', k: 'name' }, { label: 'Enabled', k: 'enabled' }],
        rowActions: (c) => h('button', { type: 'button', class: 'btn sm ghost', title: 'Download profile', onclick: () => download(`/tools/ovpn-profile?instance=${encodeURIComponent(obj.name)}&client=${encodeURIComponent(c.name)}`, c.name + '.ovpn').catch(errToast) }, icon('download')) },
      { k: 'client_config', label: 'Client profile (.ovpn)', type: 'textarea', rows: 12, group: 'Client', show: (o) => o.mode === 'client', full: true, help: 'Paste the profile given by your provider (inline certificates).' }],
  });
}

export async function sessions(page) {
  page.appendChild(pageHead('Remote Sessions', 'OpenVPN users connected right now. Disconnecting ends the session; the user can reconnect unless the account is disabled.'));
  const host = h('div', { class: 'card' });
  page.appendChild(host);
  const tbl = table({ columns: [
    { label: 'User', k: 'user', render: (s) => h('div', null, h('b', null, s.user || '–'), s.full_name ? h('div', { class: 'muted small' }, s.full_name) : null) },
    { label: 'Groups', render: (s) => chips(s.groups), sort: false },
    { label: 'Server', k: 'instance', render: (s) => h('span', { class: 'mono' }, s.instance) },
    { label: 'Remote address', k: 'real_ip', render: (s) => h('span', { class: 'mono' }, s.real_ip || '–') },
    { label: 'VPN address', k: 'vpn_ip', render: (s) => h('span', { class: 'mono' }, s.vpn_ip || '–') },
    { label: '2FA', k: 'two_factor', render: (s) => (s.two_factor && s.two_factor !== 'none' ? badge(s.two_factor === 'totp' ? 'authenticator' : s.two_factor, 'ok') : h('span', { class: 'muted' }, '–')) },
    { label: 'Client', render: (s) => h('span', { class: 'muted small' }, [s.platform, s.client].filter(Boolean).join(' · ') || '–') },
    { label: 'Connected', sortValue: (s) => s.since, render: (s) => (s.established ? ago(s.since) : badge('authenticating', 'warn')) },
    { label: 'Received', num: true, sortValue: (s) => s.rx_bytes, render: (s) => fmtBytes(s.rx_bytes) },
    { label: 'Sent', num: true, sortValue: (s) => s.tx_bytes, render: (s) => fmtBytes(s.tx_bytes) }],
  rows: [], empty: 'No remote users connected',
  actions: (s) => (can('write') ? h('button', { class: 'btn sm ghost', title: 'Disconnect', onclick: async () => {
    try { await POST(`/vpn/sessions/${encodeURIComponent(s.instance)}/${s.cid}/disconnect`); toast(`${s.user} disconnected`); await load(); } catch (e) { errToast(e); }
  } }, icon('power')) : null) });
  const count = h('span', { class: 'muted' });
  host.append(h('div', { class: 'toolbar' }, count, h('div', { class: 'grow' }), h('button', { class: 'btn sm ghost', title: 'Refresh', onclick: () => load() }, icon('refresh'))), tbl);
  const load = async () => {
    const ss = await GET('/vpn/sessions');
    tbl.update(ss);
    count.textContent = `${ss.length} session${ss.length === 1 ? '' : 's'}`;
  };
  await load();
  every(5000, load);
}

export async function ipsec(page) {
  await crudPage(page, {
    title: 'IPsec', sub: 'Route-based IKEv2 site-to-site tunnels (strongSwan + XFRM interfaces). Remote subnets are routed automatically.', section: 'ipsec', itemLabel: 'IPsec tunnel', newLabel: 'Create tunnel', wide: true,
    columns: [{ label: 'Interface', k: 'name', render: (r) => h('b', { class: 'mono' }, r.name) }, { label: 'Remote gateway', k: 'remote_address' },
      { label: 'Local subnets', render: (r) => chips(r.local_subnets) }, { label: 'Remote subnets', render: (r) => chips(r.remote_subnets) }, { label: 'Status', render: (r) => yesNo(r.enabled) }],
    defaults: (rows) => ({ name: 'ipsec' + (rows.length + 1), if_id: rows.length + 1, local_subnets: [], remote_subnets: [] }),
    fields: [
      { k: 'name', label: 'Interface name', keyField: true, group: 'Tunnel' }, { k: 'enabled', label: 'Status', type: 'toggle', toggleLabel: 'Enabled', group: 'Tunnel' },
      { k: 'if_id', label: 'XFRM interface ID', type: 'number', group: 'Tunnel' }, { k: 'description', label: 'Description', group: 'Tunnel' },
      { k: 'local_address', label: 'Local address', group: 'Peers', placeholder: '%any' }, { k: 'remote_address', label: 'Remote gateway', group: 'Peers', placeholder: '203.0.113.10 / host / %any' },
      { k: 'local_id', label: 'Local ID', group: 'Peers', placeholder: 'optional' }, { k: 'remote_id', label: 'Remote ID', group: 'Peers', placeholder: 'optional' },
      { k: 'psk', label: 'Pre-shared key', type: 'password', group: 'Authentication', full: true, help: 'Minimum 16 characters, use a long random string.' },
      { k: 'local_subnets', label: 'Local subnets', type: 'tags', group: 'Traffic selectors' }, { k: 'remote_subnets', label: 'Remote subnets', type: 'tags', group: 'Traffic selectors' },
      { k: 'ike_proposals', label: 'IKE proposals', group: 'Crypto', full: true }, { k: 'esp_proposals', label: 'ESP proposals', group: 'Crypto', full: true },
      { k: 'start_action', label: 'Start action', type: 'select', options: [['start', 'Initiate at startup'], ['trap', 'On traffic'], ['none', 'Responder only']], group: 'Crypto' },
      { k: 'dpd_delay', label: 'DPD delay (s)', type: 'number', group: 'Crypto' }],
  });
}

export async function status(page) {
  page.appendChild(pageHead('Tunnel Status', 'Live state of WireGuard peers, OpenVPN clients and IPsec SAs'));
  const host = h('div', { class: 'grid' });
  page.appendChild(host);
  const render = async () => {
    const s = await GET('/monitor/vpn');
    clear(host);
    host.append(card('WireGuard peers', table({ columns: [
      { label: 'State', render: (p) => badge(p.up ? 'up' : 'down', p.up ? 'ok' : 'muted') }, { label: 'Tunnel', k: 'tunnel' }, { label: 'Peer', k: 'peer', render: (p) => h('b', null, p.peer) },
      { label: 'Endpoint', k: 'endpoint', render: (p) => h('span', { class: 'mono' }, p.endpoint === '(none)' ? '–' : p.endpoint) }, { label: 'Allowed IPs', k: 'allowed_ips', render: (p) => h('span', { class: 'mono' }, p.allowed_ips) },
      { label: 'Handshake', render: (p) => (p.latest_handshake ? ago(p.latest_handshake) : 'never') }, { label: 'RX', num: true, render: (p) => fmtBytes(p.rx_bytes) }, { label: 'TX', num: true, render: (p) => fmtBytes(p.tx_bytes) }],
    rows: s.wireguard || [], empty: 'No WireGuard peers' })));
    const ov = Object.entries(s.openvpn || {}).flatMap(([inst, cl]) => (cl || []).map((c) => ({ ...c, inst })));
    host.append(card('OpenVPN clients', table({ columns: [{ label: 'Instance', k: 'inst' }, { label: 'Client', k: 'name', render: (c) => h('b', null, c.name) },
      { label: 'Real address', k: 'real_address' }, { label: 'Virtual address', k: 'virtual_address' }, { label: 'Connected', render: (c) => ago(c.since) },
      { label: 'RX', num: true, render: (c) => fmtBytes(c.rx_bytes) }, { label: 'TX', num: true, render: (c) => fmtBytes(c.tx_bytes) }], rows: ov, empty: 'No connected clients' })));
    const is = Object.entries(s.ipsec || {}).map(([n, st]) => ({ n, st }));
    host.append(card('IPsec', table({ columns: [{ label: 'Tunnel', k: 'n' }, { label: 'IKE SA', render: (x) => badge(x.st, x.st === 'ESTABLISHED' ? 'ok' : 'warn') }], rows: is, empty: 'No IPsec SAs' })));
  };
  await render();
  every(5000, render);
}

export { can, POST };
