// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, card, badge, chips, fmtBytes, ago, pageHead, toast, errToast, can, every, icon, modal, download, saveBlob } from '../core.js';
import { crudPage, table, yesNo } from '../ui.js';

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
