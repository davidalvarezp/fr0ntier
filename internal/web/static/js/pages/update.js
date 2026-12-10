// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, card, badge, fmtTime, ago, pageHead, toast, errToast, can, icon, confirmDialog, every, loading } from '../core.js';
import { objectForm } from '../ui.js';

const phaseBadge = {
  idle: ['up to date', 'ok'], checking: ['checking…', 'info'], downloading: ['downloading…', 'info'],
  downloaded: ['ready to install', 'warn'], installing: ['installing…', 'warn'],
};

// System > Updates: check GitHub for new releases, download and verify them
// (Ed25519 signature + sha256) and install them with automatic rollback.
export async function updates(page) {
  const refresh = h('button', { class: 'btn', onclick: () => run('/system/update/check', 'Checking GitHub…') }, icon('refresh'), 'Check now');
  page.appendChild(pageHead('Updates', 'New fr0ntier releases from GitHub, verified with the project signing key and installed with automatic rollback', refresh));
  const host = h('div');
  const settingsHost = h('div');
  page.append(host, h('div', { class: 'mt' }, card('Update settings', h('div', { class: 'card-body' }, settingsHost))));
  host.appendChild(loading());
  let busy = false;

  const run = async (path, msg, body) => {
    if (busy) return;
    busy = true;
    toast(msg, 'info');
    try { render(await POST(path, body)); } catch (e) { errToast(e); await load(); } finally { busy = false; }
  };

  const install = async (st) => {
    const ok = await confirmDialog(`Install fr0ntier ${st.downloaded}?`,
      `fr0ntier ${st.current} will be replaced by ${st.downloaded}. The services restart and this page reconnects in about a minute. `
      + 'A copy of the current version and of the whole configuration is kept: if the new version does not come up healthy, it is restored automatically.',
      'Install now', true);
    if (ok) run('/system/update/install', `Installing ${st.downloaded}…`, { confirm: true });
  };

  const render = (st) => {
    clear(host);
    const rel = st.latest;
    const [phase, kind] = st.available && st.phase === 'idle' ? ['update available', 'warn'] : (phaseBadge[st.phase] || [st.phase, '']);
    const actions = h('div', { class: 'btn-row mt' });
    if (st.available && st.phase === 'idle') {
      actions.append(h('button', { class: 'btn primary', disabled: !can('super') || !st.signing_key, onclick: () => run('/system/update/download', `Downloading ${rel.version}…`) }, icon('download'), `Download ${rel.version}`));
    }
    if (st.phase === 'downloaded') {
      actions.append(h('button', { class: 'btn danger', disabled: !can('super'), onclick: () => install(st) }, icon('power'), `Install ${st.downloaded}`));
    }
    const status = card('Firmware', h('div', { class: 'card-body' },
      h('dl', { class: 'kv' },
        h('dt', null, 'Running'), h('dd', null, `fr0ntier ${st.current}`, ' ', badge(st.edition + ' edition', 'info')),
        h('dt', null, 'Latest release'), h('dd', null, rel ? `${rel.version}${rel.prerelease ? ' (pre-release)' : ''} · ${fmtTime(rel.published, true)}` : '–'),
        h('dt', null, 'State'), h('dd', null, badge(phase, kind), st.message ? h('span', { class: 'muted' }, ' ', st.message) : null),
        h('dt', null, 'Last check'), h('dd', null, st.checked_at ? ago(st.checked_at) : 'never', st.check_error ? h('div', { class: 'err small' }, st.check_error) : null),
        h('dt', null, 'Channel'), h('dd', null, `${st.settings.channel} · automatic check ${st.settings.auto_check ? 'daily' : 'off'}`),
        st.rollback_version ? [h('dt', null, 'Rollback copy'), h('dd', null, st.rollback_version, h('span', { class: 'muted small' }, ' (console: fr0ntier update rollback)'))] : null),
      !st.signing_key ? h('div', { class: 'note mt' }, 'This build carries no release signing key, so updates cannot be verified and are refused. Install a signed release.') : null,
      st.dry_run ? h('div', { class: 'note mt' }, 'Development mode: the installation is only simulated.') : null,
      st.reboot_required ? h('div', { class: 'note accent mt' }, 'A Debian security update (usually the kernel) needs a reboot to take effect.') : null,
      actions));
    const last = st.last_install;
    const lastCard = card('Last installation', h('div', { class: 'card-body' }, last
      ? h('dl', { class: 'kv' },
        h('dt', null, 'Result'), h('dd', null, last.ok ? badge('success', 'ok') : badge(last.rolled_back ? 'failed - previous version restored' : 'failed', 'crit')),
        h('dt', null, 'Versions'), h('dd', null, `${last.from} → ${last.to}`),
        h('dt', null, 'When'), h('dd', null, fmtTime(last.finished, true), last.user ? ` · by ${last.user}` : ''),
        last.error ? [h('dt', null, 'Error'), h('dd', null, h('code', null, last.error))] : null,
        last.log ? [h('dt', null, 'Log'), h('dd', null, h('code', null, last.log))] : null)
      : h('p', { class: 'muted', style: { margin: 0 } }, 'No update has been installed on this firewall yet.'),
    h('div', { class: 'note mt' }, 'Every release is checked before installation: the list of checksums must carry a valid Ed25519 signature of the fr0ntier release key and the bundle must match its sha256. Debian security updates are installed automatically by unattended-upgrades.')));
    host.append(h('div', { class: 'grid g2' }, status, lastCard));
    if (rel && (st.available || st.phase === 'downloaded')) {
      host.append(h('div', { class: 'mt' }, card(`What's new in ${rel.version}`,
        h('div', { class: 'card-body' }, h('pre', { class: 'notes' }, rel.notes || 'No release notes.'),
          rel.url ? h('a', { href: rel.url, target: '_blank', rel: 'noopener' }, 'Open the release on GitHub') : null))));
    }
  };

  const load = async () => render(await GET('/system/update'));
  await load();
  every(4000, async () => { if (!busy) await load(); });
  objectForm(settingsHost, { section: 'system.update', fields: [
    { k: 'auto_check', label: 'Automatic check', type: 'toggle', toggleLabel: 'Look for a new release once a day (never installs on its own)' },
    { k: 'channel', label: 'Channel', type: 'select', options: [['stable', 'Stable releases'], ['beta', 'Beta (also pre-releases)']] }] });
}
