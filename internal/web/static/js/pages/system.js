// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, PUT, DEL, card, badge, chips, fmtTime, fmtBytes, ago, pageHead, tabs, toast, errToast, can, state, icon, modal, drawer, confirmDialog, download, renderRoute, errBox, loading } from '../core.js';
import { objectForm, table, buildForm } from '../ui.js';

export async function settings(page) {
  page.appendChild(pageHead('Settings', 'Global system, administration, commit, firewall engine and monitoring options'));
  const host = h('div');
  page.append(tabs([['system', 'System'], ['admin', 'Administration'], ['commit', 'Commit & versions'], ['firewall', 'Firewall engine'], ['monitoring', 'Monitoring & retention']], (t) => show(t), 'system'), host);
  const show = async (t) => {
    const f = {
      system: ['system', [{ k: 'hostname', label: 'Hostname' }, { k: 'domain', label: 'Local domain', help: 'DHCP hostnames resolve as name.domain' },
        { k: 'timezone', label: 'Time zone', placeholder: 'Europe/Madrid' }, { k: 'ssh_port', label: 'SSH port', type: 'number' },
        { k: 'ntp_servers', label: 'NTP servers', type: 'tags', full: true }, { k: 'login_banner', label: 'Login banner', type: 'textarea', full: true, rows: 3 }]],
      admin: ['system.admin', [{ k: 'https_port', label: 'HTTPS port', type: 'number', help: 'The web UI moves to the new port after commit.' },
        { k: 'session_timeout_min', label: 'Idle timeout (minutes)', type: 'number' }, { k: 'lockout_attempts', label: 'Failed logins before lockout', type: 'number' },
        { k: 'lockout_minutes', label: 'Lockout duration (minutes)', type: 'number' },
        { k: 'trusted_hosts', label: 'Trusted hosts', type: 'tags', full: true, help: 'Only these networks may use HTTPS/SSH administration (enforced in nftables and in the API). Empty = any network with access enabled.' }]],
      commit: ['system.commit', [{ k: 'confirm_by_default', label: 'Commit-confirmed', type: 'toggle', toggleLabel: 'Require confirmation after commit by default' },
        { k: 'confirm_timeout_min', label: 'Auto-rollback after (minutes)', type: 'number' }, { k: 'max_versions', label: 'Versions to keep', type: 'number', help: 'Each commit, rollback and restore creates a version.' }]],
      firewall: ['firewall', [{ k: 'fastpath', label: 'Fast path', type: 'toggle', toggleLabel: 'Flow offload (nftables flowtable) - big speed-up on ARM', group: 'Performance' },
        { k: 'mss_clamp', label: 'MSS clamping', type: 'toggle', toggleLabel: 'Clamp TCP MSS to path MTU (needed for WireGuard / PPPoE)', group: 'Performance' },
        { k: 'conntrack_max', label: 'Max sessions (0 = kernel default)', type: 'number', group: 'Performance' },
        { k: 'ipv6_forwarding', label: 'IPv6 routing', type: 'toggle', toggleLabel: 'Forward IPv6', group: 'Performance' },
        { k: 'synflood_protect', label: 'SYN flood protection', type: 'toggle', toggleLabel: 'Per-source SYN rate limit on the firewall itself', group: 'Protection' },
        { k: 'synflood_rate', label: 'SYN rate per source (per second)', type: 'number', group: 'Protection' }, { k: 'icmp_rate', label: 'ICMP echo rate limit (per second)', type: 'number', group: 'Protection' },
        { k: 'strict_rpf', label: 'Strict reverse-path filter', type: 'toggle', toggleLabel: 'Anti-spoofing (disable for asymmetric multi-WAN)', group: 'Protection' },
        { k: 'log_default_deny', label: 'Implicit deny logging', type: 'toggle', toggleLabel: 'Log traffic dropped by the implicit deny', group: 'Logging' },
        { k: 'log_backend', label: 'Log backend', type: 'select', options: [['nflog', 'NFLOG (recommended)'], ['kmsg', 'Kernel log']], group: 'Logging' },
        { k: 'log_rate', label: 'Max log entries per rule (per second)', type: 'number', group: 'Logging' }]],
      monitoring: ['monitoring', [{ k: 'interval_sec', label: 'Collection interval (s)', type: 'number', group: 'Collection' },
        { k: 'sessions', label: 'Session tracking', type: 'toggle', toggleLabel: 'Sessions & top talkers', group: 'Collection' },
        { k: 'flow_log', label: 'Flow log', type: 'toggle', toggleLabel: 'Record every finished connection (heavy on busy networks)', group: 'Collection' },
        { k: 'smart', label: 'Disk health', type: 'toggle', toggleLabel: 'Read S.M.A.R.T. every 10 minutes', group: 'Collection' },
        { k: 'raw_hours', label: 'Raw resolution kept (hours)', type: 'number', group: 'Metrics retention' }, { k: 'minute_days', label: '1-minute averages (days)', type: 'number', group: 'Metrics retention' },
        { k: 'fivemin_days', label: '5-minute averages (days)', type: 'number', group: 'Metrics retention' }, { k: 'hour_days', label: 'Hourly averages (days)', type: 'number', group: 'Metrics retention' },
        { k: 'log_days', label: 'Keep logs (days)', type: 'number', group: 'Log retention' }, { k: 'log_max_mb', label: 'Max log storage (MB)', type: 'number', group: 'Log retention' }]],
    }[t];
    await objectForm(host, { section: f[0], fields: f[1] });
    if (t === 'monitoring') host.appendChild(h('div', { class: 'note mt' }, 'Sizing: each series uses ~4 bytes per stored point. With an SD card keep the defaults; with NVMe/SSD (e.g. Raspberry Pi 5 + M.2 HAT) you can raise retention to years.'));
  };
  show('system');
}

export async function admins(page) {
  page.appendChild(pageHead('Administrators', 'Accounts, roles, two-factor authentication and API tokens'));
  const host = h('div');
  page.append(tabs([['me', 'My account'], ['users', 'Administrators'], ['tokens', 'API tokens'], ['sessions', 'Active sessions']], (t) => show(t), 'me'), host);
  const show = async (t) => {
    clear(host);
    if (t === 'me') {
      const me = await GET('/auth/me');
      const box = h('div', { class: 'card-body' });
      host.appendChild(card('Two-factor authentication (TOTP)', box));
      const render = (enabled) => {
        clear(box);
        box.append(h('p', null, enabled ? badge('enabled', 'ok') : badge('disabled', 'warn'), ' Use any authenticator app (Aegis, Google Authenticator, 1Password…).'));
        if (enabled) box.append(h('button', { class: 'btn danger', onclick: async () => { try { await POST('/auth/totp/disable'); render(false); toast('2FA disabled'); } catch (e) { errToast(e); } } }, 'Disable 2FA'));
        else box.append(h('button', { class: 'btn primary', onclick: async () => {
          const r = await POST('/auth/totp/setup');
          const code = h('input', { placeholder: '123456', inputmode: 'numeric', maxlength: 6, style: { width: '160px' } });
          clear(box).append(h('div', { style: { display: 'flex', gap: '18px', flexWrap: 'wrap' } }, h('div', { class: 'qr', html: r.qr_svg }),
            h('div', null, h('p', null, 'Scan the code, or enter the secret manually:'), h('code', { style: { fontSize: '14px' } }, r.secret),
              h('p', null, 'Then type the 6-digit code to activate:'), h('div', { class: 'btn-row' }, code,
                h('button', { class: 'btn primary', onclick: async () => { try { await POST('/auth/totp/confirm', { code: code.value }); toast('2FA enabled'); render(true); } catch (e) { errToast(e); } } }, 'Activate')))));
        } }, icon('key'), 'Enable 2FA'));
      };
      render(me.totp_enabled);
      host.appendChild(h('div', { class: 'mt' }, card('Account', h('div', { class: 'card-body' }, h('dl', { class: 'kv' }, h('dt', null, 'User'), h('dd', null, me.user), h('dt', null, 'Role'), h('dd', null, me.role), h('dt', null, 'Session timeout'), h('dd', null, me.timeout_min + ' minutes'))))));
    } else if (t === 'users') {
      const users = await GET('/users');
      const roleB = (r) => badge(r, r === 'superadmin' ? 'crit' : r === 'admin' ? 'warn' : 'info');
      const openUser = (u) => {
        const creating = !u;
        const form = buildForm([
          { k: 'username', label: 'Username', keyField: true }, { k: 'role', label: 'Role', type: 'select', options: [['superadmin', 'Super admin (everything + shell)'], ['admin', 'Admin (configure & commit)'], ['auditor', 'Auditor (read-only)']] },
          creating ? { k: 'password', label: 'Initial password', type: 'password', help: 'Must be changed at first login.' } : { k: 'disabled', label: 'Account', type: 'toggle', toggleLabel: 'Disabled' },
          { k: 'comment', label: 'Comment', full: true }], u || { role: 'admin' }, { editing: !creating });
        const d = drawer({ title: creating ? 'New administrator' : 'Administrator: ' + u.username, body: form.el, foot: [
          !creating ? h('button', { class: 'btn', onclick: () => {
            const pf = buildForm([{ k: 'password', label: 'New password', type: 'password', full: true, help: 'The user must change it at next login.' }], {});
            const m = modal({ title: 'Reset password: ' + u.username, body: pf.el, foot: [h('button', { class: 'btn primary', onclick: async () => {
              try { await POST(`/users/${u.username}/password`, pf.value()); m.close(); toast('Password reset - must change at next login'); } catch (e) { pf.setErrors(e); }
            } }, 'Reset')] });
          } }, 'Reset password') : null,
          !creating && u.totp_enabled ? h('button', { class: 'btn', onclick: async () => { try { await POST(`/users/${u.username}/totp/disable`); toast('2FA removed'); } catch (e) { errToast(e); } } }, 'Remove 2FA') : null,
          h('div', { style: { flex: 1 } }), h('button', { class: 'btn', onclick: () => d.close() }, 'Cancel'),
          h('button', { class: 'btn primary', onclick: async () => {
            const v = form.value();
            try { if (creating) await POST('/users', v); else await PUT('/users/' + u.username, v); d.close(); toast('Saved'); show('users'); } catch (e) { form.setErrors(e); }
          } }, 'Save')] });
      };
      host.appendChild(card(null, h('div', null, h('div', { class: 'toolbar' }, h('div', { class: 'grow' }), can('super') ? h('button', { class: 'btn primary', onclick: () => openUser(null) }, icon('plus'), 'New administrator') : null),
        table({ columns: [{ label: 'User', k: 'username', render: (u) => h('b', null, u.username) }, { label: 'Role', k: 'role', render: (u) => roleB(u.role) },
          { label: '2FA', render: (u) => (u.totp_enabled ? badge('on', 'ok') : badge('off', 'muted')) }, { label: 'Status', render: (u) => (u.disabled ? badge('disabled', 'crit') : u.must_change ? badge('must change password', 'warn') : badge('active', 'ok')) },
          { label: 'Last login', render: (u) => (u.last_login && !u.last_login.startsWith('0001') ? ago(u.last_login) : 'never') }, { label: 'Comment', k: 'comment' }],
        rows: users, onRow: can('super') ? openUser : null,
        actions: (u) => (can('super') && u.username !== state.me.user ? h('button', { class: 'btn sm ghost', onclick: async () => {
          if (!(await confirmDialog('Delete administrator', `Delete ${u.username}?`, 'Delete', true))) return;
          try { await DEL('/users/' + u.username); show('users'); } catch (e) { errToast(e); }
        } }, icon('trash')) : null) }))));
    } else if (t === 'tokens') {
      if (!can('super')) { host.appendChild(h('div', { class: 'note' }, 'Only super admins manage API tokens.')); return; }
      const toks = await GET('/tokens');
      const create = async () => {
        const f = buildForm([{ k: 'name', label: 'Name' }, { k: 'role', label: 'Role', type: 'select', options: ['auditor', 'admin', 'superadmin'] }, { k: 'days', label: 'Expires after (days, 0 = never)', type: 'number' }], { role: 'auditor', days: 365 });
        const m = modal({ title: 'New API token', body: f.el, foot: [h('button', { class: 'btn primary', onclick: async () => {
          try {
            const r = await POST('/tokens', f.value());
            m.close();
            modal({ title: 'Token created', body: [h('p', null, 'Copy it now - it will not be shown again:'), h('pre', { class: 'out' }, r.token),
              h('p', { class: 'muted' }, 'Use it as: Authorization: Bearer <token>')] });
            show('tokens');
          } catch (e) { f.setErrors(e); }
        } }, 'Create')] });
      };
      host.appendChild(card(null, h('div', null, h('div', { class: 'toolbar' }, h('div', { class: 'grow' }), h('button', { class: 'btn primary', onclick: create }, icon('plus'), 'New token')),
        table({ columns: [{ label: 'Name', k: 'name' }, { label: 'Role', k: 'role' }, { label: 'Owner', k: 'owner' }, { label: 'Created', render: (x) => fmtTime(x.created) },
          { label: 'Expires', render: (x) => (x.expires.startsWith('0001') ? 'never' : fmtTime(x.expires)) }, { label: 'Last used', render: (x) => (x.last_used.startsWith('0001') ? 'never' : ago(x.last_used)) }], rows: toks, empty: 'No API tokens',
        actions: (x) => h('button', { class: 'btn sm ghost', onclick: async () => { await DEL('/tokens/' + x.id); show('tokens'); } }, icon('trash')) }))));
    } else {
      if (!can('super')) { host.appendChild(h('div', { class: 'note' }, 'Super admin only.')); return; }
      host.appendChild(card(null, table({ columns: [{ label: 'User', k: 'user' }, { label: 'Role', k: 'role' }, { label: 'From', k: 'remote' }, { label: 'Logged in', render: (s) => ago(s.created) }, { label: 'Last activity', render: (s) => ago(s.last_seen) }], rows: await GET('/sessions') })));
    }
  };
  show('me');
}

export async function versions(page) {
  page.appendChild(pageHead('Configuration Versions', 'Every commit is a version. Compare, load into the candidate, or roll back instantly.'));
  const list = await GET('/versions');
  const statusB = (s) => badge(s, s === 'active' ? 'ok' : s === 'pending-confirm' ? 'warn' : s === 'rolled-back' ? 'crit' : 'muted');
  const showDiff = async (v, to) => {
    const r = await GET(`/versions/${v.id}/diff?to=${to}`);
    const { diffView } = await import('../app.js');
    drawer({ title: `v${v.id} → ${to}`, wide: true, body: [r.changes.length ? table({ columns: [{ label: 'Change', render: (c) => badge(c.kind, c.kind === 'added' ? 'ok' : c.kind === 'removed' ? 'crit' : 'warn') }, { label: 'Section', k: 'title' }, { label: 'Object', k: 'key' },
      { label: 'Fields', render: (c) => (c.fields || []).map((f) => h('div', { class: 'mono', style: { fontSize: '11.5px' } }, `${f.field}: ${f.old} → ${f.new}`)) }], rows: r.changes }) : h('div', { class: 'note' }, 'Identical configurations'),
    h('h3', { class: 'mt' }, 'Full JSON diff'), diffView(r.text)] });
  };
  page.appendChild(card(null, table({ columns: [
    { label: 'Version', k: 'id', num: true, render: (v) => h('b', null, 'v' + v.id) }, { label: 'Date', render: (v) => fmtTime(v.time) }, { label: 'Admin', k: 'user' },
    { label: 'Kind', k: 'kind', render: (v) => badge(v.kind, v.kind === 'commit' ? 'info' : v.kind.includes('rollback') ? 'warn' : 'muted') }, { label: 'Status', render: (v) => statusB(v.status) },
    { label: 'Changes', k: 'changes', num: true }, { label: 'Comment', k: 'comment' }, { label: 'Hash', render: (v) => h('span', { class: 'mono muted' }, v.hash.slice(0, 10)) }], rows: list,
  actions: (v) => [
    h('button', { class: 'btn sm', title: 'Compare with running', onclick: () => showDiff(v, 'running').catch(errToast) }, 'Diff'),
    h('button', { class: 'btn sm ghost', title: 'Download JSON', onclick: () => download(`/versions/${v.id}?download=1`, `fr0ntier-v${v.id}.json`).catch(errToast) }, icon('download')),
    can('write') ? h('button', { class: 'btn sm', title: 'Load into the candidate for review', onclick: async () => { try { await POST(`/versions/${v.id}/load`); toast(`v${v.id} loaded into the candidate - review and commit`); window.dispatchEvent(new Event('fr0ntier:changed')); } catch (e) { errToast(e); } } }, 'Load') : null,
    can('write') && v.status !== 'active' ? h('button', { class: 'btn sm danger', onclick: async () => {
      if (!(await confirmDialog('Roll back', `Apply v${v.id} immediately as the running configuration? A new version is created.`, 'Roll back', true))) return;
      try { const r = await POST(`/versions/${v.id}/rollback`); toast(`Running v${r.version.id} (copy of v${v.id})`); renderRoute(); window.dispatchEvent(new Event('fr0ntier:changed')); } catch (e) { errToast(e); }
    } }, 'Roll back') : null] })));
}

export async function backup(page) {
  page.appendChild(pageHead('Backup & Restore', 'Full backups include configuration, versions, administrators and VPN certificates'));
  const file = h('input', { type: 'file', accept: '.tar.gz,.tgz,.json,application/gzip,application/json' });
  const out = h('div');
  page.append(h('div', { class: 'grid g2' },
    card('Backup', h('div', { class: 'card-body' }, h('p', null, 'Download a complete archive. Keep it in a safe place: it contains password hashes and private keys.'),
      h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', onclick: () => download('/system/backup', 'fr0ntier-backup.tar.gz').catch(errToast) }, icon('download'), 'Download full backup'),
        h('button', { class: 'btn', onclick: () => download('/config?source=running&download=1', 'fr0ntier.json').catch(errToast) }, 'Export running config (JSON)'),
        h('button', { class: 'btn', onclick: () => download('/config?download=1', 'fr0ntier-candidate.json').catch(errToast) }, 'Export candidate (JSON)')))),
    card('Restore', h('div', { class: 'card-body' }, h('p', null, 'Upload a backup archive or a JSON configuration. It is loaded into the ', h('b', null, 'candidate'), ' - review it and commit to apply.'), file, h('div', { class: 'btn-row mt' },
      h('button', { class: 'btn primary', disabled: !can('write'), onclick: async () => {
        if (!file.files[0]) return toast('Choose a file first', 'warn');
        try { const r = await (await import('../core.js')).api('POST', '/system/restore', await file.files[0].arrayBuffer()); toast(r.status); window.dispatchEvent(new Event('fr0ntier:changed')); } catch (e) { clear(out).appendChild(errBox(e)); }
      } }, icon('upload'), 'Load into candidate')), out))),
  h('div', { class: 'mt' }, card('Factory reset', h('div', { class: 'card-body' }, h('p', null, 'Restores the configuration created by the installer (interfaces keep their names, administrators are kept). Useful if you locked yourself out of a feature.'),
    h('button', { class: 'btn danger', disabled: !can('super'), onclick: async () => {
      if (!(await confirmDialog('Factory reset', 'Apply the factory configuration now? This is committed immediately.', 'Reset', true))) return;
      try { await POST('/system/factory-reset'); toast('Factory configuration applied'); renderRoute(); } catch (e) { errToast(e); }
    } }, 'Factory reset')))));
}

export async function services(page) {
  page.appendChild(pageHead('Services', 'systemd units managed by fr0ntier'));
  const rows = await GET('/system/services');
  page.appendChild(card(null, table({ columns: [{ label: 'Unit', k: 'unit', render: (s) => h('b', { class: 'mono' }, s.unit) }, { label: 'State', render: (s) => badge(s.active, s.active === 'active' ? 'ok' : s.active === 'inactive' ? 'muted' : 'crit') }, { label: 'Boot', k: 'enabled' }], rows,
    actions: (s) => (can('super') ? [h('button', { class: 'btn sm', onclick: async () => { try { await POST(`/system/services/${s.unit}/restart`); toast('Restarted ' + s.unit); services(clear(page)); } catch (e) { errToast(e); } } }, 'Restart'),
      h('button', { class: 'btn sm ghost', onclick: async () => { const r = await GET('/system/journal?unit=' + s.unit + '&lines=300'); drawer({ title: s.unit, wide: true, body: h('pre', { class: 'out', style: { maxHeight: 'none' } }, r.output) }); } }, 'Logs')] : null) })));
  if (can('write')) page.appendChild(h('div', { class: 'btn-row mt' },
    h('button', { class: 'btn', onclick: async () => { if (await confirmDialog('Reboot', 'Reboot the firewall now?', 'Reboot', true)) { await POST('/system/reboot'); toast('Rebooting…'); } } }, 'Reboot'),
    h('button', { class: 'btn danger', onclick: async () => { if (await confirmDialog('Shut down', 'Power off the firewall? You will need physical access to start it again.', 'Shut down', true)) { await POST('/system/shutdown'); toast('Shutting down…'); } } }, 'Shut down')));
}

export async function diagnostics(page) {
  page.appendChild(pageHead('Diagnostics', 'Network tools, packet capture and logs'));
  const target = h('input', { placeholder: 'host or IP', style: { width: '260px' } });
  const out = h('pre', { class: 'out', style: { minHeight: '200px' } }, 'Output appears here.');
  const run = async (cmd) => {
    out.textContent = 'Running: ' + cmd + ' …';
    try { const r = await POST('/tools/cli', { command: cmd }); out.textContent = r.output || '(no output)'; } catch (e) { out.textContent = e.message; }
  };
  const opts = await GET('/meta/options');
  const iface = h('select', { style: { width: '160px' } }, ['any', ...opts.interfaces.map((i) => i.name)].map((n) => h('option', null, n)));
  const filter = h('input', { placeholder: 'tcpdump filter, e.g. port 53', style: { width: '260px' } });
  const count = h('input', { type: 'number', value: 2000, style: { width: '100px' } });
  const secs = h('input', { type: 'number', value: 30, style: { width: '90px' } });
  page.append(card('Network tools', h('div', { class: 'card-body' }, h('div', { class: 'btn-row' }, target,
    h('button', { class: 'btn', onclick: () => run('execute ping ' + target.value + ' 4') }, 'Ping'),
    h('button', { class: 'btn', onclick: () => run('execute ping6 ' + target.value) }, 'Ping6'),
    h('button', { class: 'btn', onclick: () => run('execute traceroute ' + target.value) }, 'Traceroute'),
    h('button', { class: 'btn', onclick: () => run('diagnose dns lookup ' + target.value) }, 'DNS lookup'),
    h('button', { class: 'btn', onclick: () => run('get router info routing-table all') }, 'Routing table'),
    h('button', { class: 'btn', onclick: () => run('get system arp') }, 'ARP / neighbours'),
    h('button', { class: 'btn', onclick: () => run('diagnose sys session stat') }, 'Session stats'),
    h('button', { class: 'btn', onclick: () => run('diagnose firewall ruleset') }, 'nftables ruleset')), h('div', { class: 'mt' }, out))),
  h('div', { class: 'mt' }, card('Packet capture (pcap)', h('div', { class: 'card-body' }, h('p', { class: 'muted' }, 'Captures with tcpdump and downloads a .pcap you can open in Wireshark.'),
    h('div', { class: 'btn-row' }, iface, filter, h('span', { class: 'muted' }, 'packets'), count, h('span', { class: 'muted' }, 'max s'), secs,
      h('button', { class: 'btn primary', disabled: !can('write'), onclick: () => { toast(`Capturing on ${iface.value} for up to ${secs.value}s…`); download(`/tools/capture?iface=${iface.value}&filter=${encodeURIComponent(filter.value)}&count=${count.value}&seconds=${secs.value}`, 'capture.pcap').catch(errToast); } }, icon('download'), 'Capture'))))),
  can('super') ? h('div', { class: 'mt' }, card('System journal', h('div', { class: 'card-body' }, h('div', { class: 'btn-row' }, ...['fr0ntier', 'fr0ntier-dns', 'fr0ntier-dhcp', 'systemd-networkd', 'strongswan', 'kernel'].map((u) =>
    h('button', { class: 'btn sm', onclick: async () => { const r = await GET('/system/journal?lines=300' + (u === 'kernel' ? '' : '&unit=' + u)); out.textContent = r.output; out.scrollIntoView({ behavior: 'smooth' }); } }, u)))))) : null);
}

export async function about(page) {
  const i = await GET('/system/info');
  page.appendChild(pageHead('About fr0ntier', ''));
  page.append(h('div', { class: 'grid g2' },
    card(null, h('div', { class: 'card-body' }, h('div', { style: { display: 'flex', gap: '18px', alignItems: 'center', marginBottom: '16px' } }, h('img', { src: '/img/logo.svg', alt: '', style: { width: '72px' } }),
      h('div', null, h('h2', { style: { fontSize: '26px', letterSpacing: '.14em' } }, 'FR0NTIER'), h('div', { class: 'muted' }, 'Lightweight next-generation firewall for ARM'))),
    h('dl', { class: 'kv' }, h('dt', null, 'Version'), h('dd', null, i.version), h('dt', null, 'Build'), h('dd', null, `${i.commit} · ${i.build_date}`),
      h('dt', null, 'Author'), h('dd', null, 'By ', h('a', { href: 'https://davidalvarezp.com', target: '_blank', rel: 'noopener' }, 'dap'), ' · ', h('a', { href: 'https://davidalvarezp.com', target: '_blank', rel: 'noopener' }, 'davidalvarezp.com'), ' · ', h('a', { href: 'mailto:' + i.email }, i.email)),
      h('dt', null, 'Source code'), h('dd', null, h('a', { href: i.repo, target: '_blank', rel: 'noopener' }, i.repo)),
      h('dt', null, 'License'), h('dd', null, 'GNU Affero General Public License v3.0 with additional terms (section 7)')))),
    card('License notice', h('div', { class: 'card-body' }, h('p', { style: { marginTop: 0 } }, 'fr0ntier is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, version 3.'),
      h('p', null, 'This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.'),
      h('p', null, 'If you modify fr0ntier and let users interact with it over a network, AGPL section 13 requires you to offer them the corresponding source code. The complete source of this version is available at ', h('a', { href: i.repo, target: '_blank', rel: 'noopener' }, i.repo), '.'),
      h('p', null, h('b', null, 'Additional terms (AGPL-3.0 section 7). '), 'Copies and modified versions must keep the author attribution "By dap" linked to ', h('a', { href: 'https://davidalvarezp.com', target: '_blank', rel: 'noopener' }, 'https://davidalvarezp.com'), ' in the footer of the web interface and on this page, and must be marked as modified; no rights to the fr0ntier name or logo are granted beyond stating that a work is based on fr0ntier. See the NOTICE file for the full terms.'),
      h('p', { class: 'muted' }, 'Built on Linux, nftables, systemd-networkd, dnsmasq, WireGuard, OpenVPN, strongSwan, hostapd and chrony - thanks to their authors.')))));
}

export { loading, fmtBytes, chips };
