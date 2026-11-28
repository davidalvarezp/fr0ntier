// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// Generic UI building blocks: schema-driven forms, tables and CRUD pages.
import { h, icon, clear, state, GET, POST, PUT, DEL, toast, errToast, drawer, modal, confirmDialog, errBox, chips, badge, getPath, setPath, can, refreshOptions, pageHead, loading } from './core.js';

// ---------------------------------------------------------------- suggestions
export function suggestions(src) {
  const o = state.options || {};
  const ifs = (o.interfaces || []).map((i) => i.name);
  switch (src) {
    case 'interfaces': return ifs;
    case 'physical': return o.physical || [];
    case 'intf': return ['any', ...(o.zones || []), ...ifs];
    case 'zones': return o.zones || [];
    case 'addresses': return ['all', ...(o.addresses || [])];
    case 'services': return o.services || [];
    case 'schedules': return o.schedules || ['always'];
    case 'notifiers': return o.notifiers || [];
    case 'user_groups': return o.user_groups || [];
    case 'users': return o.users || [];
    case 'openvpn_servers': return o.openvpn_servers || [];
    default: return Array.isArray(src) ? src : (typeof src === 'function' ? src() : []);
  }
}

// ---------------------------------------------------------------- inputs
function tagsInput(value, opts) {
  let items = Array.isArray(value) ? [...value] : (typeof value === 'string' && value ? [value] : []);
  const wrap = h('div', { class: 'tags' });
  const input = h('input', { placeholder: opts.placeholder || (items.length ? '' : 'type and press Enter'), 'aria-label': opts.label });
  let box = null; let sel = -1;
  const render = () => {
    [...wrap.querySelectorAll('.tag')].forEach((t) => t.remove());
    items.forEach((it, i) => wrap.insertBefore(h('span', { class: 'tag' }, it, h('button', { type: 'button', title: 'Remove', onclick: () => { items.splice(i, 1); render(); wrap.dispatchEvent(new Event('change', { bubbles: true })); } }, '×')), input));
  };
  const add = (v) => {
    v = v.trim(); if (!v) return;
    v.split(/[\s,]+/).filter(Boolean).forEach((x) => { if (!items.includes(x)) items.push(x); });
    input.value = ''; render(); hide(); wrap.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const hide = () => { if (box) { box.remove(); box = null; } sel = -1; };
  const show = () => {
    hide();
    const all = suggestions(opts.suggest).filter((s) => !items.includes(s) && s.toLowerCase().includes(input.value.toLowerCase()));
    if (!all.length) return;
    box = h('div', { class: 'suggest' }, all.slice(0, 40).map((s) => h('div', { onmousedown: (e) => { e.preventDefault(); add(s); } }, s)));
    wrap.appendChild(box);
  };
  input.addEventListener('keydown', (e) => {
    const els = box ? [...box.children] : [];
    if (e.key === 'Enter' || e.key === ',' || e.key === 'Tab') {
      if (box && sel >= 0) { e.preventDefault(); add(els[sel].textContent); return; }
      if (input.value.trim()) { e.preventDefault(); add(input.value); }
    } else if (e.key === 'Backspace' && !input.value && items.length) { items.pop(); render(); wrap.dispatchEvent(new Event('change', { bubbles: true })); }
    else if (e.key === 'ArrowDown' && els.length) { e.preventDefault(); sel = (sel + 1) % els.length; els.forEach((x, i) => x.classList.toggle('sel', i === sel)); }
    else if (e.key === 'ArrowUp' && els.length) { e.preventDefault(); sel = (sel - 1 + els.length) % els.length; els.forEach((x, i) => x.classList.toggle('sel', i === sel)); }
    else if (e.key === 'Escape') hide();
  });
  input.addEventListener('input', () => opts.suggest && show());
  input.addEventListener('focus', () => opts.suggest && show());
  input.addEventListener('blur', () => { setTimeout(hide, 120); if (input.value.trim() && !opts.suggestOnly) add(input.value); });
  wrap.appendChild(input);
  render();
  wrap.getValue = () => items;
  wrap.addEventListener('click', (e) => { if (e.target === wrap) input.focus(); });
  return wrap;
}

function toggleInput(v, label) {
  const inp = h('input', { type: 'checkbox', checked: !!v });
  const el = h('label', { class: 'switch' }, inp, h('span', { class: 'track' }), label ? h('span', null, label) : null);
  el.getValue = () => inp.checked;
  return el;
}

function checksInput(v, options, emptyText) {
  const sel = new Set(v || []);
  if (!options.length) {
    const el = h('div', { class: 'checks muted' }, emptyText || 'Nothing to choose from yet');
    el.getValue = () => [...sel];
    return el;
  }
  const el = h('div', { class: 'checks' }, options.map((o) => {
    const [val, lab] = Array.isArray(o) ? o : [o, o];
    const inp = h('input', { type: 'checkbox', checked: sel.has(val), value: val });
    return h('label', null, inp, lab);
  }));
  el.getValue = () => [...el.querySelectorAll('input:checked')].map((i) => i.value);
  return el;
}

function subtableInput(value, f) {
  let rows = Array.isArray(value) ? JSON.parse(JSON.stringify(value)) : [];
  const el = h('div', { class: 'card' });
  const render = () => {
    clear(el);
    el.append(h('div', { class: 'toolbar' }, h('b', null, f.label), h('span', { class: 'muted' }, `${rows.length} entr${rows.length === 1 ? 'y' : 'ies'}`), h('div', { class: 'grow' }),
      f.extraButtons ? f.extraButtons(rows, (r) => { rows.push(r); render(); }) : null,
      h('button', { type: 'button', class: 'btn sm', onclick: () => edit(null) }, icon('plus'), 'Add')));
    if (!rows.length) { el.append(h('div', { class: 'empty' }, 'No entries')); return; }
    el.append(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, f.columns.map((c) => h('th', null, c.label)), h('th'))),
      h('tbody', null, rows.map((r, i) => h('tr', { class: r.enabled === false ? 'disabled' : '' },
        f.columns.map((c) => h('td', null, c.render ? c.render(r) : fmtCell(getPath(r, c.k)))),
        h('td', { class: 'actions' }, f.rowActions ? f.rowActions(r) : null,
          h('button', { type: 'button', class: 'btn sm ghost', onclick: () => edit(i) }, icon('edit')),
          h('button', { type: 'button', class: 'btn sm ghost', onclick: () => { rows.splice(i, 1); render(); } }, icon('trash')))))))));
  };
  const edit = (i) => {
    const obj = i === null ? JSON.parse(JSON.stringify(f.template || {})) : JSON.parse(JSON.stringify(rows[i]));
    const form = buildForm(f.fields, obj);
    const m = modal({ title: (i === null ? 'Add ' : 'Edit ') + (f.itemLabel || 'entry'), body: form.el,
      foot: [h('button', { type: 'button', class: 'btn', onclick: () => m.close() }, 'Cancel'),
        h('button', { type: 'button', class: 'btn primary', onclick: () => { const v = form.value(); if (i === null) rows.push(v); else rows[i] = v; m.close(); render(); } }, 'OK')] });
    m.el.style.width = 'min(720px, 94vw)';
  };
  render();
  el.getValue = () => rows;
  return el;
}

function fmtCell(v) {
  if (Array.isArray(v)) return chips(v);
  if (v === true) return badge('yes', 'ok');
  if (v === false) return h('span', { class: 'muted' }, 'no');
  if (v === '' || v === null || v === undefined) return h('span', { class: 'muted' }, '–');
  return String(v);
}

// buildForm renders a schema into inputs. value() returns the edited object.
export function buildForm(fields, obj, opts = {}) {
  const data = JSON.parse(JSON.stringify(obj || {}));
  const wrappers = [];
  const inputs = {};
  const groups = new Map();
  const root = h('div');
  const top = h('div', { class: 'errhost' });
  root.appendChild(top);
  for (const f of fields) {
    const g = f.group || '';
    if (!groups.has(g)) {
      const grid = h('div', { class: 'form-grid' });
      const container = g ? h('fieldset', null, h('legend', null, g), grid) : h('div', { class: 'mt' }, grid);
      groups.set(g, { grid, container });
      root.appendChild(container);
    }
    const v = getPath(data, f.k);
    let input;
    const disabled = (f.keyField && opts.editing) || f.readonly;
    switch (f.type) {
      case 'number': input = h('input', { type: 'number', value: v ?? '', min: f.min, max: f.max, step: f.step || 'any', placeholder: f.placeholder, disabled }); break;
      case 'toggle': input = toggleInput(v, f.toggleLabel); break;
      case 'select': {
        const opts2 = typeof f.options === 'function' ? f.options(data) : f.options;
        input = h('select', { disabled }, opts2.map((o) => { const [val, lab] = Array.isArray(o) ? o : [o, o]; return h('option', { value: val, selected: String(val) === String(v ?? '') }, lab); }));
        break;
      }
      case 'tags': input = tagsInput(v, f); break;
      case 'checks': input = checksInput(v, typeof f.options === 'function' ? f.options(data) : f.options, f.emptyText); break;
      case 'textarea': input = h('textarea', { placeholder: f.placeholder, rows: f.rows || 5 }, v ?? ''); break;
      case 'date': input = h('input', { type: 'date', value: v ?? '', disabled }); break;
      case 'password': input = h('input', { type: 'password', value: v ?? '', autocomplete: 'new-password', placeholder: f.placeholder }); break;
      case 'subtable': input = subtableInput(v, f); break;
      case 'custom': input = f.render(data, (nv) => setPath(data, f.k, nv)); break;
      default: input = h('input', { type: 'text', value: v ?? '', placeholder: f.placeholder, disabled, spellcheck: 'false' });
    }
    if (f.type === 'password') {
      const pw = input;
      const eye = h('button', { type: 'button', class: 'btn sm ghost', title: 'Show', onclick: () => { pw.type = pw.type === 'password' ? 'text' : 'password'; } }, icon('eye'));
      input = h('div', { style: { display: 'flex', gap: '6px', flex: '1', minWidth: '0' } }, pw, eye);
      input.getValue = () => pw.value;
      input.setVal = (x) => { pw.value = x; };
    }
    if (f.button) {
      const inner = input;
      input = h('div', { style: { display: 'flex', gap: '6px' } }, inner, h('button', { type: 'button', class: 'btn sm', onclick: () => f.button.onclick(api2) }, f.button.label));
      input.getValue = inner.getValue ? () => inner.getValue() : () => inner.value;
      input.setVal = inner.setVal || ((x) => { inner.value = x; });
    }
    inputs[f.k] = input;
    const err = h('div', { class: 'field-err' });
    const wrap = h('label', { class: 'field' + (f.full || ['tags', 'textarea', 'subtable', 'checks'].includes(f.type) && f.full !== false ? ' full' : '') },
      f.type === 'subtable' ? null : h('span', { class: 'field-label' }, f.label, f.required ? h('span', { style: { color: 'var(--accent)' } }, '*') : null),
      input, f.help ? h('span', { class: 'field-help' }, f.help) : null, err);
    if (f.type === 'subtable' || f.type === 'checks' || f.type === 'tags' || f.type === 'toggle') wrap.addEventListener('click', (e) => { if (e.target.tagName === 'LABEL' && e.currentTarget === e.target) e.preventDefault(); });
    wrappers.push({ f, wrap, err, group: g });
    groups.get(g).grid.appendChild(wrap);
  }
  const read = (f) => {
    const el = inputs[f.k];
    if (f.type === 'custom') return getPath(data, f.k);
    if (el.getValue) return el.getValue();
    if (f.type === 'number') return el.value === '' ? 0 : Number(el.value);
    return el.value;
  };
  const value = () => {
    const out = JSON.parse(JSON.stringify(data));
    for (const f of fields) if (!f.virtual) setPath(out, f.k, read(f));
    return out;
  };
  const refresh = () => {
    const cur = value();
    for (const w of wrappers) w.wrap.style.display = w.f.show && !w.f.show(cur) ? 'none' : '';
    for (const [, g] of groups) g.container.style.display = [...g.grid.children].every((c) => c.style.display === 'none') ? 'none' : '';
  };
  root.addEventListener('change', refresh);
  root.addEventListener('input', (e) => { if (e.target.tagName === 'SELECT') refresh(); });
  refresh();
  const api2 = {
    el: root, value, refresh,
    set(k, v) { const el = inputs[k]; const f = fields.find((x) => x.k === k); if (el.setVal) el.setVal(v); else if (f.type === 'toggle') el.querySelector('input').checked = !!v; else el.value = v; setPath(data, k, v); refresh(); },
    setErrors(err) {
      clear(top);
      wrappers.forEach((w) => { w.err.textContent = ''; });
      const det = err?.details || [];
      const unmatched = [];
      for (const d of det) {
        const p = d.path.replace(/^.*\]\./, '').replace(/^[a-z_.]+\[\d+\]$/, '');
        const w = wrappers.find((x) => x.f.k === p || p.endsWith('.' + x.f.k) || x.f.k.endsWith('.' + p));
        if (w) w.err.textContent = d.message; else unmatched.push(d);
      }
      if (!det.length || unmatched.length) top.appendChild(errBox({ message: err.message, details: unmatched }));
      root.closest('.drawer-body')?.scrollTo({ top: 0, behavior: 'smooth' });
    },
  };
  return api2;
}

// ---------------------------------------------------------------- tables

export function table({ columns, rows, onRow, empty = 'Nothing here yet', rowClass, actions, draggable, onDrop, key }) {
  let sortK = null; let asc = true;
  const tbody = h('tbody');
  const thead = h('thead', null, h('tr', null, draggable ? h('th') : null, columns.map((c) => {
    const th = h('th', { class: (c.num ? 'num ' : '') + (c.sort !== false ? 'sortable' : '') }, c.label);
    if (c.sort !== false) th.addEventListener('click', () => { asc = sortK === c ? !asc : true; sortK = c; draw(); });
    return th;
  }), actions ? h('th') : null));
  let dragFrom = null;
  const draw = () => {
    clear(tbody);
    let list = [...rows];
    if (sortK) {
      const get = sortK.sortValue || sortK.get || ((r) => getPath(r, sortK.k));
      list.sort((a, b) => { const x = get(a); const y = get(b); return (x > y ? 1 : x < y ? -1 : 0) * (asc ? 1 : -1); });
    }
    if (!list.length) { tbody.appendChild(h('tr', null, h('td', { colspan: columns.length + 2, class: 'empty' }, empty))); return; }
    for (const r of list) {
      const tr = h('tr', { class: [(onRow ? 'clickable' : ''), rowClass ? rowClass(r) : ''].join(' ') },
        draggable ? h('td', { class: 'grip', title: 'Drag to reorder' }, icon('grip')) : null,
        columns.map((c) => h('td', { class: c.num ? 'num' : '' }, c.render ? c.render(r) : fmtCell(c.get ? c.get(r) : getPath(r, c.k)))),
        actions ? h('td', { class: 'actions', onclick: (e) => e.stopPropagation() }, actions(r)) : null);
      if (onRow) tr.addEventListener('click', () => onRow(r));
      if (draggable && !sortK) {
        tr.draggable = true;
        tr.addEventListener('dragstart', (e) => { dragFrom = r; e.dataTransfer.effectAllowed = 'move'; });
        tr.addEventListener('dragover', (e) => { e.preventDefault(); tr.classList.add('drag-over'); });
        tr.addEventListener('dragleave', () => tr.classList.remove('drag-over'));
        tr.addEventListener('drop', (e) => { e.preventDefault(); tr.classList.remove('drag-over'); if (dragFrom && dragFrom !== r) onDrop(dragFrom, r); });
      }
      tbody.appendChild(tr);
    }
  };
  draw();
  const el = h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' }, thead, tbody));
  el.update = (nr) => { rows = nr; draw(); };
  return el;
}

// ---------------------------------------------------------------- CRUD

export async function crudPage(page, cfg) {
  const { title, sub, section, key = 'name' } = cfg;
  page.appendChild(pageHead(title, sub, ...(cfg.headActions ? cfg.headActions() : []),
    can('write') ? h('button', { class: 'btn primary', onclick: () => openEditor(null) }, icon('plus'), cfg.newLabel || 'Create new') : null));
  const body = h('div', { class: 'card' });
  page.appendChild(body);
  if (cfg.below) page.appendChild(cfg.below);
  let rows = [];
  let tbl;
  const search = h('input', { class: 'search', placeholder: 'Search…', 'aria-label': 'Search' });
  const count = h('span', { class: 'muted' });
  const filtered = () => {
    const q = search.value.toLowerCase();
    return q ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q)) : rows;
  };
  search.addEventListener('input', () => { tbl.update(filtered()); count.textContent = `${filtered().length} / ${rows.length}`; });
  async function reload() {
    rows = (await GET('/config/' + section)) || [];
    if (cfg.afterLoad) await cfg.afterLoad(rows);
    tbl.update(filtered());
    count.textContent = `${rows.length} entr${rows.length === 1 ? 'y' : 'ies'}`;
  }
  tbl = table({ columns: cfg.columns, rows: [], onRow: (r) => openEditor(r), rowClass: (r) => (r.enabled === false ? 'disabled' : ''),
    draggable: cfg.reorder && can('write'), empty: cfg.empty,
    onDrop: async (from, to) => { try { await POST(`/config/${section}/${encodeURIComponent(from[key])}/move`, { before: String(to[key]) }); await reload(); window.dispatchEvent(new Event('fr0ntier:changed')); } catch (e) { errToast(e); } },
    actions: (r) => [cfg.rowActions ? cfg.rowActions(r, reload) : null,
      can('write') && cfg.clone !== false ? h('button', { class: 'btn sm ghost', title: 'Clone', onclick: () => { const c = JSON.parse(JSON.stringify(r)); if (cfg.cloneKey) cfg.cloneKey(c); else if (key === 'id') delete c.id; else c[key] = c[key] + '-copy'; openEditor(c, true); } }, icon('plus')) : null,
      can('write') ? h('button', { class: 'btn sm ghost', title: 'Delete', onclick: async () => {
        if (!(await confirmDialog('Delete ' + (cfg.itemLabel || 'entry'), `Delete "${r[cfg.labelKey || key]}" from the candidate configuration?`, 'Delete', true))) return;
        try { await DEL(`/config/${section}/${encodeURIComponent(r[key])}`); toast('Deleted (pending commit)'); await reload(); window.dispatchEvent(new Event('fr0ntier:changed')); } catch (e) { errToast(e); }
      } }, icon('trash')) : null] });
  body.append(h('div', { class: 'toolbar' }, search, count, h('div', { class: 'grow' }), cfg.toolbar ? cfg.toolbar(reload) : null,
    h('button', { class: 'btn sm ghost', title: 'Refresh', onclick: reload }, icon('refresh'))), tbl);

  async function openEditor(row, isClone) {
    const creating = !row || isClone;
    await refreshOptions();
    let obj = row;
    if (!row) obj = { ...(await GET('/meta/template?path=' + section)), ...(cfg.defaults ? cfg.defaults(rows) : {}) };
    const fields = typeof cfg.fields === 'function' ? cfg.fields(obj, creating) : cfg.fields;
    const form = buildForm(fields, obj, { editing: !creating });
    const save = h('button', { class: 'btn primary', disabled: !can('write') }, creating ? 'Create' : 'Save');
    const d = drawer({ title: creating ? (cfg.newLabel || 'New entry') : `${cfg.itemLabel || 'Edit'}: ${row[cfg.labelKey || key]}`, sub: creating ? 'Changes are staged in the candidate configuration until you commit.' : section,
      body: [form.el, cfg.editorExtra && !creating ? cfg.editorExtra(row, form) : null], wide: cfg.wide,
      foot: [h('button', { class: 'btn', onclick: () => d.close() }, 'Cancel'), save] });
    save.addEventListener('click', async () => {
      let v = form.value();
      if (cfg.beforeSave) v = cfg.beforeSave(v, creating) || v;
      save.disabled = true;
      try {
        if (creating) await POST('/config/' + section, v);
        else await PUT(`/config/${section}/${encodeURIComponent(row[key])}`, v);
        d.close(); toast(creating ? 'Created (pending commit)' : 'Saved (pending commit)');
        await reload(); window.dispatchEvent(new Event('fr0ntier:changed'));
      } catch (e) { form.setErrors(e); } finally { save.disabled = false; }
    });
  }
  await reload();
  return { reload, open: openEditor };
}

// objectPage edits a singleton section (system, dns, firewall...).
export async function objectForm(host, { section, fields, title, onSaved }) {
  clear(host);
  host.appendChild(loading());
  const obj = await GET('/config/' + section);
  await refreshOptions();
  const form = buildForm(fields, obj);
  const save = h('button', { class: 'btn primary', disabled: !can('write') }, 'Save');
  const reset = h('button', { class: 'btn', onclick: () => objectForm(host, { section, fields, title, onSaved }) }, 'Revert');
  save.addEventListener('click', async () => {
    save.disabled = true;
    try { await PUT('/config/' + section, form.value()); toast('Saved to candidate (pending commit)'); window.dispatchEvent(new Event('fr0ntier:changed')); onSaved && onSaved(); }
    catch (e) { form.setErrors(e); } finally { save.disabled = false; }
  });
  clear(host);
  host.appendChild(h('div', { class: 'card' }, title ? h('div', { class: 'card-head' }, h('h3', null, title)) : null, h('div', { class: 'card-body' }, form.el, h('div', { class: 'btn-row mt' }, save, reset))));
  return form;
}

export const yesNo = (v) => (v ? badge('enabled', 'ok') : badge('disabled', 'muted'));
export const actionBadge = (a) => badge(a.toUpperCase(), a === 'accept' ? 'ok' : a === 'reject' ? 'warn' : 'crit');
export { fmtCell };
