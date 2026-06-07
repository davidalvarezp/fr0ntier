// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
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

function checksInput(v, options) {
  const sel = new Set(v || []);
  const el = h('div', { class: 'checks' }, options.map((o) => {
    const [val, lab] = Array.isArray(o) ? o : [o, o];
    const inp = h('input', { type: 'checkbox', checked: sel.has(val), value: val });
    return h('label', null, inp, lab);
  }));
  el.getValue = () => [...el.querySelectorAll('input:checked')].map((i) => i.value);
  return el;
}
