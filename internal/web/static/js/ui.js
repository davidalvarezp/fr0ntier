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
