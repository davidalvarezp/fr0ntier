// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
import { h, clear, GET, POST, PUT, card, badge, chips, fmtNum, pageHead, toast, errToast, can, every, icon, navigate, errBox, loading } from '../core.js';
import { crudPage, table, yesNo, actionBadge, buildForm } from '../ui.js';

let hits = {};
async function loadHits() {
  try {
    const m = await GET('/monitor/metrics?prefix=vixia_rule_');
    hits = {};
    for (const x of m) {
      const r = x.labels.rule;
      hits[r] = hits[r] || {};
      if (x.name === 'vixia_rule_packets_total') hits[r].packets = x.value;
      if (x.name === 'vixia_rule_bytes_total') hits[r].bytes = x.value;
      if (x.name === 'vixia_rule_packets_per_second') hits[r].pps = x.value;
    }
  } catch (e) { /* ignore */ }
}
