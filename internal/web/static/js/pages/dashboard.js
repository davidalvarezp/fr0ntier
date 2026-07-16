// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
import { h, clear, GET, every, card, badge, fmtBits, fmtBytes, fmtDur, fmtNum, fmtTime, navigate, pageHead, seg, icon } from '../core.js';
import { gauge, metricChart, barList } from '../charts.js';

function portSVG() {
  return '<svg viewBox="0 0 40 32" aria-hidden="true"><rect x="1" y="1" width="38" height="30" rx="3" fill="var(--panel-3)" stroke="var(--border-2)"/>' +
    '<path class="jack" d="M8 9h24v13h-5v4H13v-4H8z"/><rect x="11" y="11" width="2" height="4" fill="var(--panel)"/><rect x="15" y="11" width="2" height="4" fill="var(--panel)"/>' +
    '<rect x="19" y="11" width="2" height="4" fill="var(--panel)"/><rect x="23" y="11" width="2" height="4" fill="var(--panel)"/><rect x="27" y="11" width="2" height="4" fill="var(--panel)"/></svg>';
}
