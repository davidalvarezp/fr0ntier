// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
// Lightweight canvas charts: time series with crosshair tooltip, gauges, bars.
// Palette validated for dark and light surfaces (adjacent CVD separation).
import { h, fmtUnit, GET } from './core.js';

const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
export const seriesColor = (i) => css(`--s${(i % 6) + 1}`);

function niceStep(range, ticks) {
  const raw = range / ticks;
  const mag = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  const n = raw / mag;
  return (n < 1.5 ? 1 : n < 3 ? 2 : n < 7 ? 5 : 10) * mag;
}
function binStep(range, ticks) { // for bits/bytes keep 1000-based steps readable
  return niceStep(range, ticks);
}

/**
 * lineChart(el, opts) - opts: { series: [{name, points:[[t,v|null]], color?}], unit, height, min, area, stacked:false }
 * Returns { update(series) }.
 */
