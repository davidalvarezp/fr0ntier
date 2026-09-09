// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
// Minimal VT100/xterm emulator for the Vixia web terminal (CLI + system shell).
// Supports SGR colours (16/256/truecolor), cursor movement, erase, scrolling
// regions, alternate screen and application cursor keys - enough for the CLI,
// top, less and nano.
import { h, pageHead, icon, state } from './core.js';

const BASE = ['#1b1f1c', '#e5534b', '#3fc23f', '#d8a32a', '#4d8fe6', '#c372d8', '#2fb8b8', '#cdd6d0',
  '#55605a', '#ff6b61', '#00dd00', '#f2c94c', '#6fa8ff', '#e08ff0', '#55e0e0', '#ffffff'];
function color256(n) {
  if (n < 16) return BASE[n];
  if (n < 232) { n -= 16; const c = [0, 95, 135, 175, 215, 255]; return `rgb(${c[Math.floor(n / 36)]},${c[Math.floor(n / 6) % 6]},${c[n % 6]})`; }
  const g = 8 + (n - 232) * 10; return `rgb(${g},${g},${g})`;
}
const blank = (a) => ({ c: ' ', a });
