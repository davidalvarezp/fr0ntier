// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
// Minimal VT100/xterm emulator for the fr0ntier web terminal (CLI + system shell).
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
const DEF = { fg: null, bg: null, b: false, u: false, i: false, d: false };

export class Terminal {
  constructor(el) {
    this.el = el;
    this.cols = 80; this.rows = 24;
    this.attr = { ...DEF };
    this.scroll = [];
    this.alt = null;
    this.appCursor = false;
    this.cursorVisible = true;
    this.state = 0; this.buf = '';
    this.kb = h('textarea', { class: 'kb', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'terminal input' });
    this.view = h('div', { class: 'term', tabindex: '-1' });
    el.append(this.view, this.kb);
    this.reset();
    this.onData = () => {};
    this.view.addEventListener('mousedown', () => setTimeout(() => { if (!window.getSelection().toString()) this.kb.focus(); }, 0));
    this.kb.addEventListener('keydown', (e) => this.key(e));
    this.kb.addEventListener('input', () => { if (this.kb.value) { this.onData(this.kb.value); this.kb.value = ''; } });
    this.kb.addEventListener('paste', (e) => { e.preventDefault(); this.onData(e.clipboardData.getData('text').replace(/\r?\n/g, '\r')); });
    this.kb.addEventListener('focus', () => this.view.classList.add('focus'));
    this.pending = false;
  }
  reset() {
    this.lines = Array.from({ length: this.rows }, () => this.newLine());
    this.x = 0; this.y = 0; this.top = 0; this.bot = this.rows - 1; this.wrap = false; this.saved = { x: 0, y: 0, attr: { ...DEF } };
  }
  newLine() { return Array.from({ length: this.cols }, () => blank(this.attr ? { ...this.attr, u: false } : DEF)); }
  focus() { this.kb.focus(); }
  measure() {
    const probe = h('span', { style: { visibility: 'hidden', position: 'absolute' } }, 'MMMMMMMMMM');
    this.view.appendChild(probe);
    const cw = probe.getBoundingClientRect().width / 10;
    const ch = probe.getBoundingClientRect().height || 17;
    probe.remove();
    const cols = Math.max(20, Math.floor((this.view.clientWidth - 4) / cw));
    const rows = Math.max(5, Math.floor(this.view.clientHeight / (ch * 1.0)) - 0);
    return [cols, rows];
  }
  resize(cols, rows) {
    if (cols === this.cols && rows === this.rows) return;
    const fit = (l) => { while (l.length < cols) l.push(blank(DEF)); l.length = cols; return l; };
    this.lines.forEach(fit);
    while (this.lines.length < rows) this.lines.push(Array.from({ length: cols }, () => blank(DEF)));
    while (this.lines.length > rows) { const l = this.lines.shift(); if (!this.alt) this.scroll.push(l); this.y = Math.max(0, this.y - 1); }
    this.cols = cols; this.rows = rows; this.top = 0; this.bot = rows - 1;
    this.x = Math.min(this.x, cols - 1); this.y = Math.min(this.y, rows - 1);
    this.schedule();
  }
  scrollUp(n = 1) {
    for (let i = 0; i < n; i++) {
      const l = this.lines.splice(this.top, 1)[0];
      if (!this.alt && this.top === 0) { this.scroll.push(l); if (this.scroll.length > 3000) this.scroll.shift(); }
      this.lines.splice(this.bot, 0, Array.from({ length: this.cols }, () => blank({ ...this.attr })));
    }
  }
  scrollDown(n = 1) {
    for (let i = 0; i < n; i++) { this.lines.splice(this.bot, 1); this.lines.splice(this.top, 0, Array.from({ length: this.cols }, () => blank({ ...this.attr }))); }
  }
  lf() { if (this.y === this.bot) this.scrollUp(); else if (this.y < this.rows - 1) this.y++; }
  put(c) {
    if (this.wrap) { this.x = 0; this.lf(); this.wrap = false; }
    this.lines[this.y][this.x] = { c, a: { ...this.attr } };
    if (this.x === this.cols - 1) this.wrap = true; else this.x++;
  }
  write(s) {
    for (const ch of s) {
      const code = ch.codePointAt(0);
      switch (this.state) {
        case 0:
          if (code === 27) { this.state = 1; this.buf = ''; }
          else if (ch === '\r') { this.x = 0; this.wrap = false; }
          else if (ch === '\n' || code === 11 || code === 12) { this.lf(); this.wrap = false; }
          else if (code === 8) { if (this.x > 0) this.x--; this.wrap = false; }
          else if (ch === '\t') { this.x = Math.min(this.cols - 1, (Math.floor(this.x / 8) + 1) * 8); }
          else if (code === 7 || code < 32) { /* bell / ignore */ }
          else this.put(ch);
          break;
        case 1: // ESC
          if (ch === '[') { this.state = 2; this.buf = ''; }
          else if (ch === ']') { this.state = 3; this.buf = ''; }
          else if (ch === '(' || ch === ')') { this.state = 4; }
          else {
            if (ch === '7') this.saved = { x: this.x, y: this.y, attr: { ...this.attr } };
            else if (ch === '8') { this.x = this.saved.x; this.y = this.saved.y; this.attr = { ...this.saved.attr }; }
            else if (ch === 'M') { if (this.y === this.top) this.scrollDown(); else if (this.y > 0) this.y--; }
            else if (ch === 'D') this.lf();
            else if (ch === 'E') { this.x = 0; this.lf(); }
            else if (ch === 'c') { this.attr = { ...DEF }; this.reset(); }
            this.state = 0;
          }
          break;
        case 2: // CSI
          if (code >= 0x40 && code <= 0x7e) { this.csi(this.buf, ch); this.state = 0; }
          else this.buf += ch;
          break;
        case 3: // OSC until BEL or ST
          if (code === 7) this.state = 0;
          else if (code === 27) this.state = 5;
          else this.buf += ch;
          break;
        case 4: this.state = 0; break;
        case 5: this.state = 0; break;
      }
    }
    this.schedule();
  }
  csi(p, f) {
    const priv = p.startsWith('?');
    const args = (priv ? p.slice(1) : p).split(';').map((x) => (x === '' ? NaN : parseInt(x, 10)));
    const n = (i, d = 1) => (isNaN(args[i]) || args[i] === 0 ? d : args[i]);
    const clamp = () => { this.x = Math.max(0, Math.min(this.cols - 1, this.x)); this.y = Math.max(0, Math.min(this.rows - 1, this.y)); this.wrap = false; };
    const eraseLine = (y, a, b) => { for (let i = a; i < b; i++) this.lines[y][i] = blank({ ...this.attr }); };
    switch (f) {
      case 'A': this.y = Math.max(this.top, this.y - n(0)); clamp(); break;
      case 'B': this.y = Math.min(this.bot, this.y + n(0)); clamp(); break;
      case 'C': this.x += n(0); clamp(); break;
      case 'D': this.x -= n(0); clamp(); break;
      case 'E': this.x = 0; this.y += n(0); clamp(); break;
      case 'F': this.x = 0; this.y -= n(0); clamp(); break;
      case 'G': case '`': this.x = n(0) - 1; clamp(); break;
      case 'd': this.y = n(0) - 1; clamp(); break;
      case 'H': case 'f': this.y = n(0) - 1; this.x = n(1) - 1; clamp(); break;
      case 'J': {
        const m = isNaN(args[0]) ? 0 : args[0];
        if (m === 0) { eraseLine(this.y, this.x, this.cols); for (let y = this.y + 1; y < this.rows; y++) eraseLine(y, 0, this.cols); }
        else if (m === 1) { eraseLine(this.y, 0, this.x + 1); for (let y = 0; y < this.y; y++) eraseLine(y, 0, this.cols); }
        else { for (let y = 0; y < this.rows; y++) eraseLine(y, 0, this.cols); if (m === 3) this.scroll = []; }
        break;
      }
      case 'K': {
        const m = isNaN(args[0]) ? 0 : args[0];
        if (m === 0) eraseLine(this.y, this.x, this.cols); else if (m === 1) eraseLine(this.y, 0, this.x + 1); else eraseLine(this.y, 0, this.cols);
        break;
      }
      case 'X': eraseLine(this.y, this.x, Math.min(this.cols, this.x + n(0))); break;
      case 'P': { const l = this.lines[this.y]; l.splice(this.x, n(0)); while (l.length < this.cols) l.push(blank({ ...this.attr })); break; }
      case '@': { const l = this.lines[this.y]; for (let i = 0; i < n(0); i++) l.splice(this.x, 0, blank({ ...this.attr })); l.length = this.cols; break; }
      case 'L': if (this.y >= this.top && this.y <= this.bot) { const t = this.top; this.top = this.y; this.scrollDown(n(0)); this.top = t; } break;
      case 'M': if (this.y >= this.top && this.y <= this.bot) { const t = this.top; this.top = this.y; for (let i = 0; i < n(0); i++) { this.lines.splice(this.top, 1); this.lines.splice(this.bot, 0, Array.from({ length: this.cols }, () => blank({ ...this.attr }))); } this.top = t; } break;
      case 'S': this.scrollUp(n(0)); break;
      case 'T': this.scrollDown(n(0)); break;
      case 'r': this.top = n(0) - 1; this.bot = (isNaN(args[1]) ? this.rows : args[1]) - 1; if (this.bot >= this.rows) this.bot = this.rows - 1; this.x = 0; this.y = 0; break;
      case 's': this.saved = { x: this.x, y: this.y, attr: { ...this.attr } }; break;
      case 'u': this.x = this.saved.x; this.y = this.saved.y; break;
      case 'm': this.sgr(args); break;
      case 'h': case 'l': {
        const on = f === 'h';
        if (priv) for (const a of args) {
          if (a === 1) this.appCursor = on;
          else if (a === 25) this.cursorVisible = on;
          else if (a === 1049 || a === 47 || a === 1047) {
            if (on && !this.alt) { this.alt = { lines: this.lines, x: this.x, y: this.y }; this.lines = Array.from({ length: this.rows }, () => Array.from({ length: this.cols }, () => blank(DEF))); this.x = 0; this.y = 0; }
            else if (!on && this.alt) { this.lines = this.alt.lines; this.x = this.alt.x; this.y = this.alt.y; this.alt = null; this.top = 0; this.bot = this.rows - 1; }
          }
        }
        break;
      }
      case 'n': if (args[0] === 6) this.onData(`\x1b[${this.y + 1};${this.x + 1}R`); break;
      case 'c': if (!priv) this.onData('\x1b[?1;2c'); break;
    }
  }
  sgr(a) {
    if (!a.length || isNaN(a[0])) a = [0];
    for (let i = 0; i < a.length; i++) {
      const v = a[i];
      if (v === 0 || isNaN(v)) this.attr = { ...DEF };
      else if (v === 1) this.attr.b = true;
      else if (v === 2) this.attr.d = true;
      else if (v === 4) this.attr.u = true;
      else if (v === 7) this.attr.i = true;
      else if (v === 22) { this.attr.b = false; this.attr.d = false; }
      else if (v === 24) this.attr.u = false;
      else if (v === 27) this.attr.i = false;
      else if (v >= 30 && v <= 37) this.attr.fg = BASE[v - 30];
      else if (v === 39) this.attr.fg = null;
      else if (v >= 40 && v <= 47) this.attr.bg = BASE[v - 40];
      else if (v === 49) this.attr.bg = null;
      else if (v >= 90 && v <= 97) this.attr.fg = BASE[v - 82];
      else if (v >= 100 && v <= 107) this.attr.bg = BASE[v - 92];
      else if (v === 38 || v === 48) {
        let c = null;
        if (a[i + 1] === 5) { c = color256(a[i + 2]); i += 2; }
        else if (a[i + 1] === 2) { c = `rgb(${a[i + 2]},${a[i + 3]},${a[i + 4]})`; i += 4; }
        if (v === 38) this.attr.fg = c; else this.attr.bg = c;
      }
    }
  }
  schedule() { if (this.pending) return; this.pending = true; requestAnimationFrame(() => { this.pending = false; this.render(); }); }
  rowEl(line, cy) {
    const row = h('div', { class: 'row' });
    let run = null; let key = '';
    const flush = () => { if (run) row.appendChild(run); run = null; };
    line.forEach((cell, x) => {
      const a = cell.a || DEF;
      const cur = cy === x;
      let fg = a.fg, bg = a.bg;
      if (a.i) { const t = fg || '#d7dfd9'; fg = bg || '#070908'; bg = t; }
      const k = `${fg}|${bg}|${a.b}|${a.u}|${a.d}|${cur}`;
      if (k !== key || !run) {
        flush(); key = k;
        run = h('span', cur ? { class: 'cur' } : null);
        if (!cur) { if (fg) run.style.color = fg; if (bg) run.style.background = bg; }
        if (a.b) run.style.fontWeight = '700';
        if (a.u) run.style.textDecoration = 'underline';
        if (a.d) run.style.opacity = '.7';
      }
      run.textContent += cell.c;
    });
    flush();
    return row;
  }
  render() {
    const atBottom = this.view.scrollTop + this.view.clientHeight >= this.view.scrollHeight - 30;
    const frag = document.createDocumentFragment();
    if (!this.alt) this.scroll.forEach((l) => frag.appendChild(this.rowEl(l, -1)));
    this.lines.forEach((l, y) => frag.appendChild(this.rowEl(l, this.cursorVisible && y === this.y ? this.x : -1)));
    this.view.replaceChildren(frag);
    if (atBottom || this.alt) this.view.scrollTop = this.view.scrollHeight;
  }
  key(e) {
    const app = this.appCursor;
    const map = { ArrowUp: app ? '\x1bOA' : '\x1b[A', ArrowDown: app ? '\x1bOB' : '\x1b[B', ArrowRight: app ? '\x1bOC' : '\x1b[C', ArrowLeft: app ? '\x1bOD' : '\x1b[D',
      Home: '\x1b[H', End: '\x1b[F', Delete: '\x1b[3~', PageUp: '\x1b[5~', PageDown: '\x1b[6~', Insert: '\x1b[2~',
      Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b', F1: '\x1bOP', F2: '\x1bOQ', F3: '\x1bOR', F4: '\x1bOS', F5: '\x1b[15~', F10: '\x1b[21~' };
    if (e.ctrlKey && !e.altKey && e.key.length === 1) {
      const k = e.key.toLowerCase();
      if (k === 'c' && window.getSelection().toString()) return; // allow copy
      if (k === 'v') return; // paste handled by event
      const code = k.charCodeAt(0);
      if (code >= 97 && code <= 122) { e.preventDefault(); this.onData(String.fromCharCode(code - 96)); return; }
      if (k === '[') { e.preventDefault(); this.onData('\x1b'); return; }
    }
    if (map[e.key]) { e.preventDefault(); this.onData(map[e.key]); return; }
    if (e.altKey && e.key.length === 1) { e.preventDefault(); this.onData('\x1b' + e.key); }
  }
}

// ---------------------------------------------------------------- page

export async function terminalPage(page) {
  const status = h('span', { class: 'term-status' }, 'connecting…');
  const wrap = h('div', { class: 'term-wrap' }, status);
  const reconnect = h('button', { class: 'btn', onclick: () => connect() }, icon('refresh'), 'Reconnect');
  const shellBtn = state.me?.role === 'superadmin' ? h('button', { class: 'btn', onclick: () => { send('execute shell\r'); term.focus(); } }, icon('terminal'), 'System shell') : null;
  page.append(pageHead('CLI Console', 'Appliance-style command line - TAB completes, ? shows help, Ctrl-C interrupts', shellBtn,
    h('button', { class: 'btn', onclick: () => { send('help\r'); term.focus(); } }, 'Help'), reconnect), wrap);
  const term = new Terminal(wrap);
  let ws = null;
  const send = (d) => { if (ws && ws.readyState === 1) ws.send(JSON.stringify({ t: 'in', d })); };
  term.onData = send;
  const fit = () => {
    const [c, r] = term.measure();
    term.resize(c, r);
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ t: 'resize', c, r }));
  };
  function connect() {
    if (ws) try { ws.close(); } catch (e) { /* noop */ }
    const [c, r] = term.measure();
    term.resize(c, r);
    ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/terminal?cols=${c}&rows=${r}`);
    ws.onopen = () => { status.textContent = 'connected'; term.focus(); };
    ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.t === 'out') term.write(m.d); else if (m.t === 'exit') { term.write('\r\n\x1b[33m[session closed]\x1b[0m\r\n'); status.textContent = 'closed'; } };
    ws.onclose = () => { status.textContent = 'disconnected'; };
  }
  const ro = new ResizeObserver(() => fit());
  ro.observe(wrap);
  connect();
  return () => { ro.disconnect(); if (ws) ws.close(); };
}
