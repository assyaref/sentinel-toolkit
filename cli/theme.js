'use strict';
/* SENTINEL CLI — zero-dependency terminal theme (FBI/CIA command-center). */

const useColor = process.stdout.isTTY && process.env.NO_COLOR === undefined;
const E = (...c) => useColor ? `\x1b[${c.join(';')}m` : '';

const c = {
  reset: E(0), bold: E(1), dim: E(2), italic: E(3), underline: E(4), blink: E(5), rev: E(7),
  // 256-color palette matching the GUI
  cyan: E(38, 5, 45), cyanDim: E(38, 5, 31),
  green: E(38, 5, 48), amber: E(38, 5, 214), red: E(38, 5, 203),
  purple: E(38, 5, 141), ink: E(38, 5, 252), dimInk: E(38, 5, 245), mute: E(38, 5, 240),
  bgDark: E(48, 5, 234), bgPanel: E(48, 5, 235),
};

const paint = (s, color) => color + s + c.reset;
const cyan = s => paint(s, c.cyan);
const green = s => paint(s, c.green);
const amber = s => paint(s, c.amber);
const red = s => paint(s, c.red);
const dim = s => paint(s, c.dimInk);
const mute = s => paint(s, c.mute);
const bold = s => c.bold + s + c.reset;

const sev = (level) => {
  const L = String(level).toUpperCase();
  const map = { CRITICAL: c.red, HIGH: c.red, MEDIUM: c.amber, LOW: c.cyan, INFO: c.dimInk, NONE: c.mute,
    PASS: c.green, FAIL: c.red, WARN: c.amber, LEAK: c.amber, OK: c.green, RISK: c.red };
  const col = map[L] || c.dimInk;
  return c.bold + col + ` ${L} ` + c.reset;
};

const term = () => process.stdout.columns || 80;
const BX = { tl: '╭', tr: '╮', bl: '╰', br: '╯', h: '─', v: '│', tj: '┬', bj: '┴', cross: '┼', lj: '├', rj: '┤' };

function rule(width = Math.min(term(), 78)) {
  return cyan('═'.repeat(width));
}

function stripAnsi(s) { return s.replace(/\x1b\[[0-9;]*m/g, ''); }
function padEndVisible(s, n) { const len = stripAnsi(s).length; return s + ' '.repeat(Math.max(0, n - len)); }

/** boxed panel with a title tab */
function panel(title, lines, width = Math.min(term(), 78)) {
  const inner = width - 2;
  const out = [];
  const tab = ` ${c.cyan}${c.bold}${title}${c.reset} `;
  const tabLen = stripAnsi(tab).length;
  out.push(c.cyanDim + BX.tl + BX.h + c.reset + tab + c.cyanDim + BX.h.repeat(Math.max(0, inner - tabLen - 1)) + BX.tr + c.reset);
  const flat = lines.flatMap(ln => String(ln).split('\n'));
  for (const ln of flat) {
    for (const wrapped of wrap(ln, inner - 2)) {
      out.push(c.cyanDim + BX.v + c.reset + ' ' + padEndVisible(wrapped, inner - 2) + ' ' + c.cyanDim + BX.v + c.reset);
    }
  }
  out.push(c.cyanDim + BX.bl + BX.h.repeat(inner) + BX.br + c.reset);
  return out.join('\n');
}

function hardChunk(word, width) {
  // break a long token into <=width visible chunks, preserving one wrapping color code
  const plain = stripAnsi(word);
  if (plain.length <= width) return [word];
  const m = word.match(/^(\x1b\[[0-9;]*m)([\s\S]*?)(\x1b\[0m)?$/);
  const pre = (m && useColor && m[1]) || '';
  const post = pre ? '\x1b[0m' : '';
  const chunks = [];
  for (let i = 0; i < plain.length; i += width) chunks.push(pre + plain.slice(i, i + width) + post);
  return chunks;
}

function wrap(line, width) {
  if (stripAnsi(line).length <= width) return [line];
  const words = line.split(' ');
  const rows = []; let cur = '';
  for (const w of words) {
    const pieces = hardChunk(w, width);
    for (let pi = 0; pi < pieces.length; pi++) {
      const piece = pieces[pi];
      if (stripAnsi(cur + ' ' + piece).length > width && cur) { rows.push(cur); cur = piece; }
      else cur = cur ? cur + ' ' + piece : piece;
      if (pi < pieces.length - 1) { rows.push(cur); cur = ''; }
    }
  }
  if (cur) rows.push(cur);
  return rows;
}

function kv(k, v, kw = 22) {
  return mute(String(k).padEnd(kw)) + ' ' + v;
}

const BANNER = [
  '',
  cyan('      ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     '),
  cyan('      ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     '),
  cyan('      ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     '),
  cyan('      ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     '),
  cyan('      ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗'),
  cyan('      ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝'),
  '',
  '            ' + dim('SEC-OPS TOOLKIT') + mute('  //  ') + green('CLASSIFIED') + mute('  //  ') + dim('CLIENT-SIDE'),
  '',
];

function banner() {
  return BANNER.join('\n');
}

function classifiedBar(text = 'AUTHORIZED PERSONNEL ONLY') {
  const w = Math.min(term(), 78);
  const label = ` ${text} `;
  const pad = Math.max(0, w - label.length);
  const l = Math.floor(pad / 2), r = pad - l;
  return c.bold + c.rev + c.cyan + ' '.repeat(l) + label + ' '.repeat(r) + c.reset;
}

module.exports = { c, useColor, cyan, green, amber, red, dim, mute, bold, sev, rule, panel, kv, banner, classifiedBar, stripAnsi, term };
