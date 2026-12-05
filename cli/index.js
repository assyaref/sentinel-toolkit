'use strict';
/* SENTINEL CLI — command router + interactive console. Cross-platform (Win/Linux/macOS). */
const readline = require('readline');
const fs = require('fs');
const dns = require('dns').promises;
const T = require('./theme.js');
const core = require('./core.js');

const VERSION = '1.0.0';
const P = s => process.stdout.write(s + '\n');

/* ============================ command implementations ============================ */

async function cmdRecon(host) {
  if (!host) return P(T.red('  usage: sentinel recon <hostname>'));
  try { host = new URL(/^[a-z]+:\/\//i.test(host) ? host : 'https://' + host).hostname; } catch {}
  P('\n' + T.panel('TARGET', [T.kv('Host', T.cyan(host))]));
  const types = [['A', 'resolve4'], ['AAAA', 'resolve6'], ['MX', 'resolveMx'], ['TXT', 'resolveTxt'], ['NS', 'resolveNs'], ['CNAME', 'resolveCname']];
  const lines = [];
  for (const [label, fn] of types) {
    try {
      let recs = await dns[fn](host);
      if (label === 'MX') recs = recs.map(r => `${r.priority} ${r.exchange}`);
      if (label === 'TXT') recs = recs.map(r => Array.isArray(r) ? r.join('') : r);
      if (recs && recs.length) recs.forEach(r => lines.push(T.sev(label) + ' ' + T.green(String(r))));
    } catch { /* NODATA / NXDOMAIN — skip */ }
  }
  P(T.panel('DNS RECORDS', lines.length ? lines : [T.mute('no public records resolved')]));
}

async function cmdHeaders(arg, flags) {
  let raw;
  if (flags.url) {
    try {
      P(T.mute('  fetching ' + flags.url + ' …'));
      const res = await fetch(flags.url, { redirect: 'manual' });
      raw = `HTTP ${res.status}\n` + [...res.headers].map(([k, v]) => `${k}: ${v}`).join('\n');
    } catch (e) { return P(T.red('  fetch failed: ' + e.message)); }
  } else if (arg === '-' || flags.stdin) {
    raw = fs.readFileSync(0, 'utf8');
  } else if (arg) {
    raw = fs.readFileSync(arg, 'utf8');
  } else {
    return P(T.red('  usage: sentinel headers <file|-> | --url <https://…>'));
  }
  const a = core.auditHeaders(raw);
  const col = a.pct >= 70 ? T.green : a.pct >= 40 ? T.amber : T.red;
  P('\n' + T.panel('SECURITY GRADE', [
    '  ' + T.bold(col(a.grade)) + T.mute('   ' + a.pct + ' / 100') + T.mute('   headers passed ' + a.passed + '/' + a.rows.length),
  ]));
  P(T.panel('HEADER-BY-HEADER', a.rows.map(r => T.sev(r.status) + ' ' + T.bold(r.name) + T.mute('  ' + r.msg))));
  if (a.leaks.length) P(T.panel('INFO DISCLOSURE', a.leaks.map(l => T.sev('LEAK') + ' ' + T.amber(l))));
  if (a.cookieRows.length) P(T.panel('COOKIE FLAGS', a.cookieRows.map(c =>
    T.bold((c.name || 'cookie').padEnd(16)) + ' ' + ['Secure', 'HttpOnly', 'SameSite'].map(f => (c[f] ? T.green('✔' + f) : T.red('✘' + f))).join('  '))));
}

function cmdEncode(dir, codec, text) {
  if (!codec || !core.codecs[codec]) return P(T.red('  codecs: ' + Object.keys(core.codecs).join(', ')));
  const fn = core.codecs[codec][dir];
  if (!fn) return P(T.red('  ' + codec + ' has no ' + dir));
  try { P('\n' + T.panel(codec.toUpperCase() + ' ' + dir.toUpperCase(), [T.green(fn(text || ''))])); }
  catch (e) { P(T.red('  error: ' + e.message)); }
}

function cmdHash(text) {
  if (text == null) return P(T.red('  usage: sentinel hash <text>'));
  const h = core.hashAll(text);
  P('\n' + T.panel('DIGESTS', Object.entries(h).map(([a, v]) => T.cyan(a.toUpperCase().padEnd(8)) + ' ' + T.green(v))));
}

function cmdJwt(token) {
  if (!token) return P(T.red('  usage: sentinel jwt <token>'));
  try {
    const i = core.jwtDecode(token);
    P('\n' + T.panel('HEADER', JSON.stringify(i.header, null, 2).split('\n').map(T.green)));
    P(T.panel('PAYLOAD', JSON.stringify(i.payload, null, 2).split('\n').map(T.green)));
    const temporal = Object.entries(i.times).map(([k, v]) => T.kv(k, v));
    if (i.expired != null) temporal.push(T.kv('status', i.expired ? T.red('EXPIRED') : T.green('ACTIVE')));
    if (temporal.length) P(T.panel('TEMPORAL', temporal));
    if (i.warnings.length) P(T.panel('WARNINGS', i.warnings.map(w => T.sev('WARN') + ' ' + T.amber(w))));
  } catch (e) { P(T.red('  ' + e.message)); }
}

function cmdPw(pw) {
  if (pw == null) return P(T.red('  usage: sentinel pw <password>'));
  const a = core.pwAnalyze(pw);
  const col = a.bits < 40 ? T.red : a.bits < 60 ? T.amber : T.green;
  P('\n' + T.panel('STRENGTH', [
    '  ' + T.bold(col(a.rating)) + T.mute('   ' + a.bits + ' bits   pool ' + a.pool + '   length ' + pw.length),
  ]));
  P(T.panel('TIME TO CRACK (avg)', a.scenarios.map(([l, t]) => T.kv(l, (/instant|< 1|seconds/.test(t) ? T.red(t) : /minutes|hours/.test(t) ? T.amber(t) : T.green(t))))));
  P(T.panel('CHECKS', a.checks.map(([s, m]) => T.sev(s) + ' ' + m)));
}

function cmdCvss(vector) {
  if (!vector) return P(T.red('  usage: sentinel cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"'));
  try {
    const r = core.cvss(vector);
    const col = r.base >= 7 ? T.red : r.base >= 4 ? T.amber : T.cyan;
    P('\n' + T.panel('CVSS v3.1', [
      '  ' + T.bold(col(r.base.toFixed(1))) + '  ' + T.sev(r.severity),
      T.kv('vector', T.cyan(r.vector)),
    ]));
  } catch (e) { P(T.red('  ' + e.message)); }
}

function cmdPayloads(cat) {
  const data = core.PAYLOADS;
  const cats = Object.keys(data);
  if (!cat) {
    P('\n' + T.panel('CATEGORIES', cats.map((c, i) => T.cyan(String(i + 1).padStart(2)) + '  ' + c + T.mute('  (' + data[c].length + ')'))));
    return P(T.mute('  tip: sentinel payloads "SQL Injection"'));
  }
  const key = cats.find(c => c.toLowerCase().includes(cat.toLowerCase()));
  if (!key) return P(T.red('  no category matching "' + cat + '"'));
  P(T.amber('\n  ⚠ AUTHORIZED TESTING ONLY — you are responsible for your scope.\n'));
  P(T.panel(key.toUpperCase(), data[key].map(([p, n]) => T.green(p) + '\n   ' + T.mute(n))));
}

/* ============================ interactive console ============================ */

function menu() {
  console.clear();
  P(T.banner());
  P(T.classifiedBar('AUTHORIZED PERSONNEL ONLY — ' + new Date().toISOString().slice(0, 19).replace('T', ' ') + 'Z'));
  P('');
  const items = [
    ['1', 'Recon', 'DNS resolution for a host'],
    ['2', 'Header Audit', 'grade headers from a URL or file'],
    ['3', 'Encode / Decode', 'base64 · url · hex · rot13 · binary'],
    ['4', 'Hash', 'md5 · sha1/256/384/512'],
    ['5', 'JWT Inspect', 'decode token & claims'],
    ['6', 'Password Lab', 'entropy & crack-time'],
    ['7', 'CVSS 3.1', 'score from vector string'],
    ['8', 'Payload Vault', 'reference payloads'],
    ['q', 'Quit', ''],
  ];
  P(T.panel('CONSOLE // SELECT MODULE', items.map(([k, t, d]) =>
    T.cyan(' [' + k + '] ') + T.bold(t.padEnd(16)) + T.mute(d))));
  P('');
}

function ask(rl, q) { return new Promise(res => rl.question(T.cyan('  ▸ ') + q + ' ', a => res(a.trim()))); }

async function interactive() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  menu();
  let running = true;
  while (running) {
    const choice = (await ask(rl, 'command:')).toLowerCase();
    try {
      switch (choice) {
        case '1': await cmdRecon(await ask(rl, 'host:')); break;
        case '2': { const u = await ask(rl, 'url (blank = paste file path):'); if (u) await cmdHeaders(null, { url: u.startsWith('http') ? u : 'https://' + u }); else await cmdHeaders(await ask(rl, 'file path:'), {}); break; }
        case '3': { const codec = await ask(rl, 'codec (base64/url/hex/rot13/binary):'); const dir = (await ask(rl, 'enc or dec:')).startsWith('d') ? 'dec' : 'enc'; cmdEncode(dir, codec, await ask(rl, 'text:')); break; }
        case '4': cmdHash(await ask(rl, 'text:')); break;
        case '5': cmdJwt(await ask(rl, 'token:')); break;
        case '6': cmdPw(await ask(rl, 'password:')); break;
        case '7': cmdCvss(await ask(rl, 'vector:')); break;
        case '8': cmdPayloads(await ask(rl, 'category (blank = list):')); break;
        case 'q': case 'quit': case 'exit': running = false; break;
        case 'm': case 'menu': menu(); break;
        case '': break;
        default: P(T.mute('  unknown command — type a number, "menu", or "q"'));
      }
    } catch (e) { P(T.red('  error: ' + e.message)); }
    if (running && choice && choice !== 'm') P(T.mute('\n  — type "menu" to redraw, "q" to quit —'));
  }
  rl.close();
  P(T.cyan('\n  SENTINEL session closed. Stay in scope.\n'));
}

/* ============================ help ============================ */
function help() {
  P(T.banner());
  P(T.panel('USAGE', [
    T.cyan('sentinel') + T.mute('                         launch interactive console'),
    T.cyan('sentinel recon') + ' <host>' + T.mute('          DNS records (A/AAAA/MX/TXT/NS/CNAME)'),
    T.cyan('sentinel headers') + ' <file|->' + T.mute('       audit headers from file/stdin'),
    T.cyan('sentinel headers --url') + ' <u>' + T.mute('      fetch + audit live headers'),
    T.cyan('sentinel encode') + ' <codec> <t>' + T.mute('     base64|url|hex|rot13|binary'),
    T.cyan('sentinel decode') + ' <codec> <t>',
    T.cyan('sentinel hash') + ' <text>' + T.mute('            md5/sha1/256/384/512'),
    T.cyan('sentinel jwt') + ' <token>',
    T.cyan('sentinel pw') + ' <password>' + T.mute('          entropy & crack-time'),
    T.cyan('sentinel cvss') + ' "<vector>"' + T.mute('        CVSS 3.1 base score'),
    T.cyan('sentinel payloads') + ' [cat]' + T.mute('         reference payloads'),
    T.cyan('sentinel --version'),
  ]));
  P(T.amber('  ⚠ Authorized use only. All processing is local.\n'));
}

/* ============================ entry ============================ */
async function main(argv) {
  const args = argv.slice(2);
  const flags = {};
  const pos = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--url') flags.url = args[++i];
    else if (args[i] === '--stdin') flags.stdin = true;
    else if (args[i] === '--version' || args[i] === '-v') return P('SENTINEL ' + VERSION);
    else if (args[i] === '--help' || args[i] === '-h') return help();
    else pos.push(args[i]);
  }
  const [cmd, ...rest] = pos;
  switch (cmd) {
    case undefined: return interactive();
    case 'recon': return cmdRecon(rest[0]);
    case 'headers': return cmdHeaders(rest[0], flags);
    case 'encode': return cmdEncode('enc', rest[0], rest.slice(1).join(' '));
    case 'decode': return cmdEncode('dec', rest[0], rest.slice(1).join(' '));
    case 'hash': return cmdHash(rest.join(' '));
    case 'jwt': return cmdJwt(rest[0]);
    case 'pw': case 'password': return cmdPw(rest.join(' '));
    case 'cvss': return cmdCvss(rest[0]);
    case 'payloads': return cmdPayloads(rest[0]);
    case 'help': return help();
    default: P(T.red('  unknown command: ' + cmd)); return help();
  }
}

module.exports = { main };
