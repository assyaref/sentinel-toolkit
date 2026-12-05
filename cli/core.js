'use strict';
/* SENTINEL CLI — pure logic (no DOM). Shares the same models as the web app. */
const crypto = require('crypto');

/* ---------- encode / decode ---------- */
const codecs = {
  base64: { enc: s => Buffer.from(s, 'utf8').toString('base64'), dec: s => Buffer.from(s, 'base64').toString('utf8') },
  url: { enc: s => encodeURIComponent(s), dec: s => decodeURIComponent(s) },
  hex: { enc: s => Buffer.from(s, 'utf8').toString('hex'), dec: s => Buffer.from(s.replace(/[^0-9a-f]/gi, ''), 'hex').toString('utf8') },
  rot13: { enc: s => s.replace(/[a-z]/gi, ch => { const b = ch <= 'Z' ? 65 : 97; return String.fromCharCode((ch.charCodeAt(0) - b + 13) % 26 + b); }) },
  binary: { enc: s => [...Buffer.from(s, 'utf8')].map(b => b.toString(2).padStart(8, '0')).join(' '), dec: s => Buffer.from(s.trim().split(/\s+/).map(b => parseInt(b, 2))).toString('utf8') },
};
codecs.rot13.dec = codecs.rot13.enc;

/* ---------- hashing ---------- */
const HASHES = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];
function hashAll(text) {
  const out = {};
  for (const a of HASHES) { try { out[a] = crypto.createHash(a).update(text).digest('hex'); } catch { out[a] = '(unsupported)'; } }
  return out;
}

/* ---------- JWT ---------- */
function jwtDecode(token) {
  const parts = token.trim().split('.');
  if (parts.length < 2) throw new Error('not a JWT (need header.payload.signature)');
  const dec = p => JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  const header = dec(parts[0]);
  const payload = dec(parts[1]);
  const now = Math.floor(Date.now() / 1000);
  const info = { header, payload, warnings: [], times: {} };
  const alg = String(header.alg || '').toLowerCase();
  if (alg === 'none' || alg === '') info.warnings.push('alg is "none" — token claims no signature (critical if accepted server-side)');
  for (const k of ['iat', 'nbf', 'exp']) if (payload[k] != null) info.times[k] = new Date(payload[k] * 1000).toISOString();
  if (payload.exp != null) info.expired = now > payload.exp;
  return info;
}

/* ---------- password entropy ---------- */
const COMMON = ['password', '123456', 'qwerty', 'admin', 'letmein', 'welcome', 'monkey', 'dragon', 'iloveyou', 'abc123', 'root', 'toor', 'pass', '111111', 'changeme'];
function pwAnalyze(pw) {
  let pool = 0;
  const has = { lower: /[a-z]/.test(pw), upper: /[A-Z]/.test(pw), digit: /[0-9]/.test(pw), symbol: /[^a-zA-Z0-9\s]/.test(pw), space: /\s/.test(pw) };
  if (has.lower) pool += 26; if (has.upper) pool += 26; if (has.digit) pool += 10; if (has.symbol) pool += 33; if (has.space) pool += 1;
  const bits = pw.length ? +(pw.length * Math.log2(pool || 1)).toFixed(1) : 0;
  const rating = bits < 28 ? 'VERY WEAK' : bits < 40 ? 'WEAK' : bits < 60 ? 'FAIR' : bits < 80 ? 'STRONG' : 'VERY STRONG';
  const combos = Math.pow(pool || 1, pw.length);
  const scenarios = [
    ['Online throttled (100/s)', 100], ['Online (10k/s)', 1e4], ['Offline slow (1M/s)', 1e6],
    ['Offline fast (10B/s)', 1e10], ['GPU cluster (1T/s)', 1e12],
  ].map(([l, g]) => [l, humanTime(combos / 2 / g)]);
  const checks = [];
  const low = pw.toLowerCase();
  if (pw.length < 12) checks.push(['WARN', 'under 12 characters']);
  if (COMMON.some(x => low.includes(x))) checks.push(['RISK', 'contains a common/breached token']);
  if (/(.)\1{2,}/.test(pw)) checks.push(['WARN', 'repeated character runs']);
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwerty|asdf)/i.test(pw)) checks.push(['WARN', 'sequential/keyboard pattern']);
  if (/^\d+$/.test(pw)) checks.push(['RISK', 'digits only']);
  if (/(19|20)\d{2}/.test(pw)) checks.push(['WARN', 'looks like it contains a year']);
  if (!checks.length) checks.push(['OK', 'no common weakness patterns detected']);
  return { pool, bits, rating, has, scenarios, checks };
}
function humanTime(s) {
  if (s < 1) return 'instant';
  const u = [['centuries', 3.15e9], ['years', 3.15e7], ['days', 86400], ['hours', 3600], ['minutes', 60], ['seconds', 1]];
  for (const [n, sec] of u) if (s >= sec) { const v = s / sec; return (v > 1e6 ? v.toExponential(1) : Math.round(v).toLocaleString()) + ' ' + n; }
  return '< 1 second';
}

/* ---------- CVSS 3.1 ---------- */
const W = { AV: { N: .85, A: .62, L: .55, P: .2 }, AC: { L: .77, H: .44 }, UI: { N: .85, R: .62 },
  C: { H: .56, L: .22, N: 0 }, I: { H: .56, L: .22, N: 0 }, A: { H: .56, L: .22, N: 0 },
  PR_U: { N: .85, L: .62, H: .27 }, PR_C: { N: .85, L: .68, H: .5 } };
function cvss(vectorOrState) {
  let s;
  if (typeof vectorOrState === 'string') {
    s = {};
    vectorOrState.replace(/^CVSS:3\.[01]\//i, '').split('/').forEach(p => { const [k, v] = p.split(':'); if (k && v) s[k.toUpperCase()] = v.toUpperCase(); });
  } else s = vectorOrState;
  const req = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const k of req) if (!s[k]) throw new Error('missing metric ' + k + ' in vector');
  const prW = s.S === 'U' ? W.PR_U : W.PR_C;
  const iss = 1 - (1 - W.C[s.C]) * (1 - W.I[s.I]) * (1 - W.A[s.A]);
  const impact = s.S === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const expl = 8.22 * W.AV[s.AV] * W.AC[s.AC] * prW[s.PR] * W.UI[s.UI];
  const roundup = x => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
  const base = impact <= 0 ? 0 : roundup(Math.min(s.S === 'U' ? impact + expl : 1.08 * (impact + expl), 10));
  const sev = base === 0 ? 'NONE' : base < 4 ? 'LOW' : base < 7 ? 'MEDIUM' : base < 9 ? 'HIGH' : 'CRITICAL';
  return { base: +base.toFixed(1), severity: sev, vector: `CVSS:3.1/AV:${s.AV}/AC:${s.AC}/PR:${s.PR}/UI:${s.UI}/S:${s.S}/C:${s.C}/I:${s.I}/A:${s.A}` };
}

/* ---------- header audit ---------- */
const HCHECKS = [
  { h: 'strict-transport-security', name: 'HSTS', w: 20, grade: v => /max-age=\d+/.test(v || '') && +((v || '').match(/max-age=(\d+)/) || [])[1] >= 15552000, bad: 'missing/weak — set max-age≥15552000; includeSubDomains' },
  { h: 'content-security-policy', name: 'CSP', w: 25, grade: v => !!v && !/unsafe-inline|unsafe-eval|\*\s*;|\*$/.test(v), partial: v => !!v, bad: 'no CSP — add one to mitigate XSS', warn: 'present but uses unsafe-inline/eval or wildcards' },
  { h: 'x-content-type-options', name: 'X-Content-Type-Options', w: 10, grade: v => /nosniff/i.test(v || ''), bad: "set to 'nosniff'" },
  { h: 'x-frame-options', name: 'X-Frame-Options', w: 10, grade: v => /deny|sameorigin/i.test(v || ''), bad: 'set DENY/SAMEORIGIN or use CSP frame-ancestors' },
  { h: 'referrer-policy', name: 'Referrer-Policy', w: 10, grade: v => !!v && !/unsafe-url/i.test(v), bad: "add e.g. 'strict-origin-when-cross-origin'" },
  { h: 'permissions-policy', name: 'Permissions-Policy', w: 10, grade: v => !!v, bad: 'add to restrict browser features' },
];
function parseHeaders(raw) {
  const map = {}, cookies = [];
  raw.split(/\r?\n/).forEach(line => {
    const i = line.indexOf(':'); if (i < 1) return;
    const k = line.slice(0, i).trim().toLowerCase(), v = line.slice(i + 1).trim();
    if (k === 'set-cookie') cookies.push(v); else map[k] = map[k] ? map[k] + ', ' + v : v;
  });
  return { map, cookies };
}
function auditHeaders(raw) {
  const { map, cookies } = parseHeaders(raw);
  let score = 0, max = 0; const rows = [];
  for (const ch of HCHECKS) {
    max += ch.w; const v = map[ch.h]; let status, msg, pts;
    if (ch.grade(v)) { status = 'PASS'; msg = (v || '').slice(0, 60); pts = ch.w; }
    else if (ch.partial && ch.partial(v)) { status = 'WARN'; msg = ch.warn; pts = Math.round(ch.w * 0.4); }
    else { status = 'FAIL'; msg = ch.bad; pts = 0; }
    score += pts; rows.push({ name: ch.name, status, msg });
  }
  const leaks = ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator'].filter(h => map[h]).map(h => `${h}: ${map[h]}`);
  let pct = Math.round((score / max) * 100) - leaks.length * 3; pct = Math.max(0, pct);
  const grade = pct >= 95 ? 'A+' : pct >= 85 ? 'A' : pct >= 70 ? 'B' : pct >= 55 ? 'C' : pct >= 40 ? 'D' : pct >= 20 ? 'E' : 'F';
  const cookieRows = cookies.map(c => ({ name: (c.split('=')[0] || '').trim(), Secure: /;\s*Secure/i.test(c), HttpOnly: /;\s*HttpOnly/i.test(c), SameSite: /SameSite=/i.test(c) }));
  return { rows, leaks, cookieRows, pct, grade, passed: rows.filter(r => r.status === 'PASS').length };
}

/* ---------- payloads ---------- */
const PAYLOADS = require('./payloads-data.js');

module.exports = { codecs, HASHES, hashAll, jwtDecode, pwAnalyze, humanTime, cvss, auditHeaders, parseHeaders, PAYLOADS };
