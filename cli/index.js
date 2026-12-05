'use strict';
/* SENTINEL CLI — command router + interactive console. Cross-platform (Win/Linux/macOS). */
const readline = require('readline');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const dns = require('dns').promises;
const T = require('./theme.js');
const core = require('./core.js');
const scanner = require('./scanner.js');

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

function parsePorts(spec) {
  const out = new Set();
  for (const part of String(spec).split(',')) {
    const m = part.trim().match(/^(\d+)(?:-(\d+))?$/);
    if (!m) continue;
    const a = +m[1], b = m[2] ? +m[2] : a;
    for (let p = a; p <= b && p <= 65535; p++) out.add(p);
  }
  return [...out];
}

async function cmdScan(host, flags) {
  if (!host) return P(T.red('  usage: sentinel scan <host> [--ports 1-1000] [--full]'));
  let target = host;
  try { target = new URL(/^[a-z]+:\/\//i.test(host) ? host : 'https://' + host).hostname; } catch {}

  P('');
  P(T.classifiedBar('ACTIVE SCAN // AUTHORIZED TARGETS ONLY // ' + target));
  P(T.amber('  ⚠ Non-destructive scan. Only run against hosts you are authorized to assess.\n'));

  const findings = [];
  const addF = (sev, title, detail) => findings.push({ sev, title, detail });

  /* --- port scan --- */
  const ports = flags.ports ? parsePorts(flags.ports) : Object.keys(scanner.COMMON_PORTS).map(Number);
  process.stdout.write(T.mute(`  [*] TCP connect scan — ${ports.length} ports … `));
  const open = await scanner.scanPorts(target, ports, {
    concurrency: flags.full ? 100 : 50, timeout: flags.full ? 2000 : 1500,
    onProgress: (c, t) => { if (c % 10 === 0 || c === t) process.stdout.write('\r' + T.mute(`  [*] TCP connect scan — ${c}/${t} `)); },
  });
  process.stdout.write('\r\x1b[K');

  if (!open.length) { P(T.panel('OPEN PORTS', [T.mute('no open ports among those scanned')])); }
  else {
    P(T.panel('OPEN PORTS', open.map(o =>
      T.green('● ' + String(o.port).padEnd(6)) + T.cyan(o.service.padEnd(14)) + T.mute(o.banner || ''))));
  }

  /* --- version hints from banners --- */
  const banners = open.map(o => o.banner).filter(Boolean);
  const hints = scanner.versionHints(banners);
  hints.forEach(h => addF('medium', 'Potentially outdated software', h.msg + '  [' + h.banner + ']'));

  /* --- notable exposed services --- */
  const RISKY = { 23: ['high', 'Telnet is cleartext — avoid'], 21: ['medium', 'FTP often cleartext'], 6379: ['high', 'Redis exposed — often unauthenticated'], 9200: ['high', 'Elasticsearch exposed — often unauthenticated'], 27017: ['high', 'MongoDB exposed — verify auth'], 11211: ['high', 'Memcached exposed — amplification/data risk'], 2375: ['critical', 'Docker API exposed — likely RCE'], 3389: ['low', 'RDP exposed — ensure NLA + patching'] };
  open.forEach(o => { if (RISKY[o.port]) addF(RISKY[o.port][0], 'Exposed service on :' + o.port, RISKY[o.port][1]); });

  /* --- HTTP probing on web ports --- */
  const webPorts = open.filter(o => [80, 443, 8080, 8443, 8000, 3000, 5601, 9200].includes(o.port) || /http/.test(o.service));
  for (const wp of webPorts) {
    const scheme = [443, 8443].includes(wp.port) ? 'https' : 'http';
    const base = `${scheme}://${target}:${wp.port}`;
    const r = await scanner.httpGet(base + '/');
    if (r.error) { P(T.panel('HTTP :' + wp.port, [T.mute('probe failed: ' + r.error)])); continue; }
    const tech = scanner.fingerprint(r.headers, r.body);
    const title = (r.body.match(/<title[^>]*>([^<]{0,80})/i) || [])[1] || '';
    const rawHeaders = Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
    const audit = core.auditHeaders(rawHeaders);
    const col = audit.pct >= 70 ? T.green : audit.pct >= 40 ? T.amber : T.red;
    P(T.panel('HTTP ' + base, [
      T.kv('status', String(r.status) + (r.location ? ' → ' + r.location : '')),
      title ? T.kv('title', title.trim()) : null,
      T.kv('tech', tech.length ? T.cyan(tech.join(', ')) : T.mute('—')),
      T.kv('header grade', T.bold(col(audit.grade)) + T.mute(' (' + audit.pct + '/100, ' + audit.passed + '/' + audit.rows.length + ' passed)')),
    ].filter(Boolean)));
    scanner.versionHints(tech).forEach(h => addF('medium', 'Outdated web stack', h.msg + '  [' + h.banner + ']'));
    if (audit.pct < 55) addF('low', 'Weak security headers on :' + wp.port, 'grade ' + audit.grade + ' (' + audit.pct + '/100)');
    audit.leaks.forEach(l => addF('low', 'Version banner disclosure', l));

    /* --- sensitive path discovery --- */
    process.stdout.write(T.mute('  [*] probing ' + scanner.SENSITIVE_PATHS.length + ' sensitive paths on :' + wp.port + ' …'));
    const paths = await scanner.discoverPaths(base);
    process.stdout.write('\r\x1b[K');
    if (paths.length) {
      P(T.panel('EXPOSED PATHS :' + wp.port, paths.map(p =>
        T.sev(p.sev) + ' ' + T.bold(('[' + p.status + ']').padEnd(6)) + p.path + T.mute('  ' + p.desc))));
      paths.forEach(p => { if (p.status === 200 && p.sev !== 'info') addF(p.sev, 'Exposed: ' + p.path, p.desc + ' (HTTP 200)'); });
    }
  }

  /* --- TLS inspection --- */
  const tlsPort = open.find(o => o.port === 443) ? 443 : open.find(o => o.port === 8443) ? 8443 : null;
  if (tlsPort) {
    const t = await scanner.inspectTLS(target, tlsPort);
    if (!t.error) {
      P(T.panel('TLS :' + tlsPort, [
        T.kv('protocol', t.protocol || '—'),
        T.kv('subject CN', t.subject || '—'),
        T.kv('issuer', t.issuer || '—'),
        T.kv('valid to', (t.validTo || '—') + (t.daysLeft != null ? T.mute('  (' + t.daysLeft + ' days left)') : '')),
        T.kv('trusted', t.authorized ? T.green('yes') : T.red('no — ' + t.authError)),
        t.san && t.san.length ? T.kv('SAN', T.mute(t.san.join(', '))) : null,
      ].filter(Boolean)));
      (t.issues || []).forEach(i => addF(i.sev, 'TLS: ' + i.msg, 'port ' + tlsPort));
    }
  }

  /* --- findings summary --- */
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => (order[a.sev] ?? 9) - (order[b.sev] ?? 9));
  const counts = ['critical', 'high', 'medium', 'low'].map(s => {
    const n = findings.filter(f => f.sev === s).length;
    return n ? T.sev(s.toUpperCase()).trim() + ' ' + n : null;
  }).filter(Boolean);
  P(T.panel('FINDINGS  (' + findings.length + ')',
    findings.length ? findings.map(f => T.sev(f.sev) + ' ' + T.bold(f.title) + '\n   ' + T.mute(f.detail))
      : [T.green('no notable findings from this scan')]));
  if (counts.length) P('  ' + counts.join(T.mute('   ')) + '\n');

  if (flags.out) {
    try {
      const md = reportFromScan(target, open, findings);
      fs.writeFileSync(flags.out, md);
      P(T.cyan('  report written → ' + flags.out));
    } catch (e) { P(T.red('  could not write report: ' + e.message)); }
  }
  return { target, open, findings };
}

function reportFromScan(target, open, findings) {
  let md = `# Scan report — ${target}\n\nGenerated: ${new Date().toISOString()}\n\n`;
  md += `## Open ports\n\n| Port | Service | Banner |\n|---|---|---|\n`;
  open.forEach(o => md += `| ${o.port} | ${o.service} | ${(o.banner || '').replace(/\|/g, '\\|')} |\n`);
  md += `\n## Findings (${findings.length})\n\n`;
  findings.forEach((f, i) => md += `${i + 1}. **[${f.sev.toUpperCase()}]** ${f.title} — ${f.detail}\n`);
  md += `\n_Non-destructive scan via SENTINEL. Authorized assessment only._\n`;
  return md;
}

const PLAYBOOKS = (() => { try { return require('../assets/js/modules/engagements.data.json'); } catch { return null; } })();
const PB_ALIAS = { network: 'NETWORK', net: 'NETWORK', infra: 'NETWORK', web: 'WEBAPP', webapp: 'WEBAPP', http: 'WEBAPP', mobile: 'MOBILE', android: 'MOBILE', ios: 'MOBILE', app: 'MOBILE', cloud: 'CLOUD', aws: 'CLOUD', azure: 'CLOUD', gcp: 'CLOUD' };

function cmdPlaybook(name, flags, posTarget) {
  if (!PLAYBOOKS) return P(T.red('  playbook data not found (assets/js/modules/engagements.data.json)'));
  const names = { NETWORK: 'network', WEBAPP: 'web', MOBILE: 'mobile', CLOUD: 'cloud' };
  if (!name) {
    P('\n' + T.panel('PLAYBOOKS', Object.entries(PLAYBOOKS).map(([k, s]) =>
      T.cyan(names[k].padEnd(9)) + T.bold(s.title) + '\n   ' + T.mute(s.desc.split('.')[0]))));
    return P(T.mute('  usage: sentinel playbook <network|web|mobile|cloud> [target] [--track <name>] [--target <t>]'));
  }
  const key = PB_ALIAS[name.toLowerCase()];
  if (!key || !PLAYBOOKS[key]) return P(T.red('  unknown playbook "' + name + '" — try: network, web, mobile, cloud'));
  const spec = PLAYBOOKS[key];
  const target = flags.target || posTarget || 'TARGET';

  let ti = 0;
  if (flags.track) { const idx = spec.tracks.findIndex(t => t.name.toLowerCase() === flags.track.toLowerCase()); if (idx >= 0) ti = idx; }
  // infer track from an alias like "android"/"aws" if no explicit --track
  else if (PB_ALIAS[name.toLowerCase()] === key) {
    const guess = { android: 'Android', ios: 'iOS', aws: 'AWS', azure: 'Azure', gcp: 'GCP' }[name.toLowerCase()];
    if (guess) { const idx = spec.tracks.findIndex(t => t.name === guess); if (idx >= 0) ti = idx; }
  }
  const track = spec.tracks[ti] || spec.tracks[0];
  const sub = c => c.split('{T}').join(target);

  P('');
  P(T.classifiedBar(spec.title.toUpperCase() + ' // ' + track.name + ' // AUTHORIZED ONLY'));
  P(T.mute('  ' + spec.desc) + '\n');
  P(T.amber('  ⚠ Target: ') + (target === 'TARGET' ? T.mute('none set — use --target <t> or pass it as an argument') : T.cyan(target)));
  P('');

  spec.phases.forEach(([phase, items]) =>
    P(T.panel('PHASE · ' + phase.toUpperCase(), items.map(it => T.mute('[ ] ') + it))));

  track.tools.forEach(([group, cmds]) =>
    P(T.panel('TOOLKIT · ' + group.toUpperCase(), cmds.map(([cmd, note]) => T.green(sub(cmd)) + '\n   ' + T.mute(note)))));

  P(T.panel('TECHNIQUES · ' + track.name.toUpperCase(), track.techniques.map(([t, d]) => T.cyan('▸ ') + T.bold(t) + '\n   ' + T.mute(d))));

  if (spec.tracks.length > 1) P(T.mute('  tracks: ' + spec.tracks.map((t, i) => (i === ti ? T.cyan(t.name) : t.name)).join(T.mute(' · ')) + T.mute('   (switch with --track <name>)')));
  P(T.mute('  tip: sentinel playbook ' + names[key] + ' ' + (target === 'TARGET' ? '<target>' : target) + ' --out notes.md')) ;
  if (flags.out) {
    try { fs.writeFileSync(flags.out, playbookMarkdown(spec, track, target)); P(T.cyan('  playbook written → ' + flags.out)); }
    catch (e) { P(T.red('  could not write: ' + e.message)); }
  }
}

function playbookMarkdown(spec, track, target) {
  const sub = c => c.split('{T}').join(target);
  let md = `# ${spec.title} — ${track.name}\n\nTarget: \`${target}\`\n\n> Authorized assessment only.\n\n## Methodology\n\n`;
  spec.phases.forEach(([p, items]) => { md += `### ${p}\n\n`; items.forEach(i => md += `- [ ] ${i}\n`); md += '\n'; });
  md += `## Toolkit (${track.name})\n\n`;
  track.tools.forEach(([g, cmds]) => { md += `**${g}**\n\n`; cmds.forEach(([c, n]) => md += '```\n' + sub(c) + '\n```\n' + n + '\n\n'); });
  md += `## Techniques\n\n`;
  track.techniques.forEach(([t, d]) => md += `- **${t}** — ${d}\n`);
  md += `\n_Generated by SENTINEL playbook._\n`;
  return md;
}

function cmdUpdate(flags) {
  const root = flags.dir ? path.resolve(flags.dir) : path.resolve(__dirname, '..');
  let version = '?';
  try { version = require(path.join(root, 'package.json')).version; } catch {}
  P('');
  P(T.panel('SELF-UPDATE', [T.kv('install dir', root), T.kv('current version', version)]));

  if (!fs.existsSync(path.join(root, '.git'))) {
    P(T.amber('  This build was installed as a copy — no git repo here, so it can’t pull.'));
    P(T.mute('  Update from your clone instead:'));
    P('    ' + T.cyan('git pull && npm install -g .'));
    P(T.mute('  Or switch to a live install once (then `sentinel update` works):'));
    P('    ' + T.cyan('npm uninstall -g sentinel-toolkit && npm link'));
    return;
  }

  try {
    P(T.mute('\n  [*] git pull --ff-only …\n'));
    const out = execFileSync('git', ['-C', root, 'pull', '--ff-only'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const txt = (out || '').trim();
    P(txt ? txt.split('\n').map(l => '  ' + l).join('\n') : T.mute('  (git produced no output)'));
    let newV = version;
    try { delete require.cache[require.resolve(path.join(root, 'package.json'))]; newV = require(path.join(root, 'package.json')).version; } catch {}
    if (/Already up to date/i.test(txt)) P(T.green('\n  ✔ Already on the latest version (' + newV + ').'));
    else P(T.green('\n  ✔ Updated → version ' + newV + '.'));

    if (flags.global) {
      P(T.mute('\n  [*] npm install -g . …'));
      execFileSync('npm', ['install', '-g', '.'], { cwd: root, stdio: 'inherit' });
      P(T.green('  ✔ Global `sentinel` command refreshed.'));
    } else {
      P(T.mute('\n  If you installed with `npm install -g .`, apply it globally with:'));
      P('    ' + T.cyan('sentinel update --global') + T.mute('   (or `npm install -g .` in the folder above)'));
      P(T.mute('  If you used `npm link`, you are already up to date.'));
    }
  } catch (e) {
    const err = e.stderr ? String(e.stderr).trim() : (e.message || String(e));
    P(T.red('  update failed: ' + err.split('\n').slice(-3).join(' ')));
    if (/not possible to fast-forward|diverge|local changes|would be overwritten/i.test(err)) {
      P(T.mute('  You have local changes/commits. Either keep them:'));
      P('    ' + T.cyan('git -C ' + root + ' stash && sentinel update && git -C ' + root + ' stash pop'));
      P(T.mute('  or discard them and match GitHub exactly:'));
      P('    ' + T.cyan('git -C ' + root + ' reset --hard origin/main && sentinel update'));
    } else {
      P(T.mute('  tip: check your connection, then run `git -C ' + root + ' pull` manually.'));
    }
  }
}

/* ============================ interactive console ============================ */

function menu() {
  console.clear();
  P(T.banner());
  P(T.classifiedBar('AUTHORIZED PERSONNEL ONLY — ' + new Date().toISOString().slice(0, 19).replace('T', ' ') + 'Z'));
  P('');
  const items = [
    ['1', 'Recon', 'DNS resolution for a host'],
    ['2', 'Scan Host', 'ports · services · paths · TLS · bugs'],
    ['3', 'Header Audit', 'grade headers from a URL or file'],
    ['4', 'Encode / Decode', 'base64 · url · hex · rot13 · binary'],
    ['5', 'Hash', 'md5 · sha1/256/384/512'],
    ['6', 'JWT Inspect', 'decode token & claims'],
    ['7', 'Password Lab', 'entropy & crack-time'],
    ['8', 'CVSS 3.1', 'score from vector string'],
    ['9', 'Payload Vault', 'reference payloads'],
    ['p', 'Playbook', 'network/web/mobile/cloud engagement guide'],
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
        case '2': { const h = await ask(rl, 'host:'); const full = (await ask(rl, 'ports (blank = common, or e.g. 1-1024):')); await cmdScan(h, full ? { ports: full } : {}); break; }
        case '3': { const u = await ask(rl, 'url (blank = paste file path):'); if (u) await cmdHeaders(null, { url: u.startsWith('http') ? u : 'https://' + u }); else await cmdHeaders(await ask(rl, 'file path:'), {}); break; }
        case '4': { const codec = await ask(rl, 'codec (base64/url/hex/rot13/binary):'); const dir = (await ask(rl, 'enc or dec:')).startsWith('d') ? 'dec' : 'enc'; cmdEncode(dir, codec, await ask(rl, 'text:')); break; }
        case '5': cmdHash(await ask(rl, 'text:')); break;
        case '6': cmdJwt(await ask(rl, 'token:')); break;
        case '7': cmdPw(await ask(rl, 'password:')); break;
        case '8': cmdCvss(await ask(rl, 'vector:')); break;
        case '9': cmdPayloads(await ask(rl, 'category (blank = list):')); break;
        case 'p': { const kind = await ask(rl, 'playbook (network/web/mobile/cloud):'); const tgt = await ask(rl, 'target (blank = none):'); const trk = await ask(rl, 'track (blank = default):'); cmdPlaybook(kind, trk ? { track: trk } : {}, tgt || undefined); break; }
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
    T.cyan('sentinel scan') + ' <host>' + T.mute('           full host scan: ports/services/paths/TLS/bugs'),
    T.mute('   --ports 1-1024   --full   --out report.md'),
    T.cyan('sentinel headers') + ' <file|->' + T.mute('       audit headers from file/stdin'),
    T.cyan('sentinel headers --url') + ' <u>' + T.mute('      fetch + audit live headers'),
    T.cyan('sentinel encode') + ' <codec> <t>' + T.mute('     base64|url|hex|rot13|binary'),
    T.cyan('sentinel decode') + ' <codec> <t>',
    T.cyan('sentinel hash') + ' <text>' + T.mute('            md5/sha1/256/384/512'),
    T.cyan('sentinel jwt') + ' <token>',
    T.cyan('sentinel pw') + ' <password>' + T.mute('          entropy & crack-time'),
    T.cyan('sentinel cvss') + ' "<vector>"' + T.mute('        CVSS 3.1 base score'),
    T.cyan('sentinel payloads') + ' [cat]' + T.mute('         reference payloads'),
    T.cyan('sentinel playbook') + ' <kind>' + T.mute('        network|web|mobile|cloud engagement guide'),
    T.mute('   [target] --track <name> --out notes.md'),
    T.cyan('sentinel update') + T.mute('                  git pull the install dir (--global to reinstall)'),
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
    else if (args[i] === '--ports' || args[i] === '-p') flags.ports = args[++i];
    else if (args[i] === '--full') flags.full = true;
    else if (args[i] === '--global' || args[i] === '-g') flags.global = true;
    else if (args[i] === '--dir') flags.dir = args[++i];
    else if (args[i] === '--track' || args[i] === '-t') flags.track = args[++i];
    else if (args[i] === '--target') flags.target = args[++i];
    else if (args[i] === '--out' || args[i] === '-o') flags.out = args[++i];
    else if (args[i] === '--stdin') flags.stdin = true;
    else if (args[i] === '--version' || args[i] === '-v') return P('SENTINEL ' + VERSION);
    else if (args[i] === '--help' || args[i] === '-h') return help();
    else pos.push(args[i]);
  }
  const [cmd, ...rest] = pos;
  switch (cmd) {
    case undefined: return interactive();
    case 'recon': return cmdRecon(rest[0]);
    case 'scan': return cmdScan(rest[0], flags);
    case 'headers': return cmdHeaders(rest[0], flags);
    case 'encode': return cmdEncode('enc', rest[0], rest.slice(1).join(' '));
    case 'decode': return cmdEncode('dec', rest[0], rest.slice(1).join(' '));
    case 'hash': return cmdHash(rest.join(' '));
    case 'jwt': return cmdJwt(rest[0]);
    case 'pw': case 'password': return cmdPw(rest.join(' '));
    case 'cvss': return cmdCvss(rest[0]);
    case 'payloads': return cmdPayloads(rest[0]);
    case 'playbook': return cmdPlaybook(rest[0], flags, rest[1]);
    case 'update': return cmdUpdate(flags);
    case 'help': return help();
    default: P(T.red('  unknown command: ' + cmd)); return help();
  }
}

module.exports = { main };
