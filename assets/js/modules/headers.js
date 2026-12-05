import { el, logEvent } from '../util.js';

const SAMPLE = `HTTP/2 200
server: nginx/1.24.0
content-type: text/html; charset=UTF-8
strict-transport-security: max-age=63072000; includeSubDomains
x-content-type-options: nosniff
x-frame-options: SAMEORIGIN
set-cookie: session=abc; Path=/; HttpOnly; Secure; SameSite=Lax
x-powered-by: PHP/8.2.1`;

// weight: points awarded when present/good. Negative checks penalize.
const CHECKS = [
  { h: 'strict-transport-security', name: 'HSTS', w: 20, grade: v => /max-age=\d+/.test(v) && +(v.match(/max-age=(\d+)/) || [])[1] >= 15552000, good: 'Forces HTTPS for ≥180 days', bad: 'Missing or weak max-age — set max-age≥15552000; includeSubDomains' },
  { h: 'content-security-policy', name: 'CSP', w: 25, grade: v => !!v && !/unsafe-inline|unsafe-eval|\*\s*;|\*$/.test(v), partial: v => !!v, good: 'Restrictive policy present', bad: 'No CSP — add one to mitigate XSS/injection', warn: 'Present but uses unsafe-inline/eval or wildcards' },
  { h: 'x-content-type-options', name: 'X-Content-Type-Options', w: 10, grade: v => /nosniff/i.test(v), good: 'MIME sniffing disabled', bad: "Set to 'nosniff'" },
  { h: 'x-frame-options', name: 'X-Frame-Options', w: 10, grade: v => /deny|sameorigin/i.test(v), good: 'Clickjacking protection', bad: "Set DENY/SAMEORIGIN (or use CSP frame-ancestors)" },
  { h: 'referrer-policy', name: 'Referrer-Policy', w: 10, grade: v => !!v && !/unsafe-url/i.test(v), good: 'Referrer leakage controlled', bad: "Add e.g. 'strict-origin-when-cross-origin'" },
  { h: 'permissions-policy', name: 'Permissions-Policy', w: 10, grade: v => !!v, good: 'Browser feature access restricted', bad: 'Add to limit camera/mic/geolocation etc.' },
];

export default {
  id: 'headers', title: 'Header Audit', icon: '🛡️',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'HTTP SECURITY POSTURE' }),
        el('h1.page__h', { text: 'Response Header Audit' }),
        el('p.page__desc', { text: 'Paste a raw HTTP response (from curl -I, Burp, or DevTools) to grade its security headers and cookie flags.' }),
      ])]),

      el('div.grid.grid--2', {}, [
        el('div.panel.panel--hud', {}, [
          el('div.panel__t', { text: 'RAW RESPONSE HEADERS' }),
          el('textarea.textarea', { id: 'hd-in', style: 'min-height:260px', placeholder: 'HTTP/2 200\nserver: ...\nstrict-transport-security: ...', spellcheck: 'false' }),
          el('div.btnrow', { style: 'margin-top:12px' }, [
            el('button.btn.btn--primary', { text: '▶ ANALYZE', onClick: run }),
            el('button.btn.btn--ghost', { text: 'LOAD SAMPLE', onClick: () => { document.getElementById('hd-in').value = SAMPLE; run(); } }),
          ]),
        ]),
        el('div.panel', { id: 'hd-score' }, [el('div.empty', { text: 'AWAITING INPUT' })]),
      ]),

      el('div.panel', { id: 'hd-detail', style: 'margin-top:16px;display:none' }),
    );
  },
};

function parse(raw) {
  const map = {};
  const cookies = [];
  raw.split(/\r?\n/).forEach(line => {
    const i = line.indexOf(':');
    if (i < 1) return;
    const k = line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k === 'set-cookie') cookies.push(v);
    else map[k] = map[k] ? map[k] + ', ' + v : v;
  });
  return { map, cookies };
}

function run() {
  const raw = document.getElementById('hd-in').value;
  if (!raw.trim()) return;
  const { map, cookies } = parse(raw);
  logEvent('Header audit executed');

  let score = 0, max = 0;
  const rows = [];
  for (const c of CHECKS) {
    max += c.w;
    const v = map[c.h];
    let status, cls, msg, pts = 0;
    if (c.grade(v || '')) { status = 'PASS'; cls = 'ok'; msg = c.good; pts = c.w; }
    else if (c.partial && c.partial(v || '')) { status = 'WARN'; cls = 'warn'; msg = c.warn; pts = Math.round(c.w * 0.4); }
    else { status = 'FAIL'; cls = 'bad'; msg = c.bad; pts = 0; }
    score += pts;
    rows.push({ name: c.name, header: c.h, status, cls, msg, present: v != null, value: v });
  }

  // info disclosure (penalty, capped)
  const leaks = [];
  ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator'].forEach(h => { if (map[h]) leaks.push(`${h}: ${map[h]}`); });

  // cookie flags
  const cookieRows = cookies.map(c => {
    const flags = { Secure: /;\s*Secure/i.test(c), HttpOnly: /;\s*HttpOnly/i.test(c), SameSite: /SameSite=/i.test(c) };
    const name = (c.split('=')[0] || '').trim();
    return { name, flags };
  });

  let pct = Math.round((score / max) * 100);
  if (leaks.length) pct = Math.max(0, pct - leaks.length * 3);
  const grade = pct >= 95 ? 'A+' : pct >= 85 ? 'A' : pct >= 70 ? 'B' : pct >= 55 ? 'C' : pct >= 40 ? 'D' : pct >= 20 ? 'E' : 'F';
  const col = pct >= 70 ? 'var(--green)' : pct >= 40 ? 'var(--amber)' : 'var(--red)';

  // score panel
  const sp = document.getElementById('hd-score');
  sp.innerHTML = '';
  sp.append(
    el('div.panel__t', { text: 'SECURITY GRADE' }),
    el('div', { style: 'text-align:center;padding:10px 0 4px' }, [
      el('div', { style: `font-family:var(--mono);font-size:72px;font-weight:700;line-height:1;color:${col}`, text: grade }),
      el('div.mono', { style: 'color:var(--ink-dim);margin-top:6px', text: pct + ' / 100' }),
    ]),
    el('div.meter', { style: 'margin:14px 0' }, [el('div.meter__f' + (pct < 55 ? '.warn' : ''), { style: `width:${pct}%;${pct >= 55 ? '' : ''}` })]),
    el('div.kv', {}, [el('span.kv__k', { text: 'Headers passed' }), el('span.kv__v', { text: rows.filter(r => r.status === 'PASS').length + ' / ' + rows.length })]),
    el('div.kv', {}, [el('span.kv__k', { text: 'Info disclosure' }), el('span.kv__v', { style: leaks.length ? 'color:var(--amber)' : 'color:var(--green)', text: leaks.length ? leaks.length + ' leak(s)' : 'none' })]),
    el('div.kv', {}, [el('span.kv__k', { text: 'Cookies' }), el('span.kv__v', { text: String(cookieRows.length) })]),
  );

  // detail panel
  const dp = document.getElementById('hd-detail');
  dp.style.display = 'block';
  dp.innerHTML = '';
  dp.append(el('div.panel__t', { text: 'HEADER-BY-HEADER' }));
  const list = el('div.list');
  rows.forEach(r => list.append(el('div.row', {}, [
    el('span.tag.tag--' + r.cls, { text: r.status }),
    el('div.row__main', {}, [
      el('p.row__t', { text: r.name }),
      el('p.row__s', { text: r.msg + (r.value ? '  ·  ' + r.value : '') }),
    ]),
  ])));
  dp.append(list);

  if (leaks.length) {
    dp.append(el('div.panel__t', { style: 'margin-top:18px', text: 'INFORMATION DISCLOSURE' }));
    const l2 = el('div.list');
    leaks.forEach(x => l2.append(el('div.row', {}, [
      el('span.tag.tag--warn', { text: 'LEAK' }),
      el('div.row__main', {}, [el('p.row__s', { style: 'color:var(--amber)', text: x }), el('p.row__s', { text: 'Remove/obfuscate version banners to reduce fingerprinting.' })]),
    ])));
    dp.append(l2);
  }

  if (cookieRows.length) {
    dp.append(el('div.panel__t', { style: 'margin-top:18px', text: 'COOKIE FLAGS' }));
    const l3 = el('div.list');
    cookieRows.forEach(c => {
      const bad = !c.flags.Secure || !c.flags.HttpOnly || !c.flags.SameSite;
      l3.append(el('div.row', {}, [
        el('span.tag.tag--' + (bad ? 'warn' : 'ok'), { text: c.name || 'cookie' }),
        el('div.row__main', { style: 'display:flex;gap:8px;flex-wrap:wrap' },
          ['Secure', 'HttpOnly', 'SameSite'].map(f =>
            el('span.tag.tag--' + (c.flags[f] ? 'ok' : 'bad'), { text: (c.flags[f] ? '✔ ' : '✘ ') + f }))),
      ]));
    });
    dp.append(l3);
  }
}
