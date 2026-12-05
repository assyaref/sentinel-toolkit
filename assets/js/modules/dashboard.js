import { el, store, getLog, clearLog, findings, fmtTime } from '../util.js';

const QUICK = [
  { id: 'recon', ico: '🎯', t: 'Recon', d: 'Resolve DNS, parse targets' },
  { id: 'headers', ico: '🛡️', t: 'Header Audit', d: 'Grade HTTP security headers' },
  { id: 'crypto', ico: '🔐', t: 'Crypto Lab', d: 'Encode / decode / hash' },
  { id: 'jwt', ico: '🔑', t: 'JWT Inspector', d: 'Decode & validate tokens' },
  { id: 'cvss', ico: '📊', t: 'CVSS 3.1', d: 'Score vulnerabilities' },
  { id: 'report', ico: '📝', t: 'Report', d: 'Compile & export findings' },
];

let logTimer = null;

export default {
  id: 'dashboard', title: 'Dashboard', icon: '▣',
  render(root) {
    const f = findings.all();
    const checks = store.get('owasp', {});
    const total = store.get('owasp:total', 0) || 1;
    const done = Object.values(checks).filter(Boolean).length;
    const pct = Math.round((done / total) * 100);
    const openCrit = f.filter(x => x.severity === 'critical' || x.severity === 'high').length;

    root.append(
      el('div.page__head', {}, [
        el('div', {}, [
          el('div.kicker', { text: 'SITUATION REPORT // SEC-OPS' }),
          el('h1.page__h', { text: 'Operations Dashboard' }),
          el('p.page__desc', { text: 'Local, client-side command center for authorized security assessments. Nothing you enter here is transmitted to any server.' }),
        ]),
        el('div.btnrow', {}, [
          el('button.btn.btn--sm', { text: '⟳ Refresh', onClick: () => window.go('dashboard') }),
        ]),
      ]),

      el('div.grid.grid--4', { style: 'margin-bottom:16px' }, [
        stat(f.length, 'TOTAL FINDINGS'),
        stat(openCrit, 'HIGH / CRITICAL', openCrit ? 'var(--red)' : null),
        stat(pct + '%', 'OWASP COVERAGE'),
        stat(MODULES_COUNT, 'MODULES ONLINE'),
      ]),

      el('div.grid.grid--2', {}, [
        // Quick launch
        el('div.panel.panel--hud', {}, [
          el('div.panel__t', { text: 'QUICK LAUNCH' }),
          el('div.grid.grid--2', { style: 'gap:10px' },
            QUICK.map(q => {
              const b = el('div.row', { role: 'button', tabindex: '0', style: 'cursor:pointer' }, [
                el('span', { style: 'font-size:20px', text: q.ico }),
                el('div.row__main', {}, [el('p.row__t', { text: q.t }), el('p.row__s', { text: q.d })]),
                el('span.muted', { text: '⟶' }),
              ]);
              const go = () => window.go(q.id);
              b.addEventListener('click', go);
              b.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
              return b;
            })),
        ]),

        // Readiness
        el('div.panel.panel--hud', {}, [
          el('div.panel__t', { text: 'ENGAGEMENT READINESS' }),
          el('div.field', {}, [
            el('div', { style: 'display:flex;justify-content:space-between;margin-bottom:8px' }, [
              el('span.mono', { style: 'font-size:11px;color:var(--ink-dim)', text: 'OWASP METHODOLOGY' }),
              el('span.mono', { style: 'font-size:11px', text: done + ' / ' + (store.get('owasp:total', 0) || '—') }),
            ]),
            meter(pct),
          ]),
          el('div.kv', {}, [el('span.kv__k', { text: 'Session mode' }), el('span.kv__v', { style: 'color:var(--green)', text: 'ISOLATED / LOCAL' })]),
          el('div.kv', {}, [el('span.kv__k', { text: 'Data persistence' }), el('span.kv__v', { text: 'localStorage only' })]),
          el('div.kv', {}, [el('span.kv__k', { text: 'Platform' }), el('span.kv__v', { text: platform() })]),
          el('div.kv', {}, [el('span.kv__k', { text: 'Open findings' }), el('span.kv__v', { style: openCrit ? 'color:var(--amber)' : '', text: String(f.length) })]),
          el('p.note.note--warn', { html: '<strong>Scope reminder:</strong> only operate against assets covered by a signed rules-of-engagement / authorization.' }),
        ]),
      ]),

      // Activity log
      el('div.panel', { style: 'margin-top:16px' }, [
        el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
          el('div.panel__t', { style: 'margin:0', text: 'ACTIVITY LOG' }),
          el('button.btn.btn--sm.btn--ghost.btn--danger', { text: 'CLEAR', onClick: () => { clearLog(); } }),
        ]),
        el('div.log', { id: 'dash-log', style: 'margin-top:12px' }),
      ]),
    );

    renderLog();
    const h = () => renderLog();
    window.addEventListener('sentinel:log', h);
    // simple cleanup when navigating away
    clearInterval(logTimer);
  },
};

const MODULES_COUNT = 11;

function renderLog() {
  const box = document.getElementById('dash-log');
  if (!box) return;
  const list = getLog();
  box.innerHTML = '';
  if (!list.length) { box.append(el('div.empty', { text: 'NO ACTIVITY RECORDED' })); return; }
  list.slice(0, 40).forEach(e => box.append(
    el('div.log__line', {}, [
      el('span.log__t', { text: fmtTime(e.t) }),
      el('span.log__m', { html: e.m }),
    ])));
}

function stat(n, label, color) {
  return el('div.panel.stat', {}, [
    el('div.stat__n', { style: color ? `background:none;-webkit-text-fill-color:${color};color:${color}` : '', text: String(n) }),
    el('div.stat__l', { text: label }),
    el('svg.stat__spark', { width: '60', height: '22', viewBox: '0 0 60 22', html:
      '<polyline points="0,16 10,12 20,14 30,7 40,10 50,4 60,8" fill="none" stroke="var(--cyan)" stroke-width="1.5"/>' }),
  ]);
}
function meter(pct) {
  return el('div.meter', {}, [el('div.meter__f', { style: `width:${pct}%` })]);
}
function platform() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android';
  if (/iPhone|iPad|iPod/i.test(ua)) return 'iOS';
  if (/Mac/i.test(ua)) return 'macOS';
  if (/Win/i.test(ua)) return 'Windows';
  if (/Linux/i.test(ua)) return 'Linux';
  return 'Web';
}
