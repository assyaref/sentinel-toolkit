import { el, logEvent } from '../util.js';

const COMMON = ['password', '123456', 'qwerty', 'admin', 'letmein', 'welcome', 'monkey', 'dragon', 'iloveyou', 'abc123', 'root', 'toor', 'pass', '111111', 'changeme'];
const GUESSES = { online: 100, throttled: 1e4, offlineSlow: 1e6, offlineFast: 1e10, gpuArray: 1e12 };

export default {
  id: 'password', title: 'Password Lab', icon: '🔓',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'CREDENTIAL STRENGTH' }),
        el('h1.page__h', { text: 'Password & Entropy Lab' }),
        el('p.page__desc', { text: 'Estimate password entropy and brute-force resistance. Analysis is local — never type a production password you still rely on.' }),
      ])]),

      el('div.panel.panel--hud', {}, [
        el('div.field', {}, [
          el('label.field__l', { text: 'CANDIDATE PASSWORD' }),
          el('div', { style: 'display:flex;gap:10px' }, [
            el('input.input', { id: 'pw-in', type: 'password', placeholder: 'enter candidate…', spellcheck: 'false', autocomplete: 'off', oninput: run }),
            el('button.btn', { id: 'pw-eye', text: '👁', title: 'Show/Hide', onClick: () => { const i = document.getElementById('pw-in'); i.type = i.type === 'password' ? 'text' : 'password'; } }),
          ]),
        ]),
        el('div', { style: 'margin:6px 0 4px;display:flex;justify-content:space-between;align-items:center' }, [
          el('span.mono', { id: 'pw-label', style: 'font-size:13px;letter-spacing:.1em;color:var(--ink-dim)', text: 'AWAITING INPUT' }),
          el('span.mono', { id: 'pw-bits', style: 'font-size:13px', text: '0 bits' }),
        ]),
        el('div.meter', {}, [el('div.meter__f', { id: 'pw-meter', style: 'width:0%' })]),
      ]),

      el('div.grid.grid--2', { style: 'margin-top:16px' }, [
        el('div.panel', {}, [el('div.panel__t', { text: 'COMPOSITION' }), el('div', { id: 'pw-comp' }, [el('div.empty', { text: '—' })])]),
        el('div.panel', {}, [el('div.panel__t', { text: 'TIME TO CRACK (EST.)' }), el('div', { id: 'pw-crack' }, [el('div.empty', { text: '—' })])]),
      ]),
      el('div.panel', { style: 'margin-top:16px' }, [el('div.panel__t', { text: 'WEAKNESS CHECKS' }), el('div.list', { id: 'pw-checks' }, [el('div.empty', { text: '—' })])]),
    );
  },
};

function analyze(pw) {
  let pool = 0;
  const has = { lower: /[a-z]/.test(pw), upper: /[A-Z]/.test(pw), digit: /[0-9]/.test(pw), symbol: /[^a-zA-Z0-9]/.test(pw), space: /\s/.test(pw) };
  if (has.lower) pool += 26;
  if (has.upper) pool += 26;
  if (has.digit) pool += 10;
  if (has.symbol) pool += 33;
  if (has.space) pool += 1;
  const bits = pw.length ? +(pw.length * Math.log2(pool || 1)).toFixed(1) : 0;
  return { pool, bits, has };
}

function run() {
  const pw = document.getElementById('pw-in').value;
  const { pool, bits, has } = analyze(pw);

  // rating
  const ratings = [[28, 'VERY WEAK', 'var(--red)'], [40, 'WEAK', 'var(--red)'], [60, 'FAIR', 'var(--amber)'], [80, 'STRONG', 'var(--green)'], [Infinity, 'VERY STRONG', 'var(--green)']];
  const r = ratings.find(x => bits < x[0]);
  const pct = Math.min(100, Math.round((bits / 100) * 100));
  const label = document.getElementById('pw-label'), meter = document.getElementById('pw-meter');
  label.textContent = pw ? r[1] : 'AWAITING INPUT'; label.style.color = pw ? r[2] : 'var(--ink-dim)';
  document.getElementById('pw-bits').textContent = bits + ' bits';
  meter.style.width = pct + '%';
  meter.className = 'meter__f' + (bits < 60 ? ' warn' : '');

  // composition
  const comp = document.getElementById('pw-comp'); comp.innerHTML = '';
  comp.append(
    kv('Length', String(pw.length)),
    kv('Character pool', pool + ' symbols'),
    kv('Entropy', bits + ' bits'),
    el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;margin-top:10px' },
      [['lower', 'a-z'], ['upper', 'A-Z'], ['digit', '0-9'], ['symbol', '!@#'], ['space', '␣']].map(([k, l]) =>
        el('span.tag.tag--' + (has[k] ? 'ok' : 'info'), { style: has[k] ? '' : 'opacity:.4', text: (has[k] ? '✔ ' : '· ') + l }))),
  );

  // crack time
  const combos = Math.pow(pool || 1, pw.length); // worst case
  const crack = document.getElementById('pw-crack'); crack.innerHTML = '';
  if (!pw) { crack.append(el('div.empty', { text: '—' })); }
  else {
    const scenarios = [
      ['Online (throttled, 100/s)', GUESSES.online],
      ['Online (no throttle, 10k/s)', GUESSES.throttled],
      ['Offline slow hash (1M/s)', GUESSES.offlineSlow],
      ['Offline fast hash (10B/s)', GUESSES.offlineFast],
      ['GPU cluster (1T/s)', GUESSES.gpuArray],
    ];
    scenarios.forEach(([l, g]) => {
      const secs = combos / 2 / g; // average = half the space
      crack.append(el('div.kv', {}, [el('span.kv__k', { text: l }), el('span.kv__v', { style: 'color:' + colForTime(secs), text: humanTime(secs) })]));
    });
  }

  // checks
  const checks = document.getElementById('pw-checks'); checks.innerHTML = '';
  if (!pw) { checks.append(el('div.empty', { text: '—' })); return; }
  const found = [];
  const lower = pw.toLowerCase();
  if (pw.length < 12) found.push(['warn', 'Under 12 characters — modern minimum is 12–16+']);
  if (COMMON.some(c => lower.includes(c))) found.push(['bad', 'Contains a common/breached password token']);
  if (/(.)\1{2,}/.test(pw)) found.push(['warn', 'Repeated character runs (e.g. aaa, 111)']);
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwerty|asdf)/i.test(pw)) found.push(['warn', 'Sequential/keyboard pattern detected']);
  if (/^\d+$/.test(pw)) found.push(['bad', 'Digits only — trivially brute-forced']);
  if (/^[a-z]+$/i.test(pw)) found.push(['warn', 'Letters only — add digits & symbols']);
  if (/(19|20)\d{2}/.test(pw)) found.push(['warn', 'Looks like it contains a year']);
  if (!found.length) found.push(['ok', 'No common weakness patterns detected']);
  found.forEach(([c, m]) => checks.append(el('div.row', {}, [
    el('span.tag.tag--' + c, { text: c === 'ok' ? 'PASS' : c === 'bad' ? 'RISK' : 'WARN' }),
    el('div.row__main', {}, [el('p.row__s', { text: m })]),
  ])));
  logEvent('Analyzed password strength');
}

function kv(k, v) { return el('div.kv', {}, [el('span.kv__k', { text: k }), el('span.kv__v', { text: v })]); }
function humanTime(s) {
  if (s < 1) return 'instant';
  const u = [['century', 3.15e9], ['year', 3.15e7], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  for (const [n, sec] of u) { if (s >= sec) { const v = s / sec; return (v > 1e6 ? v.toExponential(1) : Math.round(v).toLocaleString()) + ' ' + n + (Math.round(v) !== 1 ? 's' : ''); } }
  return '< 1 second';
}
function colForTime(s) { return s < 3600 ? 'var(--red)' : s < 3.15e7 ? 'var(--amber)' : 'var(--green)'; }
