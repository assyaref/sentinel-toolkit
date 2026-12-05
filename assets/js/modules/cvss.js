import { el, copy, logEvent } from '../util.js';

const METRICS = [
  { k: 'AV', name: 'Attack Vector', opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { k: 'AC', name: 'Attack Complexity', opts: [['L', 'Low'], ['H', 'High']] },
  { k: 'PR', name: 'Privileges Required', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { k: 'UI', name: 'User Interaction', opts: [['N', 'None'], ['R', 'Required']] },
  { k: 'S', name: 'Scope', opts: [['U', 'Unchanged'], ['C', 'Changed']] },
  { k: 'C', name: 'Confidentiality', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { k: 'I', name: 'Integrity', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
  { k: 'A', name: 'Availability', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
];

const W = {
  AV: { N: .85, A: .62, L: .55, P: .2 },
  AC: { L: .77, H: .44 },
  UI: { N: .85, R: .62 },
  C: { H: .56, L: .22, N: 0 }, I: { H: .56, L: .22, N: 0 }, A: { H: .56, L: .22, N: 0 },
  PR_U: { N: .85, L: .62, H: .27 }, PR_C: { N: .85, L: .68, H: .5 },
};

let state = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };

export default {
  id: 'cvss', title: 'CVSS 3.1', icon: '📊',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'VULNERABILITY SCORING' }),
        el('h1.page__h', { text: 'CVSS v3.1 Base Score' }),
        el('p.page__desc', { text: 'Compute a Common Vulnerability Scoring System base score and vector string for your findings.' }),
      ])]),

      el('div.grid.grid--2', {}, [
        el('div.panel.panel--hud', { id: 'cv-metrics' }, [el('div.panel__t', { text: 'BASE METRICS' })]),
        el('div.panel.panel--hud', { style: 'position:sticky;top:0' }, [
          el('div.panel__t', { text: 'SCORE' }),
          el('div', { style: 'text-align:center;padding:8px 0' }, [
            el('div', { id: 'cv-num', style: 'font-family:var(--mono);font-size:68px;font-weight:700;line-height:1', text: '0.0' }),
            el('div', { id: 'cv-sev', style: 'margin-top:6px' }),
          ]),
          el('div.meter', { style: 'margin:14px 0' }, [el('div.meter__f', { id: 'cv-meter', style: 'width:0%' })]),
          el('div.field', { style: 'margin-top:8px' }, [
            el('label.field__l', { text: 'VECTOR STRING' }),
            el('div', { style: 'display:flex;gap:8px' }, [
              el('code.codebox', { id: 'cv-vec', style: 'flex:1;max-height:none;color:var(--cyan)' }),
              el('button.btn.btn--sm.btn--ghost', { text: '⧉', onClick: () => copy(document.getElementById('cv-vec').textContent) }),
            ]),
          ]),
          el('button.btn', { style: 'margin-top:12px;width:100%', text: '↪ SEND TO REPORT BUILDER', onClick: sendToReport }),
        ]),
      ]),
    );
    buildMetrics();
    compute();
  },
};

function buildMetrics() {
  const box = document.getElementById('cv-metrics');
  METRICS.forEach(m => {
    box.append(el('div.field', {}, [
      el('label.field__l', { text: m.name + ' (' + m.k + ')' }),
      el('div.seg', {}, m.opts.map(([v, l]) =>
        el('button', {
          class: state[m.k] === v ? 'active' : '', dataset: { k: m.k, v }, text: l,
          onClick: e => { state[m.k] = v; [...e.target.parentElement.children].forEach(b => b.classList.toggle('active', b === e.target)); compute(); },
        }))),
    ]));
  });
}

function roundup(x) { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; }

function compute() {
  const s = state;
  const prW = s.S === 'U' ? W.PR_U : W.PR_C;
  const iss = 1 - (1 - W.C[s.C]) * (1 - W.I[s.I]) * (1 - W.A[s.A]);
  const impact = s.S === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const expl = 8.22 * W.AV[s.AV] * W.AC[s.AC] * prW[s.PR] * W.UI[s.UI];
  let base;
  if (impact <= 0) base = 0;
  else base = roundup(Math.min(s.S === 'U' ? impact + expl : 1.08 * (impact + expl), 10));

  const [sev, col] = base === 0 ? ['NONE', 'var(--ink-dim)'] : base < 4 ? ['LOW', 'var(--cyan)'] : base < 7 ? ['MEDIUM', 'var(--amber)'] : base < 9 ? ['HIGH', 'var(--red)'] : ['CRITICAL', 'var(--red)'];

  document.getElementById('cv-num').textContent = base.toFixed(1);
  document.getElementById('cv-num').style.color = col;
  document.getElementById('cv-sev').innerHTML = '';
  document.getElementById('cv-sev').append(el('span.sev.sev--' + sev.toLowerCase(), { text: sev }));
  const mf = document.getElementById('cv-meter');
  mf.style.width = (base * 10) + '%';
  mf.className = 'meter__f' + (base >= 7 ? ' warn' : '');
  document.getElementById('cv-vec').textContent = `CVSS:3.1/AV:${s.AV}/AC:${s.AC}/PR:${s.PR}/UI:${s.UI}/S:${s.S}/C:${s.C}/I:${s.I}/A:${s.A}`;
  window._cvss = { base, sev, vector: document.getElementById('cv-vec').textContent };
}

function sendToReport() {
  import('../util.js').then(({ findings, logEvent, toast }) => {
    const c = window._cvss;
    const list = findings.all();
    list.unshift({
      id: 'f' + Date.now(), title: 'Finding scored ' + c.base.toFixed(1) + ' (' + c.sev + ')',
      severity: c.sev.toLowerCase(), cvss: c.vector, desc: 'CVSS vector: ' + c.vector, t: Date.now(),
    });
    findings.set(list);
    logEvent('CVSS result sent to report (<b>' + c.base.toFixed(1) + '</b>)');
    toast('Added to Report Builder', 'ok');
  });
}
