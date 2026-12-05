import { el, store, logEvent, toast } from '../util.js';

/* OWASP WSTG-inspired engagement checklist */
const PHASES = [
  ['Information Gathering', [
    'Fingerprint web server & technologies',
    'Enumerate subdomains & virtual hosts',
    'Review robots.txt, sitemap.xml, metafiles',
    'Identify entry points (params, headers, APIs)',
    'Map application & spider all content',
  ]],
  ['Configuration & Deployment', [
    'Test for default credentials & accounts',
    'Review HTTP methods (OPTIONS/PUT/DELETE)',
    'Check TLS/SSL configuration & ciphers',
    'Audit HTTP security headers',
    'Look for exposed admin/debug interfaces',
    'Check for backup & old files (.bak, ~)',
  ]],
  ['Authentication', [
    'Test for weak/guessable password policy',
    'Test account lockout & rate limiting',
    'Test for username enumeration',
    'Review password reset / recovery flow',
    'Check for credentials over unencrypted channel',
  ]],
  ['Authorization', [
    'Test for IDOR / object-level access',
    'Test vertical privilege escalation',
    'Test horizontal privilege escalation',
    'Test for forced browsing / missing func-level AC',
  ]],
  ['Session Management', [
    'Analyze cookie attributes (Secure/HttpOnly/SameSite)',
    'Test session fixation',
    'Test logout & session timeout',
    'Test for CSRF protections',
  ]],
  ['Input Validation', [
    'Test reflected & stored XSS',
    'Test SQL / NoSQL injection',
    'Test command injection',
    'Test LFI / path traversal',
    'Test SSRF',
    'Test for SSTI',
    'Test HTTP parameter pollution',
  ]],
  ['Error Handling & Crypto', [
    'Review error messages for info leakage',
    'Test for weak cryptographic storage',
    'Check for sensitive data in transit/at rest',
  ]],
  ['Business Logic & Client-side', [
    'Test business-logic flaws & workflow bypass',
    'Test file upload restrictions',
    'Review client-side controls & DOM sinks',
    'Test CORS misconfiguration',
  ]],
];

export default {
  id: 'methodology', title: 'Methodology', icon: '✅',
  render(root) {
    const all = PHASES.flatMap(([p, items]) => items.map((it, i) => p + '::' + i));
    store.set('owasp:total', all.length);
    const checks = store.get('owasp', {});
    const done = all.filter(id => checks[id]).length;

    root.append(
      el('div.page__head', {}, [
        el('div', {}, [
          el('div.kicker', { text: 'OWASP WSTG ENGAGEMENT' }),
          el('h1.page__h', { text: 'Testing Methodology' }),
          el('p.page__desc', { text: 'Track coverage across the web security testing checklist. Progress is saved on this device.' }),
        ]),
        el('div.btnrow', {}, [
          el('button.btn.btn--sm.btn--ghost.btn--danger', { text: 'RESET', onClick: () => { store.set('owasp', {}); window.dispatchEvent(new CustomEvent('sentinel:owasp')); window.go('methodology'); logEvent('Reset methodology checklist'); } }),
        ]),
      ]),

      el('div.panel', { style: 'margin-bottom:16px' }, [
        el('div', { style: 'display:flex;justify-content:space-between;margin-bottom:8px' }, [
          el('span.mono', { style: 'font-size:12px;color:var(--ink-dim)', text: 'OVERALL COVERAGE' }),
          el('span.mono', { id: 'mt-count', style: 'font-size:12px', text: done + ' / ' + all.length }),
        ]),
        el('div.meter', {}, [el('div.meter__f', { id: 'mt-meter', style: 'width:' + Math.round(done / all.length * 100) + '%' })]),
      ]),

      ...PHASES.map(([phase, items]) => {
        const phaseDone = items.filter((_, i) => checks[phase + '::' + i]).length;
        return el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
          el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
            el('div.panel__t', { style: 'margin:0', text: phase }),
            el('span.tag', { id: 'ph-' + slug(phase), text: phaseDone + '/' + items.length }),
          ]),
          el('div.list', { style: 'margin-top:12px' },
            items.map((label, i) => {
              const id = phase + '::' + i;
              const lab = el('label.check' + (checks[id] ? ' done' : ''), {}, [
                el('input', { type: 'checkbox', checked: !!checks[id] }),
                el('div.row__main', {}, [el('p.check__t', { text: label })]),
              ]);
              lab.querySelector('input').addEventListener('change', e => toggle(id, e.target.checked, lab, phase, items.length));
              return lab;
            })),
        ]);
      }),
    );
  },
};

function toggle(id, val, labelEl, phase, phaseTotal) {
  const checks = store.get('owasp', {});
  checks[id] = val; store.set('owasp', checks);
  labelEl.classList.toggle('done', val);
  const all = store.get('owasp:total', 1);
  const done = Object.values(checks).filter(Boolean).length;
  document.getElementById('mt-count').textContent = done + ' / ' + all;
  document.getElementById('mt-meter').style.width = Math.round(done / all * 100) + '%';
  const phaseDone = Object.keys(checks).filter(k => k.startsWith(phase + '::') && checks[k]).length;
  const chip = document.getElementById('ph-' + slug(phase));
  if (chip) { chip.textContent = phaseDone + '/' + phaseTotal; chip.className = 'tag' + (phaseDone === phaseTotal ? ' tag--ok' : ''); }
  window.dispatchEvent(new CustomEvent('sentinel:owasp'));
}
const slug = s => s.toLowerCase().replace(/[^a-z]+/g, '-');
