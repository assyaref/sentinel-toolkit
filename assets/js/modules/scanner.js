import { el, logEvent, esc, findings, toast } from '../util.js';

const SUBS = ['www', 'mail', 'remote', 'blog', 'webmail', 'server', 'ns1', 'ns2', 'smtp', 'secure',
  'vpn', 'api', 'dev', 'staging', 'test', 'portal', 'admin', 'm', 'shop', 'ftp', 'cpanel', 'whm',
  'autodiscover', 'mx', 'email', 'cloud', 'git', 'gitlab', 'jenkins', 'jira', 'confluence', 'app',
  'dashboard', 'beta', 'demo', 'cdn', 'static', 'assets', 'img', 'media', 'files', 'docs', 'support',
  'status', 'monitor', 'grafana', 'kibana', 'db', 'sql', 'phpmyadmin', 'internal'];

export default {
  id: 'scanner', title: 'Scanner', icon: '📡',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'HOST & SURFACE DISCOVERY' }),
        el('h1.page__h', { text: 'Vulnerability Scanner' }),
        el('p.page__desc', { text: 'Enumerate subdomains and audit DNS/email security posture (DoH). For deep host scanning — ports, services, TLS, exposed paths — use the SENTINEL CLI (sentinel scan <host>).' }),
      ])]),

      el('p.note.note--warn', { html: '<strong>Authorized use only.</strong> Browsers cannot open raw sockets, so port/service scanning lives in the CLI. This module performs passive DNS-based discovery.' }),

      el('div.panel.panel--hud', {}, [
        el('div.panel__t', { text: 'TARGET DOMAIN' }),
        el('div.field', {}, [
          el('label.field__l', { text: 'APEX DOMAIN' }),
          el('input.input', { id: 'sc-in', placeholder: 'example.com', spellcheck: 'false' }),
        ]),
        el('div.btnrow', {}, [
          el('button.btn.btn--primary', { text: '▶ RUN SCAN', onClick: run }),
          el('button.btn.btn--ghost', { text: 'CLEAR', onClick: () => { document.getElementById('sc-in').value = ''; document.getElementById('sc-out').innerHTML = ''; } }),
        ]),
        el('div', { style: 'margin-top:12px' }, [
          el('div', { style: 'display:flex;justify-content:space-between;margin-bottom:6px' }, [
            el('span.mono', { id: 'sc-prog-l', style: 'font-size:11px;color:var(--ink-dim)', text: 'IDLE' }),
            el('span.mono', { id: 'sc-prog-n', style: 'font-size:11px', text: '' }),
          ]),
          el('div.meter', {}, [el('div.meter__f', { id: 'sc-prog', style: 'width:0%' })]),
        ]),
      ]),

      el('div', { id: 'sc-out', style: 'margin-top:16px' }),
    );
    document.getElementById('sc-in').addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
  },
};

async function doh(name, type) {
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
    const j = await res.json();
    return (j.Answer || []).map(a => type === 'TXT' ? a.data.replace(/^"|"$/g, '').replace(/"\s+"/g, '') : a.data);
  } catch { return []; }
}

function setProgress(label, pct) {
  document.getElementById('sc-prog-l').textContent = label;
  document.getElementById('sc-prog-n').textContent = pct + '%';
  document.getElementById('sc-prog').style.width = pct + '%';
}

async function run() {
  const domain = (document.getElementById('sc-in').value || '').trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const out = document.getElementById('sc-out');
  out.innerHTML = '';
  if (!domain) return;
  logEvent('Scanner run on <b>' + esc(domain) + '</b>');
  const scanFindings = [];

  /* ---- subdomain enumeration ---- */
  setProgress('ENUMERATING SUBDOMAINS', 5);
  const live = [];
  let done = 0;
  const batch = 6;
  for (let i = 0; i < SUBS.length; i += batch) {
    await Promise.all(SUBS.slice(i, i + batch).map(async sub => {
      const host = sub + '.' + domain;
      const a = await doh(host, 'A');
      const cname = a.length ? [] : await doh(host, 'CNAME');
      if (a.length || cname.length) live.push({ host, addr: a.length ? a : cname, cname: !a.length });
      done++;
      setProgress('ENUMERATING SUBDOMAINS', 5 + Math.round((done / SUBS.length) * 55));
    }));
  }
  live.sort((x, y) => x.host.localeCompare(y.host));

  out.append(el('div.panel.panel--hud', {}, [
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
      el('div.panel__t', { style: 'margin:0', text: 'SUBDOMAINS DISCOVERED' }),
      el('span.tag.tag--info', { text: live.length + ' live' }),
    ]),
    el('div.list', { style: 'margin-top:12px' },
      live.length ? live.map(s => el('div.row', {}, [
        el('span.tag.tag--ok', { style: 'flex:none', text: s.cname ? 'CNAME' : 'A' }),
        el('div.row__main', {}, [el('p.row__t', { text: s.host }), el('p.row__s', { style: 'color:var(--green)', text: s.addr.join(', ') })]),
      ])) : [el('div.empty', { text: 'NO COMMON SUBDOMAINS RESOLVED' })]),
  ]));
  if (live.some(s => /dev|staging|test|beta|demo|internal/.test(s.host)))
    scanFindings.push({ severity: 'low', title: 'Non-production subdomain exposed publicly', desc: 'Found dev/staging/test host(s): ' + live.filter(s => /dev|staging|test|beta|demo|internal/.test(s.host)).map(s => s.host).join(', ') });

  /* ---- DNS / email security audit ---- */
  setProgress('AUDITING DNS SECURITY', 65);
  const txt = await doh(domain, 'TXT');
  const spf = txt.find(t => /v=spf1/i.test(t));
  const dmarcTxt = await doh('_dmarc.' + domain, 'TXT');
  const dmarc = dmarcTxt.find(t => /v=DMARC1/i.test(t));
  const caa = await doh(domain, 'CAA');
  const mx = await doh(domain, 'MX');
  setProgress('AUDITING DNS SECURITY', 80);
  const ds = await doh(domain, 'DS');
  const dnskey = ds.length ? [] : await doh(domain, 'DNSKEY');
  // wildcard check
  const rnd = 'zz' + Math.random().toString(36).slice(2, 10) + '.' + domain;
  const wildcard = (await doh(rnd, 'A')).length > 0;
  setProgress('COMPILING', 95);

  const checks = [];
  const push = (label, ok, sev, detail, findingTitle) => {
    checks.push({ label, ok, sev, detail });
    if (!ok && findingTitle) scanFindings.push({ severity: sev, title: findingTitle, desc: detail });
  };

  push('SPF record', !!spf, 'medium', spf ? spf : 'no SPF record — domain can be spoofed in email', spf ? null : 'Missing SPF record (email spoofing risk)');
  if (spf && /[~+]all/.test(spf) && !/-all/.test(spf)) push('SPF policy', false, 'low', 'SPF uses ~all/+all (soft/neutral) instead of -all', 'Weak SPF policy (not -all)');
  push('DMARC record', !!dmarc, 'medium', dmarc ? dmarc : 'no DMARC — no policy for spoofed mail', dmarc ? null : 'Missing DMARC record (email spoofing risk)');
  if (dmarc && /p=none/i.test(dmarc)) push('DMARC policy', false, 'low', 'DMARC p=none only monitors; use quarantine/reject', 'DMARC policy set to p=none');
  push('DNSSEC', ds.length > 0 || dnskey.length > 0, 'low', (ds.length || dnskey.length) ? 'signed' : 'not signed — DNS responses can be tampered', (ds.length || dnskey.length) ? null : 'DNSSEC not enabled');
  push('CAA record', caa.length > 0, 'info', caa.length ? caa.join(', ') : 'no CAA — any CA may issue certs for this domain', null);
  push('MX record', mx.length > 0, 'info', mx.length ? mx.join(', ') : 'no MX record', null);
  if (wildcard) push('Wildcard DNS', false, 'info', 'wildcard *.' + domain + ' resolves — subdomain results may be inflated', null);

  out.append(el('div.panel.panel--hud', { style: 'margin-top:16px' }, [
    el('div.panel__t', { text: 'DNS / EMAIL SECURITY' }),
    el('div.list', {}, checks.map(c => el('div.row', {}, [
      el('span.tag.tag--' + (c.ok ? 'ok' : c.sev === 'info' ? 'info' : c.sev === 'medium' ? 'bad' : 'warn'), { style: 'flex:none', text: c.ok ? 'PASS' : c.sev === 'info' ? 'INFO' : 'FAIL' }),
      el('div.row__main', {}, [el('p.row__t', { text: c.label }), el('p.row__s', { text: c.detail })]),
    ]))),
  ]));

  /* ---- findings summary + send to report ---- */
  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  scanFindings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
  out.append(el('div.panel', { style: 'margin-top:16px' }, [
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
      el('div.panel__t', { style: 'margin:0', text: 'FINDINGS  (' + scanFindings.length + ')' }),
      scanFindings.length ? el('button.btn.btn--sm', { text: '↪ SEND ALL TO REPORT', onClick: () => sendAll(scanFindings, domain) }) : null,
    ]),
    el('div.list', { style: 'margin-top:12px' },
      scanFindings.length ? scanFindings.map(f => el('div.row', { style: 'align-items:flex-start' }, [
        el('span.sev.sev--' + f.severity, { style: 'flex:none;margin-top:2px', text: f.severity.toUpperCase() }),
        el('div.row__main', {}, [el('p.row__t', { text: f.title }), el('p.row__s', { text: f.desc })]),
      ])) : [el('div.empty', { text: 'NO ISSUES FROM PASSIVE CHECKS' })]),
  ]));

  setProgress('COMPLETE', 100);
}

function sendAll(list, domain) {
  const existing = findings.all();
  list.forEach(f => existing.unshift({ id: 'f' + Date.now() + Math.random().toString(36).slice(2, 6), title: f.title, severity: f.severity, asset: domain, desc: f.desc, t: Date.now() }));
  findings.set(existing);
  logEvent(list.length + ' scanner finding(s) sent to report');
  toast(list.length + ' findings added to Report Builder', 'ok');
}
