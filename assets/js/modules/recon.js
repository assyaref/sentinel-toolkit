import { el, copy, logEvent, esc } from '../util.js';

const RECORD_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME'];

export default {
  id: 'recon', title: 'Recon', icon: '🎯',
  render(root) {
    root.append(
      head('TARGET RECONNAISSANCE', 'Recon',
        'Parse a target URL and resolve public DNS records over DNS-over-HTTPS (Cloudflare). Passive, read-only OSINT on infrastructure you are authorized to assess.'),

      el('div.panel.panel--hud', {}, [
        el('div.panel__t', { text: 'TARGET INPUT' }),
        el('div.field', {}, [
          el('label.field__l', { text: 'URL OR HOSTNAME' }),
          el('input.input', { id: 'rc-in', placeholder: 'https://example.com/path?q=1  ·  or  example.com', spellcheck: 'false' }),
        ]),
        el('div.btnrow', {}, [
          el('button.btn.btn--primary', { text: '▶ RUN RECON', onClick: run }),
          el('button.btn.btn--ghost', { text: 'CLEAR', onClick: () => { document.getElementById('rc-in').value = ''; document.getElementById('rc-out').innerHTML = ''; } }),
        ]),
      ]),

      el('div.grid.grid--2', { id: 'rc-out', style: 'margin-top:16px' }),

      el('p.note', { html: 'DNS queries go to <code>cloudflare-dns.com</code> over HTTPS. Reading HTTP response headers cross-origin is blocked by browser CORS — capture them with <code>curl -I</code> or DevTools and paste into the <b>Header Audit</b> module.' }),
    );
    document.getElementById('rc-in').addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
  },
};

function head(kick, title, desc) {
  return el('div.page__head', {}, [el('div', {}, [
    el('div.kicker', { text: kick }), el('h1.page__h', { text: title }), el('p.page__desc', { text: desc }),
  ])]);
}

async function run() {
  const raw = document.getElementById('rc-in').value.trim();
  const out = document.getElementById('rc-out');
  out.innerHTML = '';
  if (!raw) return;

  let host, parsed;
  try {
    const u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : 'https://' + raw);
    host = u.hostname; parsed = u;
  } catch { out.append(el('div.panel', {}, [el('div.empty', { text: 'INVALID TARGET' })])); return; }

  logEvent(`Recon run on <b>${esc(host)}</b>`);

  // Panel 1 — URL breakdown
  const params = [...parsed.searchParams.entries()];
  out.append(el('div.panel', {}, [
    el('div.panel__t', { text: 'TARGET BREAKDOWN' }),
    kv('Scheme', parsed.protocol.replace(':', '')),
    kv('Host', parsed.hostname),
    kv('Port', parsed.port || (parsed.protocol === 'https:' ? '443 (default)' : parsed.protocol === 'http:' ? '80 (default)' : '—')),
    kv('Path', parsed.pathname || '/'),
    kv('Query params', params.length ? String(params.length) : '0'),
    kv('TLS', parsed.protocol === 'https:' ? '✔ HTTPS' : '✘ cleartext HTTP'),
    ...(params.length ? [el('div', { style: 'margin-top:10px' }, params.map(([k, v]) =>
      el('div.kv', {}, [el('span.kv__k', { text: k }), el('span.kv__v', { text: v })])))] : []),
    parsed.protocol === 'http:' ? el('p.note.note--warn', { text: 'Target uses cleartext HTTP — traffic is interceptable.' }) : null,
  ]));

  // Panel 2 — DNS
  const dnsPanel = el('div.panel.panel--hud', {}, [
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
      el('div.panel__t', { style: 'margin:0', text: 'DNS RECORDS (DoH)' }),
      el('span.tag.tag--info', { text: host }),
    ]),
    el('div', { id: 'rc-dns', style: 'margin-top:12px' }, [el('div.empty', { text: 'RESOLVING…' })]),
  ]);
  out.append(dnsPanel);

  const results = {};
  await Promise.all(RECORD_TYPES.map(async t => { results[t] = await doh(host, t); }));

  const dnsBox = document.getElementById('rc-dns');
  dnsBox.innerHTML = '';
  let any = false;
  for (const t of RECORD_TYPES) {
    const recs = results[t];
    if (!recs || !recs.length) continue;
    any = true;
    dnsBox.append(el('div', { style: 'margin-bottom:10px' }, [
      el('div', { style: 'display:flex;align-items:center;gap:8px;margin-bottom:6px' }, [
        el('span.sev.sev--low', { text: t }),
        el('span.muted', { style: 'font-size:11px', text: recs.length + ' record' + (recs.length > 1 ? 's' : '') }),
      ]),
      ...recs.map(r => {
        const row = el('div.row', {}, [
          el('code.row__main', { style: 'font-family:var(--mono);font-size:12.5px;color:var(--green);word-break:break-all', text: r }),
          el('button.btn.btn--sm.btn--ghost', { text: '⧉', title: 'Copy', onClick: () => copy(r) }),
        ]);
        return row;
      }),
    ]));
  }
  if (!any) dnsBox.append(el('div.empty', { text: 'NO PUBLIC RECORDS RESOLVED' }));
}

async function doh(name, type) {
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { accept: 'application/dns-json' } });
    const json = await res.json();
    if (!json.Answer) return [];
    return json.Answer
      .filter(a => rtype(a.type) === type || type === 'CNAME')
      .map(a => type === 'TXT' ? a.data.replace(/^"|"$/g, '') : a.data);
  } catch { return []; }
}
function rtype(n) { return ({ 1: 'A', 28: 'AAAA', 15: 'MX', 16: 'TXT', 2: 'NS', 5: 'CNAME' })[n] || String(n); }

function kv(k, v) { return el('div.kv', {}, [el('span.kv__k', { text: k }), el('span.kv__v', { text: v })]); }
