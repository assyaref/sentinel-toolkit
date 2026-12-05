import { el, copy, b64decodeUtf8, logEvent } from '../util.js';

const SAMPLE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFnZW50IiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE5MDAwMDAwMDB9.signature_not_verified';

const TIME_CLAIMS = { exp: 'Expires', iat: 'Issued at', nbf: 'Not before' };

export default {
  id: 'jwt', title: 'JWT Inspector', icon: '🔑',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'TOKEN FORENSICS' }),
        el('h1.page__h', { text: 'JWT Inspector' }),
        el('p.page__desc', { text: 'Decode a JSON Web Token into its header and claims. Decoding happens locally — the signature is NOT verified (that needs the secret/key).' }),
      ])]),

      el('div.panel.panel--hud', {}, [
        el('div.panel__t', { text: 'TOKEN' }),
        el('textarea.textarea', { id: 'jw-in', placeholder: 'eyJ...  .  eyJ...  .  signature', spellcheck: 'false', oninput: run }),
        el('div.btnrow', { style: 'margin-top:10px' }, [
          el('button.btn.btn--ghost', { text: 'LOAD SAMPLE', onClick: () => { document.getElementById('jw-in').value = SAMPLE; run(); } }),
          el('button.btn.btn--ghost', { text: 'CLEAR', onClick: () => { document.getElementById('jw-in').value = ''; run(); } }),
        ]),
      ]),

      el('div.grid.grid--2', { id: 'jw-out', style: 'margin-top:16px' }),
      el('p.note.note--warn', { html: '<strong>Security check:</strong> if <code>alg</code> is <code>none</code> or a token is accepted with a swapped algorithm, that is a critical vulnerability.' }),
    );
  },
};

function run() {
  const raw = (document.getElementById('jw-in').value || '').trim();
  const out = document.getElementById('jw-out');
  out.innerHTML = '';
  if (!raw) return;
  const parts = raw.split('.');
  if (parts.length < 2) { out.append(el('div.panel', {}, [el('div.empty', { text: 'NOT A VALID JWT (need header.payload.signature)' })])); return; }

  let header, payload;
  try { header = JSON.parse(b64decodeUtf8(parts[0])); } catch { header = null; }
  try { payload = JSON.parse(b64decodeUtf8(parts[1])); } catch { payload = null; }

  out.append(section('HEADER', header, parts[0]));
  out.append(section('PAYLOAD', payload, parts[1]));

  // alg warning
  const alg = header && String(header.alg || '').toLowerCase();
  if (alg === 'none' || alg === '') {
    out.append(el('div.panel.span-2', {}, [el('p.note.note--warn', { html: '⚠ <strong>alg: none</strong> — token claims no signature. Reject these server-side.' })]));
  }

  // expiry status
  if (payload) {
    const rows = [];
    for (const [k, label] of Object.entries(TIME_CLAIMS)) {
      if (payload[k] != null) {
        const d = new Date(payload[k] * 1000);
        rows.push([label, d.toISOString().replace('T', ' ').slice(0, 19) + 'Z', k]);
      }
    }
    if (payload.exp != null) {
      const expired = Date.now() > payload.exp * 1000;
      out.append(el('div.panel.span-2', {}, [
        el('div.panel__t', { text: 'TEMPORAL CLAIMS' }),
        ...rows.map(([l, v]) => el('div.kv', {}, [el('span.kv__k', { text: l }), el('span.kv__v', { text: v })])),
        el('div.kv', {}, [el('span.kv__k', { text: 'Current status' }),
          el('span.kv__v', {}, [el('span.sev.sev--' + (expired ? 'high' : 'low'), { text: expired ? 'EXPIRED' : 'ACTIVE' })])]),
      ]));
    }
  }
  logEvent('Decoded JWT');
}

function section(title, obj, rawPart) {
  const pretty = obj ? JSON.stringify(obj, null, 2) : '⚠ could not decode segment';
  return el('div.panel.panel--hud', {}, [
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
      el('div.panel__t', { style: 'margin:0', text: title }),
      el('button.btn.btn--sm.btn--ghost', { text: '⧉', onClick: () => copy(pretty) }),
    ]),
    el('div.codebox', { style: 'margin-top:10px', text: pretty }),
  ]);
}
