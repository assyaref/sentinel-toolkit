import { el, copy, toHex, te, b64encodeUtf8, b64decodeUtf8, logEvent } from '../util.js';

/* ---- transforms ---- */
const T = {
  base64: { enc: b64encodeUtf8, dec: b64decodeUtf8 },
  url: { enc: s => encodeURIComponent(s), dec: s => decodeURIComponent(s) },
  hex: { enc: s => [...te.encode(s)].map(b => b.toString(16).padStart(2, '0')).join(''), dec: s => new TextDecoder().decode(Uint8Array.from(s.replace(/[^0-9a-f]/gi, '').match(/../g) || [], h => parseInt(h, 16))) },
  html: { enc: s => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])), dec: s => { const d = document.createElement('textarea'); d.innerHTML = s; return d.value; } },
  rot13: { enc: s => s.replace(/[a-z]/gi, c => { const base = c <= 'Z' ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - base + 13) % 26 + base); }), dec: null },
  binary: { enc: s => [...te.encode(s)].map(b => b.toString(2).padStart(8, '0')).join(' '), dec: s => new TextDecoder().decode(Uint8Array.from(s.trim().split(/\s+/), b => parseInt(b, 2))) },
};
T.rot13.dec = T.rot13.enc; // symmetric

const CODECS = [['base64', 'Base64'], ['url', 'URL'], ['hex', 'Hex'], ['html', 'HTML Entities'], ['rot13', 'ROT13'], ['binary', 'Binary']];
const HASHES = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];

export default {
  id: 'crypto', title: 'Crypto Lab', icon: '🔐',
  render(root) {
    root.append(
      el('div.page__head', {}, [el('div', {}, [
        el('div.kicker', { text: 'TRANSFORM & DIGEST' }),
        el('h1.page__h', { text: 'Crypto Lab' }),
        el('p.page__desc', { text: 'Encode/decode data and compute cryptographic digests locally with the Web Crypto API.' }),
      ])]),

      el('div.grid.grid--2', {}, [
        // Codec
        el('div.panel.panel--hud', {}, [
          el('div.panel__t', { text: 'ENCODER / DECODER' }),
          el('select.select', { id: 'cx-codec', style: 'margin-bottom:12px' },
            CODECS.map(([v, l]) => el('option', { value: v, text: l }))),
          el('div.field', {}, [el('label.field__l', { text: 'INPUT' }),
            el('textarea.textarea', { id: 'cx-in', placeholder: 'text to transform…', spellcheck: 'false' })]),
          el('div.btnrow', {}, [
            el('button.btn.btn--primary', { text: '▶ ENCODE', onClick: () => xform('enc') }),
            el('button.btn', { text: '◀ DECODE', onClick: () => xform('dec') }),
            el('button.btn.btn--ghost', { text: '⇅ SWAP', onClick: swap }),
          ]),
          el('div.field', { style: 'margin-top:14px' }, [
            el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
              el('label.field__l', { text: 'OUTPUT' }),
              el('button.btn.btn--sm.btn--ghost', { text: '⧉ COPY', onClick: () => copy(document.getElementById('cx-out').textContent) }),
            ]),
            el('div.codebox.out', { id: 'cx-out' }),
          ]),
        ]),

        // Hash
        el('div.panel.panel--hud', {}, [
          el('div.panel__t', { text: 'HASH / DIGEST' }),
          el('div.field', {}, [el('label.field__l', { text: 'INPUT' }),
            el('textarea.textarea', { id: 'hx-in', placeholder: 'text to hash…', spellcheck: 'false', oninput: hashAll })]),
          el('div.list', { id: 'hx-out', style: 'margin-top:4px' },
            HASHES.map(a => el('div.row', {}, [
              el('span.tag.tag--info', { style: 'flex:none', text: a }),
              el('code.row__main', { id: 'hx-' + a, style: 'font-family:var(--mono);font-size:11.5px;color:var(--green);word-break:break-all;user-select:text', text: '—' }),
              el('button.btn.btn--sm.btn--ghost', { text: '⧉', onClick: () => copy(document.getElementById('hx-' + a).textContent) }),
            ]))),
          el('p.note', { html: 'Digests computed via <code>crypto.subtle</code>. MD5 is intentionally omitted (broken & not in WebCrypto).' }),
        ]),
      ]),
    );
  },
};

function xform(dir) {
  const codec = document.getElementById('cx-codec').value;
  const input = document.getElementById('cx-in').value;
  const out = document.getElementById('cx-out');
  try {
    const fn = T[codec][dir];
    if (!fn) throw new Error('operation unavailable');
    out.textContent = fn(input);
    out.style.color = 'var(--green)';
  } catch (e) { out.textContent = '⚠ ' + e.message; out.style.color = 'var(--red)'; }
}
function swap() {
  const inp = document.getElementById('cx-in'), out = document.getElementById('cx-out');
  inp.value = out.textContent; out.textContent = '';
}

async function hashAll() {
  const input = document.getElementById('hx-in').value;
  if (!input) { HASHES.forEach(a => document.getElementById('hx-' + a).textContent = '—'); return; }
  const data = te.encode(input);
  for (const algo of HASHES) {
    try {
      const buf = await crypto.subtle.digest(algo, data);
      document.getElementById('hx-' + algo).textContent = toHex(buf);
    } catch { document.getElementById('hx-' + algo).textContent = '⚠ unsupported'; }
  }
  logEvent('Computed digests');
}
