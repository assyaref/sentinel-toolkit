/* SENTINEL — shared utilities */

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

/** Tiny hyperscript helper. el('div.foo', {id:'x'}, [child, 'text']) */
export function el(spec, props = {}, children = []) {
  const [tag, ...cls] = spec.split('.');
  const node = document.createElement(tag || 'div');
  if (cls.length) node.className = cls.join(' ');
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'html') node.innerHTML = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k in node && k !== 'list') { try { node[k] = v; } catch { node.setAttribute(k, v); } }
    else node.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c == null || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

export const esc = (s = '') => String(s).replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---- persistence ---- */
const NS = 'sentinel:';
export const store = {
  get(k, def) { try { const v = localStorage.getItem(NS + k); return v == null ? def : JSON.parse(v); } catch { return def; } },
  set(k, v) { try { localStorage.setItem(NS + k, JSON.stringify(v)); } catch {} },
  del(k) { try { localStorage.removeItem(NS + k); } catch {} },
};

/* ---- toast ---- */
export function toast(msg, kind = '') {
  const wrap = $('#toast-wrap');
  const t = el('div.toast' + (kind ? ' toast--' + kind : ''), { text: msg });
  wrap.append(t);
  setTimeout(() => { t.style.opacity = '0'; t.style.transform = 'translateX(20px)'; setTimeout(() => t.remove(), 250); }, 2600);
}

/* ---- clipboard ---- */
export async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied to clipboard', 'ok'); }
  catch {
    const ta = el('textarea', { value: text });
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.append(ta); ta.select();
    try { document.execCommand('copy'); toast('Copied', 'ok'); } catch { toast('Copy failed', 'bad'); }
    ta.remove();
  }
}

/* ---- activity log (shared, persisted, capped) ---- */
const LOGKEY = 'activity';
export function logEvent(msg) {
  const list = store.get(LOGKEY, []);
  list.unshift({ t: Date.now(), m: msg });
  store.set(LOGKEY, list.slice(0, 120));
  window.dispatchEvent(new CustomEvent('sentinel:log'));
}
export const getLog = () => store.get(LOGKEY, []);
export const clearLog = () => { store.set(LOGKEY, []); window.dispatchEvent(new CustomEvent('sentinel:log')); };

export const fmtTime = (ts) => new Date(ts).toLocaleTimeString('en-GB', { hour12: false });
export const fmtDate = (ts) => new Date(ts).toISOString().replace('T', ' ').slice(0, 19) + 'Z';

/* ---- findings store (shared by report builder + status bar) ---- */
export const findings = {
  all: () => store.get('findings', []),
  set: (list) => { store.set('findings', list); window.dispatchEvent(new CustomEvent('sentinel:findings')); },
};

/* ---- encoding helpers ---- */
export const te = new TextEncoder();
export const td = new TextDecoder();

export function toHex(buf) {
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
export function b64encodeUtf8(str) {
  return btoa(String.fromCharCode(...te.encode(str)));
}
export function b64decodeUtf8(b64) {
  const bin = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
  return td.decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}
