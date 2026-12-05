/* SENTINEL — application controller */
import { $, $$, el, store, getLog, findings } from './util.js';

import dashboard from './modules/dashboard.js';
import recon from './modules/recon.js';
import scanner from './modules/scanner.js';
import { network, webapp, mobile, cloud } from './modules/engagements.js';
import headers from './modules/headers.js';
import payloads from './modules/payloads.js';
import crypto from './modules/crypto.js';
import jwt from './modules/jwt.js';
import password from './modules/password.js';
import cvss from './modules/cvss.js';
import methodology from './modules/methodology.js';
import report from './modules/report.js';

const MODULES = [dashboard, recon, scanner, network, webapp, mobile, cloud, headers, payloads, crypto, jwt, password, cvss, methodology, report];
const byId = Object.fromEntries(MODULES.map(m => [m.id, m]));

/* ---------------- Clock ---------------- */
function tick() {
  const now = new Date();
  const utc = now.toISOString().slice(11, 19);
  const loc = now.toLocaleTimeString('en-GB', { hour12: false });
  const u = $('#clock-utc'), l = $('#clock-local');
  if (u) u.textContent = utc + ' UTC';
  if (l) l.textContent = loc + ' LOCAL';
}
setInterval(tick, 1000); tick();

/* ---------------- Router ---------------- */
let current = null;
function navigate(id, push = true) {
  const mod = byId[id] || dashboard;
  current = mod.id;
  // nav active state
  $$('.nav__item').forEach(n => n.classList.toggle('active', n.dataset.id === mod.id));
  // header
  $('#topbar-title').textContent = mod.title.toUpperCase();
  $('#sb-module').textContent = 'MODULE: ' + mod.title.toUpperCase();
  // render
  const view = $('#view');
  view.innerHTML = '';
  const page = el('div.page');
  view.append(page);
  try { mod.render(page); } catch (e) { page.append(el('div.empty', { text: 'Module error: ' + e.message })); console.error(e); }
  view.focus();
  view.scrollTop = 0;
  if (push && location.hash.slice(1) !== mod.id) history.pushState({ id: mod.id }, '', '#' + mod.id);
  // close mobile sidebar
  $('#sidebar').classList.remove('open');
  updateStatus();
}
window.go = navigate; // allow modules to request navigation (e.g. dashboard quicklinks)

window.addEventListener('popstate', () => navigate(location.hash.slice(1) || 'dashboard', false));

/* ---------------- Build nav ---------------- */
function buildNav() {
  const nav = $('#nav');
  MODULES.forEach((m, i) => {
    const item = el('div.nav__item', { dataset: { id: m.id }, role: 'button', tabindex: '0' }, [
      el('span.nav__ico', { text: m.icon }),
      el('span', { text: m.title }),
      el('span.nav__kbd', { text: i < 9 ? String(i + 1) : '' }),
    ]);
    item.addEventListener('click', () => navigate(m.id));
    item.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); navigate(m.id); } });
    nav.append(item);
  });
}

/* ---------------- Status bar ---------------- */
function updateStatus() {
  const f = findings.all();
  $('#sb-findings').textContent = 'FINDINGS: ' + f.length;
  const crit = f.some(x => x.severity === 'critical' || x.severity === 'high');
  const sb = $('#sb-status');
  sb.textContent = 'STATUS: ' + (crit ? 'FINDINGS OPEN' : 'NOMINAL');
  sb.style.color = crit ? 'var(--amber)' : 'var(--green)';
  const checks = store.get('owasp', {});
  const total = store.get('owasp:total', 0) || 1;
  const done = Object.values(checks).filter(Boolean).length;
  $('#sb-progress').textContent = 'OWASP: ' + Math.round((done / total) * 100) + '%';
}
window.addEventListener('sentinel:findings', updateStatus);
window.addEventListener('sentinel:owasp', updateStatus);

/* ---------------- Network chip ---------------- */
function netState() {
  const chip = $('#net-chip');
  if (navigator.onLine) { chip.textContent = '● SECURE SESSION'; chip.className = 'chip chip--ok'; }
  else { chip.textContent = '● OFFLINE MODE'; chip.className = 'chip'; chip.style.color = 'var(--amber)'; }
}
addEventListener('online', netState); addEventListener('offline', netState);

/* ---------------- Gate ---------------- */
function openConsole() {
  $('#gate').hidden = true;
  $('#app').hidden = false;
  store.set('entered', true);
  buildNav();
  netState();
  navigate(location.hash.slice(1) || 'dashboard', false);
}

function initGate() {
  const agree = $('#gate-agree'), enter = $('#gate-enter');
  agree.addEventListener('change', () => { enter.disabled = !agree.checked; });
  enter.addEventListener('click', openConsole);
  // Returning users still must re-confirm each session load (safety-first), but we skip animation.
}

/* ---------------- Global UI wiring ---------------- */
$('#menu-toggle')?.addEventListener('click', () => $('#sidebar').classList.toggle('open'));

document.addEventListener('keydown', e => {
  if ($('#app').hidden) return;
  if (e.target.matches('input,textarea,select')) return;
  if (e.key >= '1' && e.key <= '9') {
    const m = MODULES[+e.key - 1];
    if (m) navigate(m.id);
  }
});

initGate();
updateStatus();

/* ---------------- PWA service worker ---------------- */
if ('serviceWorker' in navigator && location.protocol !== 'file:') {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('sw.js').catch(err => console.warn('SW registration failed:', err));
  });
}

console.log('%cSENTINEL','color:#2bd9ff;font:700 14px monospace','client-side security toolkit ready.');
