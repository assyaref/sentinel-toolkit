/* SENTINEL service worker — offline-first app shell */
const CACHE = 'sentinel-v1.3.0';
const SHELL = [
  './',
  './index.html',
  './manifest.webmanifest',
  './assets/css/styles.css',
  './assets/js/app.js',
  './assets/js/util.js',
  './assets/js/modules/dashboard.js',
  './assets/js/modules/recon.js',
  './assets/js/modules/scanner.js',
  './assets/js/modules/engagements.js',
  './assets/js/modules/engagements-data.js',
  './assets/js/modules/engagements.data.json',
  './assets/js/modules/headers.js',
  './assets/js/modules/payloads.js',
  './assets/js/modules/crypto.js',
  './assets/js/modules/jwt.js',
  './assets/js/modules/password.js',
  './assets/js/modules/cvss.js',
  './assets/js/modules/methodology.js',
  './assets/js/modules/report.js',
  './assets/icons/logo.svg',
  './assets/icons/icon.svg',
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const { request } = e;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  // Never cache cross-origin (e.g. DoH DNS queries) — go straight to network.
  if (url.origin !== self.location.origin) return;

  // Cache-first for app shell, with network fallback + runtime caching.
  e.respondWith(
    caches.match(request).then(hit => hit || fetch(request).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(request, copy)).catch(() => {});
      return res;
    }).catch(() => caches.match('./index.html')))
  );
});
