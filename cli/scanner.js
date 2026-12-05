'use strict';
/* SENTINEL — host/server scanner engine (CLI).
 * Non-destructive, single-target: TCP connect scan, banner grab, HTTP probe,
 * sensitive-path discovery, TLS inspection, and outdated-version hints.
 * AUTHORIZED TESTING ONLY. */
const net = require('net');
const tls = require('tls');
const http = require('http');
const https = require('https');
const { auditHeaders } = require('./core.js');

const COMMON_PORTS = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http',
  110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios', 143: 'imap',
  443: 'https', 445: 'smb', 465: 'smtps', 587: 'submission', 993: 'imaps',
  995: 'pop3s', 1433: 'mssql', 1521: 'oracle', 2049: 'nfs', 2375: 'docker',
  3000: 'http-dev', 3306: 'mysql', 3389: 'rdp', 5432: 'postgres', 5601: 'kibana',
  5900: 'vnc', 6379: 'redis', 8080: 'http-alt', 8443: 'https-alt', 8000: 'http-alt',
  9200: 'elasticsearch', 11211: 'memcached', 27017: 'mongodb',
};

const SENSITIVE_PATHS = [
  ['/.git/HEAD', 'exposed .git repository', 'high'],
  ['/.env', 'exposed environment file (secrets)', 'critical'],
  ['/.svn/entries', 'exposed SVN metadata', 'high'],
  ['/.DS_Store', 'macOS directory metadata leak', 'low'],
  ['/robots.txt', 'robots.txt (recon)', 'info'],
  ['/.well-known/security.txt', 'security.txt present', 'info'],
  ['/server-status', 'Apache server-status exposed', 'medium'],
  ['/phpinfo.php', 'phpinfo() exposed', 'high'],
  ['/admin', 'admin interface', 'low'],
  ['/.htaccess', 'exposed .htaccess', 'medium'],
  ['/config.php.bak', 'backup config file', 'high'],
  ['/wp-login.php', 'WordPress login', 'info'],
  ['/actuator/health', 'Spring Boot actuator exposed', 'medium'],
  ['/.git/config', 'git config exposed', 'high'],
  ['/backup.zip', 'backup archive exposed', 'high'],
];

/* ---------- TCP connect scan ---------- */
function probePort(host, port, timeout = 1500) {
  return new Promise(resolve => {
    const sock = new net.Socket();
    let done = false, connected = false, banner = '';
    const finish = open => { if (done) return; done = true; sock.destroy(); resolve({ port, open, banner: clean(banner) }); };
    sock.setTimeout(timeout);
    sock.on('connect', () => { connected = true; sock.setTimeout(700); }); // shorten to a banner-read window
    sock.on('data', d => { banner += d.toString('latin1'); if (banner.length > 160) finish(true); });
    sock.on('timeout', () => finish(connected)); // connected → open (banner window elapsed); else → closed
    sock.on('close', () => finish(connected));
    sock.on('error', () => finish(false));
    sock.connect(port, host);
  });
}
const clean = s => (s || '').replace(/[^\x20-\x7e]/g, '').trim().slice(0, 120);

async function scanPorts(host, ports, { concurrency = 50, timeout = 1500, onProgress } = {}) {
  const results = [];
  let i = 0, completed = 0;
  async function worker() {
    while (i < ports.length) {
      const p = ports[i++];
      const r = await probePort(host, p, timeout);
      completed++;
      if (onProgress) onProgress(completed, ports.length);
      if (r.open) results.push({ ...r, service: COMMON_PORTS[p] || 'unknown' });
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, worker));
  return results.sort((a, b) => a.port - b.port);
}

/* ---------- HTTP probe ---------- */
function httpGet(urlStr, { timeout = 6000, method = 'GET' } = {}) {
  return new Promise(resolve => {
    let u; try { u = new URL(urlStr); } catch { return resolve({ error: 'bad url' }); }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(u, { method, timeout, rejectUnauthorized: false, headers: { 'User-Agent': 'SENTINEL-scanner/1.0 (authorized security assessment)' } }, res => {
      let body = '';
      res.on('data', d => { if (body.length < 4096) body += d.toString('utf8'); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body, location: res.headers.location }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
    req.on('error', e => resolve({ error: e.code || e.message }));
    req.end();
  });
}

function fingerprint(headers = {}, body = '') {
  const tech = [];
  const add = (name, ver) => tech.push(ver ? `${name} ${ver}` : name);
  if (headers.server) add(headers.server);
  if (headers['x-powered-by']) add(headers['x-powered-by']);
  if (headers['x-aspnet-version']) add('ASP.NET', headers['x-aspnet-version']);
  if (/wp-content|wp-includes/i.test(body)) add('WordPress');
  if (/Drupal/i.test(body) || headers['x-drupal-cache']) add('Drupal');
  if (/csrfmiddlewaretoken/i.test(body)) add('Django');
  if (/laravel_session/i.test(headers['set-cookie'] || '')) add('Laravel');
  if (/__NEXT_DATA__/.test(body)) add('Next.js');
  if (headers['x-generator']) add(headers['x-generator']);
  return [...new Set(tech)];
}

const OUTDATED = [
  [/Apache\/2\.[0-3]\./i, 'Apache < 2.4 is end-of-life'],
  [/Apache\/2\.4\.(?:[0-9]|[0-4][0-9])\b/i, 'Apache 2.4.x may be outdated — verify against latest'],
  [/nginx\/1\.(?:1[0-7]|[0-9])\./i, 'nginx < 1.18 is outdated'],
  [/PHP\/[45]\./i, 'PHP 5/early builds are end-of-life (critical)'],
  [/PHP\/7\.[0-3]\./i, 'PHP 7.0–7.3 are end-of-life'],
  [/OpenSSH_[0-6]\./i, 'OpenSSH < 7 is very outdated'],
];
function versionHints(banners) {
  const hints = [];
  for (const b of banners) for (const [re, msg] of OUTDATED) if (re.test(b)) hints.push({ banner: b, msg });
  return hints;
}

/* ---------- sensitive path discovery ---------- */
async function discoverPaths(base, { concurrency = 8 } = {}) {
  const found = [];
  let i = 0;
  async function worker() {
    while (i < SENSITIVE_PATHS.length) {
      const [path, desc, sev] = SENSITIVE_PATHS[i++];
      const r = await httpGet(base + path, { timeout: 5000 });
      if (r.error) continue;
      // treat 200 as present; 401/403 as "exists but protected" (still notable)
      if (r.status === 200 || r.status === 401 || r.status === 403) {
        found.push({ path, desc, sev, status: r.status });
      }
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  return found.sort((a, b) => a.path.localeCompare(b.path));
}

/* ---------- TLS inspection ---------- */
function inspectTLS(host, port = 443, timeout = 6000) {
  return new Promise(resolve => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
      const cert = sock.getPeerCertificate();
      const proto = sock.getProtocol();
      const now = Date.now();
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
      const daysLeft = validTo ? Math.round((validTo - now) / 86400000) : null;
      const out = {
        protocol: proto,
        subject: cert.subject && cert.subject.CN,
        issuer: cert.issuer && cert.issuer.O,
        validFrom: cert.valid_from, validTo: cert.valid_to, daysLeft,
        san: (cert.subjectaltname || '').replace(/DNS:/g, '').split(',').map(s => s.trim()).filter(Boolean).slice(0, 12),
        authorized: sock.authorized, authError: sock.authorizationError && String(sock.authorizationError),
        issues: [],
      };
      if (daysLeft != null && daysLeft < 0) out.issues.push({ sev: 'high', msg: 'certificate is EXPIRED' });
      else if (daysLeft != null && daysLeft < 15) out.issues.push({ sev: 'medium', msg: `certificate expires in ${daysLeft} days` });
      if (/TLSv1($|\.0|\.1)/.test(proto || '')) out.issues.push({ sev: 'medium', msg: `weak TLS protocol: ${proto}` });
      if (!sock.authorized) out.issues.push({ sev: 'medium', msg: 'certificate chain not trusted: ' + out.authError });
      sock.end(); resolve(out);
    });
    sock.on('timeout', () => { sock.destroy(); resolve({ error: 'timeout' }); });
    sock.on('error', e => resolve({ error: e.code || e.message }));
  });
}

module.exports = { COMMON_PORTS, SENSITIVE_PATHS, scanPorts, probePort, httpGet, fingerprint, versionHints, discoverPaths, inspectTLS };
