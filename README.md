# 🛰️ SENTINEL — Security Operations Toolkit

A **cross-platform**, **fully client-side** toolkit for **authorized** penetration
testing and security education, wearing an FBI/CIA-style command-center UI.

One codebase ships **four** ways:

| Target | How | Runs on |
|---|---|---|
| **Web** | any static host | every modern browser |
| **PWA** | installable from the browser | Android, iOS, Windows, macOS, Linux, ChromeOS |
| **Desktop / Mobile** | [Tauri 2](https://tauri.app) native build | Windows `.exe/.msi`, macOS `.dmg`, Linux `.AppImage/.deb`, Android `.apk`, iOS |
| **CLI** | Node.js terminal app | Windows, Linux, macOS (install globally or `npx`) |

> ⚠️ **AUTHORIZED USE ONLY.** Use this only against systems you own or have
> **explicit written permission** to test, and for education/CTF. Unauthorized
> access or testing is illegal in most jurisdictions. **Nothing you enter is sent
> to any server** — all processing is local in your browser/webview. (The only
> network call is optional DNS-over-HTTPS to `cloudflare-dns.com` in the Recon
> module.)

---

## Modules

| | Module | What it does |
|---|---|---|
| ▣ | **Dashboard** | Live SITREP: findings, OWASP coverage, activity log |
| 🎯 | **Recon** | URL breakdown + real DNS-over-HTTPS lookups (A/AAAA/MX/TXT/NS/CNAME) |
| 📡 | **Scanner** | Subdomain enumeration + DNS/email security audit (SPF/DMARC/DNSSEC/CAA). Deep host scanning (ports/services/TLS/paths) in the CLI — see below |
| 🛰️ | **Network Pentest** | Infrastructure methodology + checklist + nmap/enum command generator (firewall, ports, routers, servers) |
| 🕸️ | **Web App Pentest** | OWASP methodology for web & API (login, DB, SQLi, XSS) + sqlmap/ffuf/nuclei command generator |
| 📱 | **Mobile Pentest** | Android & iOS (MASVS) static/dynamic methodology + adb/frida/objection/MobSF commands |
| ☁️ | **Cloud Pentest** | AWS/Azure/GCP config review + IAM/storage/metadata checks + ScoutSuite/Prowler commands |
| 🛡️ | **Header Audit** | Grades HTTP security headers & cookie flags (A+→F score) |
| 💉 | **Payload Vault** | Searchable reference library (XSS, SQLi, LFI, SSTI, cmd-injection, SSRF) |
| 🔐 | **Crypto Lab** | Base64/URL/Hex/HTML/ROT13/Binary + SHA-1/256/384/512 digests (WebCrypto) |
| 🔑 | **JWT Inspector** | Decodes header/claims, flags `alg:none`, checks expiry |
| 🔓 | **Password Lab** | Entropy, brute-force time estimates, weakness checks |
| 📊 | **CVSS 3.1** | Base-score calculator + vector string → send to report |
| ✅ | **Methodology** | OWASP WSTG engagement checklist with saved progress |
| 📝 | **Report Builder** | Log findings and export a Markdown report |

The four **Pentest** modules are engagement workspaces: a phased, saved
methodology checklist, plus a **command generator** — type your authorized
target and it fills in the exact `nmap` / `sqlmap` / `frida` / `scoutsuite`
commands to run in your own tooling (Android/iOS and AWS/Azure/GCP have tracks).
Nothing is executed in the browser; they are reference + workflow aids.

No build step, no framework, no runtime dependencies — just HTML/CSS/vanilla ES modules.

---

## Quick start

### 1. Web / PWA (no install)

```bash
npm run dev
```

Then open <http://localhost:4321>. In Chrome/Edge use the **Install** icon in the
address bar (or *⋮ → Install app*) to install it as a standalone app on any OS.
It also works offline after the first load (service worker caches the app shell).

Any static host works too — GitHub Pages, Netlify, Vercel, `nginx`, etc. Just
serve the folder. (A served origin is required for the service worker; `file://`
disables PWA features but the tools still run.)

### 2. Desktop native (Tauri)

Prerequisites: [Rust](https://rustup.rs) + your OS's
[Tauri system deps](https://tauri.app/start/prerequisites/).

```bash
npm install          # fetches the Tauri CLI
npm run tauri:dev    # live desktop window
npm run tauri:build  # produces installers in src-tauri/target/release/bundle/
```

### 3. Mobile native (Tauri mobile)

```bash
npm run android:init && npm run android:dev   # Android (needs Android SDK/NDK)
npm run ios:init && npm run ios:dev           # iOS (macOS + Xcode)
```

### 4. CLI (terminal, Windows + Linux + macOS)

Same FBI/CIA command-center styling, in your terminal. Needs only Node.js ≥ 18.

**Install globally** (puts a `sentinel` command on your PATH):

```bash
# from the project folder
npm install -g .
# then, anywhere:
sentinel
```

**Run without installing:**

```bash
npx .                 # from the project folder
# or
node bin/sentinel.js  # directly
```

On **Windows** the same commands work in PowerShell or `cmd` (npm creates a
`sentinel.cmd` shim automatically). Colors render best in Windows Terminal.

**Commands:**

```text
sentinel                         launch the interactive console
sentinel recon <host>            DNS records (A/AAAA/MX/TXT/NS/CNAME)
sentinel scan <host>             full host scan (see below)
sentinel headers <file|->        audit HTTP headers from a file or stdin
sentinel headers --url <url>     fetch live headers and audit them
sentinel encode <codec> <text>   base64 | url | hex | rot13 | binary
sentinel decode <codec> <text>
sentinel hash <text>             md5 / sha1 / sha256 / sha384 / sha512
sentinel jwt <token>             decode header + claims, flag alg:none
sentinel pw <password>           entropy & brute-force estimates
sentinel cvss "<vector>"         CVSS 3.1 base score
sentinel payloads [category]     reference payload library
sentinel playbook <kind>         network|web|mobile|cloud engagement guide
sentinel update                  pull the latest version into the install dir
sentinel --help
```

Examples:

```bash
sentinel cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"   # → 9.8 CRITICAL
curl -sI https://example.com | sentinel headers -
sentinel pw 'correct horse battery staple'
```

### Host scanner (`sentinel scan`)

A **non-destructive**, single-target scanner that finds common bugs and
misconfigurations on a server/host you are authorized to assess:

- **TCP connect port scan** (common ports by default, or `--ports 1-1024`)
- **Service + banner identification**, with outdated-version hints
- **HTTP(S) probing** — status, page title, tech fingerprint, security-header grade
- **Sensitive path discovery** — `.git/`, `.env`, backups, `phpinfo`, actuator, admin, …
- **TLS inspection** — protocol, cert subject/issuer, expiry, chain trust, SAN
- **Findings summary** ranked by severity, optionally written to Markdown

```bash
sentinel scan scanme.example.com                 # common ports
sentinel scan 10.0.0.5 --ports 1-1024 --full     # wider, more aggressive timing
sentinel scan example.com --out report.md        # save a Markdown report
```

> It performs **no exploitation, brute-forcing, or DoS** — only connect scans,
> banner reads, and benign GET requests. Run it only within an authorized scope.

### Engagement playbooks (`sentinel playbook`)

The terminal counterpart to the four web Pentest modules — same data, same
FBI/CIA styling. Prints a phased methodology checklist, a target-filled command
toolkit, and technique notes for an authorized engagement.

```bash
sentinel playbook                       # list the playbooks
sentinel playbook network 10.0.0.0/24   # infra: nmap/enum commands filled in
sentinel playbook web https://t.com     # web/API (use --track api)
sentinel playbook ios com.acme.app      # mobile iOS track (alias auto-selects)
sentinel playbook cloud --track aws --target my-bucket --out notes.md
```

Tracks: `--track web|api`, `android|ios`, `aws|azure|gcp` (some are also aliases,
e.g. `playbook aws`). `--out <file>` saves the playbook as Markdown. The command
templates come from the **same `engagements.data.json`** the web app uses, so the
two never drift.

> The CLI runs fully offline except `recon` (system DNS) and `headers --url`
> (an HTTPS request) — both only touch the target you name.

#### Updating the CLI

```bash
sentinel update            # git pull in the install directory
sentinel update --global   # pull AND re-run `npm install -g .` to apply it
```

`sentinel update` works when the CLI runs from its git clone (including an
`npm link` install, which updates live on `git pull`). If you installed with
`npm install -g .` (a copy), it prints the two commands to run from your clone.

---

## Project layout

```
sentinel-toolkit/
├── index.html                 # app shell + authorized-use gate
├── manifest.webmanifest       # PWA manifest
├── sw.js                      # service worker (offline shell)
├── serve.js                   # zero-dep static dev server (port 4321)
├── package.json
├── assets/
│   ├── css/styles.css         # the whole command-center theme
│   ├── js/app.js              # router, clock, gate, status bar, SW registration
│   ├── js/util.js             # shared helpers (dom, storage, toast, crypto)
│   ├── js/modules/*.js        # one file per module
│   └── icons/                 # SVG source + generated PWA PNGs
├── bin/sentinel.js            # CLI entry point (the `sentinel` command)
├── cli/                       # CLI implementation
│   ├── index.js               # command router + interactive console
│   ├── theme.js               # terminal theme (ANSI banner, boxes, colors)
│   ├── core.js                # shared pure logic (hash, jwt, cvss, headers…)
│   ├── scanner.js             # host scan engine (ports/HTTP/paths/TLS)
│   └── payloads-data.js       # payload reference
└── src-tauri/                 # Tauri 2 desktop/mobile wrapper
    ├── tauri.conf.json
    ├── Cargo.toml
    ├── build.rs
    ├── src/{main.rs,lib.rs}
    ├── capabilities/default.json
    └── icons/                 # .ico / .icns / png icon set
```

## Regenerating icons

Master art lives in `assets/icons/icon.svg`. To regenerate all platform icons
from a single source once the Tauri CLI is installed:

```bash
npm run icons   # == tauri icon assets/icons/icon-512.png
```

## Privacy & safety notes

- All analysis runs locally; findings/checklists persist only in `localStorage`.
- Reading cross-origin HTTP headers from the browser is blocked by CORS by design
  — capture them with `curl -I` / DevTools and paste into **Header Audit**.
- The Payload Vault is reference material. You are solely responsible for where
  and whether you use it, and for staying within an authorized scope.

## License

MIT — see headers. Provided for lawful security assessment and education only.
