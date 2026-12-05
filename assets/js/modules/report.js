import { el, store, findings, copy, toast, logEvent, fmtDate, esc } from '../util.js';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default {
  id: 'report', title: 'Report', icon: '📝',
  render(root) {
    const meta = store.get('report:meta', { target: '', tester: '', engagement: '' });

    root.append(
      el('div.page__head', {}, [
        el('div', {}, [
          el('div.kicker', { text: 'DELIVERABLE' }),
          el('h1.page__h', { text: 'Report Builder' }),
          el('p.page__desc', { text: 'Compile findings into a structured report and export to Markdown. Stored locally on this device.' }),
        ]),
        el('div.btnrow', {}, [
          el('button.btn', { text: '⧉ COPY MD', onClick: () => copy(buildMarkdown()) }),
          el('button.btn.btn--primary', { text: '⬇ EXPORT .md', onClick: download }),
        ]),
      ]),

      // meta
      el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
        el('div.panel__t', { text: 'ENGAGEMENT METADATA' }),
        el('div.grid.grid--3', {}, [
          metaField('Engagement name', 'engagement', meta.engagement, 'Acme Q4 Web Pentest'),
          metaField('Target scope', 'target', meta.target, 'https://app.example.com'),
          metaField('Tester / handle', 'tester', meta.tester, 'operator'),
        ]),
      ]),

      // add finding
      el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
        el('div.panel__t', { text: 'NEW FINDING' }),
        el('div.grid.grid--2', {}, [
          el('div.field', {}, [el('label.field__l', { text: 'TITLE' }), el('input.input', { id: 'rp-title', placeholder: 'Reflected XSS in search parameter' })]),
          el('div.field', {}, [el('label.field__l', { text: 'SEVERITY' }), el('select.select', { id: 'rp-sev' }, SEVS.map(s => el('option', { value: s, text: s.toUpperCase() })))]),
        ]),
        el('div.field', {}, [el('label.field__l', { text: 'AFFECTED ASSET / ENDPOINT (optional)' }), el('input.input', { id: 'rp-asset', placeholder: 'GET /search?q=' })]),
        el('div.field', {}, [el('label.field__l', { text: 'DESCRIPTION / EVIDENCE / REMEDIATION' }), el('textarea.textarea', { id: 'rp-desc', placeholder: 'What, impact, reproduction steps, and recommended fix…' })]),
        el('div.btnrow', {}, [el('button.btn.btn--primary', { text: '＋ ADD FINDING', onClick: add })]),
      ]),

      el('div.panel', {}, [
        el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
          el('div.panel__t', { style: 'margin:0', text: 'FINDINGS REGISTER' }),
          el('span.tag.tag--info', { id: 'rp-count' }),
        ]),
        el('div.list', { id: 'rp-list', style: 'margin-top:12px' }),
      ]),
    );

    renderList();
  },
};

function metaField(label, key, val, ph) {
  return el('div.field', {}, [
    el('label.field__l', { text: label.toUpperCase() }),
    el('input.input', {
      value: val || '', placeholder: ph,
      oninput: e => { const m = store.get('report:meta', {}); m[key] = e.target.value; store.set('report:meta', m); },
    }),
  ]);
}

function add() {
  const title = document.getElementById('rp-title').value.trim();
  if (!title) { toast('Title required', 'warn'); return; }
  const list = findings.all();
  list.push({
    id: 'f' + Date.now(), title,
    severity: document.getElementById('rp-sev').value,
    asset: document.getElementById('rp-asset').value.trim(),
    desc: document.getElementById('rp-desc').value.trim(),
    t: Date.now(),
  });
  findings.set(list);
  document.getElementById('rp-title').value = '';
  document.getElementById('rp-asset').value = '';
  document.getElementById('rp-desc').value = '';
  logEvent('Added finding: <b>' + esc(title) + '</b>');
  renderList();
}

function renderList() {
  const box = document.getElementById('rp-list');
  if (!box) return;
  const list = [...findings.all()].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  document.getElementById('rp-count').textContent = list.length + ' total';
  box.innerHTML = '';
  if (!list.length) { box.append(el('div.empty', { text: 'NO FINDINGS LOGGED' })); return; }
  list.forEach(f => box.append(el('div.row', { style: 'align-items:flex-start' }, [
    el('span.sev.sev--' + f.severity, { style: 'flex:none;margin-top:2px', text: f.severity.toUpperCase() }),
    el('div.row__main', {}, [
      el('p.row__t', { text: f.title }),
      f.asset ? el('p.row__s', { style: 'color:var(--cyan)', text: f.asset }) : null,
      f.desc ? el('p.row__s', { text: f.desc }) : null,
      f.cvss ? el('p.row__s', { style: 'color:var(--amber)', text: f.cvss }) : null,
    ]),
    el('button.btn.btn--sm.btn--ghost.btn--danger', { text: '✕', title: 'Delete', onClick: () => { findings.set(findings.all().filter(x => x.id !== f.id)); renderList(); } }),
  ])));
}

function buildMarkdown() {
  const meta = store.get('report:meta', {});
  const list = [...findings.all()].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  const counts = SEVS.map(s => `${s}: ${list.filter(f => f.severity === s).length}`).join(' · ');
  let md = `# Security Assessment Report\n\n`;
  md += `**Engagement:** ${meta.engagement || '—'}  \n`;
  md += `**Target scope:** ${meta.target || '—'}  \n`;
  md += `**Tester:** ${meta.tester || '—'}  \n`;
  md += `**Generated:** ${fmtDate(Date.now())}\n\n`;
  md += `> AUTHORIZED ASSESSMENT. This report documents testing performed with permission of the asset owner.\n\n`;
  md += `## Summary\n\nTotal findings: **${list.length}** (${counts})\n\n`;
  md += `| # | Severity | Finding | Asset |\n|---|---|---|---|\n`;
  list.forEach((f, i) => { md += `| ${i + 1} | ${f.severity.toUpperCase()} | ${f.title.replace(/\|/g, '\\|')} | ${(f.asset || '—').replace(/\|/g, '\\|')} |\n`; });
  md += `\n## Findings\n\n`;
  list.forEach((f, i) => {
    md += `### ${i + 1}. ${f.title}\n\n`;
    md += `- **Severity:** ${f.severity.toUpperCase()}\n`;
    if (f.asset) md += `- **Affected:** \`${f.asset}\`\n`;
    if (f.cvss) md += `- **CVSS:** \`${f.cvss}\`\n`;
    md += `\n${f.desc || '_No description provided._'}\n\n`;
  });
  md += `---\n_Generated by SENTINEL — client-side security toolkit._\n`;
  return md;
}

function download() {
  const blob = new Blob([buildMarkdown()], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: 'sentinel-report-' + new Date().toISOString().slice(0, 10) + '.md' });
  document.body.append(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
  logEvent('Exported report (.md)');
  toast('Report exported', 'ok');
}
