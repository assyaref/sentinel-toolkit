import { el, store, copy, esc, logEvent } from '../util.js';
import { NETWORK, WEBAPP, MOBILE, CLOUD } from './engagements-data.js';

const trackIndex = {}; // id -> selected track index (per session)

function makeEngagement(spec) {
  return {
    id: spec.id, title: spec.title, icon: spec.icon,
    render(root) {
      const checks = store.get('eng:' + spec.id, {});
      const allItems = spec.phases.flatMap(([p, items]) => items.map((_, i) => p + '::' + i));
      const done = allItems.filter(x => checks[x]).length;
      const target = store.get('eng:' + spec.id + ':target', '');
      if (trackIndex[spec.id] == null) trackIndex[spec.id] = 0;

      root.append(
        el('div.page__head', {}, [el('div', {}, [
          el('div.kicker', { text: spec.kicker }),
          el('h1.page__h', { text: spec.title }),
          el('p.page__desc', { text: spec.desc }),
        ])]),
        el('p.note.note--warn', { html: '<strong>Authorized use only.</strong> These commands target systems you own or are contracted to test. Nothing runs in the browser — copy them to your own tooling within an approved scope.' }),

        // target
        el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
          el('div.field', { style: 'margin:0' }, [
            el('label.field__l', { text: spec.targetLabel }),
            el('input.input', {
              id: 'eng-target', value: target, placeholder: spec.targetPlaceholder, spellcheck: 'false',
              oninput: e => { store.set('eng:' + spec.id + ':target', e.target.value); renderTools(spec); },
            }),
          ]),
        ]),

        // progress
        el('div.panel', { style: 'margin-bottom:16px' }, [
          el('div', { style: 'display:flex;justify-content:space-between;margin-bottom:8px' }, [
            el('span.mono', { style: 'font-size:12px;color:var(--ink-dim)', text: 'ENGAGEMENT COVERAGE' }),
            el('span.mono', { id: 'eng-count', style: 'font-size:12px', text: done + ' / ' + allItems.length }),
          ]),
          el('div.meter', {}, [el('div.meter__f', { id: 'eng-meter', style: 'width:' + Math.round(done / allItems.length * 100) + '%' })]),
        ]),

        // checklist
        ...spec.phases.map(([phase, items]) => el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
          el('div.panel__t', { text: phase }),
          el('div.list', {}, items.map((label, i) => {
            const id = phase + '::' + i;
            const lab = el('label.check' + (checks[id] ? ' done' : ''), {}, [
              el('input', { type: 'checkbox', checked: !!checks[id] }),
              el('div.row__main', {}, [el('p.check__t', { text: label })]),
            ]);
            lab.querySelector('input').addEventListener('change', e => toggle(spec, id, e.target.checked, lab));
            return lab;
          })),
        ])),

        // track selector
        spec.tracks.length > 1 ? el('div.toolbar', {}, [el('div.seg', {},
          spec.tracks.map((t, i) => el('button', {
            class: i === trackIndex[spec.id] ? 'active' : '', text: t.name,
            onClick: e => { trackIndex[spec.id] = i; [...e.target.parentElement.children].forEach(b => b.classList.toggle('active', b === e.target)); renderTools(spec); },
          })))]) : null,

        // toolkit + techniques (re-rendered on target/track change)
        el('div', { id: 'eng-tools' }),
      );
      renderTools(spec);
    },
  };
}

function toggle(spec, id, val, labelEl) {
  const checks = store.get('eng:' + spec.id, {});
  checks[id] = val; store.set('eng:' + spec.id, checks);
  labelEl.classList.toggle('done', val);
  const total = spec.phases.reduce((n, [, items]) => n + items.length, 0);
  const done = Object.values(checks).filter(Boolean).length;
  const cEl = document.getElementById('eng-count'), mEl = document.getElementById('eng-meter');
  if (cEl) cEl.textContent = done + ' / ' + total;
  if (mEl) mEl.style.width = Math.round(done / total * 100) + '%';
}

function renderTools(spec) {
  const box = document.getElementById('eng-tools');
  if (!box) return;
  box.innerHTML = '';
  const track = spec.tracks[trackIndex[spec.id] || 0];
  const rawTarget = store.get('eng:' + spec.id + ':target', '').trim();
  const T = rawTarget || 'TARGET';
  const sub = cmd => cmd.replaceAll('{T}', T);

  // toolkit
  box.append(el('div.panel.panel--hud', { style: 'margin-bottom:16px' }, [
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
      el('div.panel__t', { style: 'margin:0', text: 'TOOLKIT — ' + track.name.toUpperCase() }),
      rawTarget ? el('span.tag.tag--info', { text: rawTarget }) : el('span.tag.tag--warn', { text: 'set a target above' }),
    ]),
    el('div', { style: 'margin-top:12px' }, track.tools.map(([group, cmds]) =>
      el('div', { style: 'margin-bottom:14px' }, [
        el('div.mono', { style: 'font-size:10.5px;letter-spacing:.18em;color:var(--cyan-dim);margin-bottom:8px', text: group.toUpperCase() }),
        el('div.list', {}, cmds.map(([cmd, note]) => {
          const full = sub(cmd);
          return el('div.row', {}, [
            el('div.row__main', {}, [
              el('code.row__t', { style: 'font-family:var(--mono);color:var(--green);word-break:break-all', text: full }),
              el('p.row__s', { text: note }),
            ]),
            el('button.btn.btn--sm.btn--ghost', { text: '⧉', title: 'Copy', onClick: () => copy(full) }),
          ]);
        })),
      ])),
    ),
  ]));

  // techniques
  box.append(el('div.panel', {}, [
    el('div.panel__t', { text: 'TECHNIQUES — ' + track.name.toUpperCase() }),
    el('div.grid.grid--2', {}, track.techniques.map(([t, d]) =>
      el('div.row', { style: 'align-items:flex-start' }, [
        el('span', { style: 'color:var(--cyan);margin-top:2px', text: '▸' }),
        el('div.row__main', {}, [el('p.row__t', { text: t }), el('p.row__s', { html: esc(d).replace(/`([^`]+)`/g, '<code style="color:var(--green)">$1</code>') })]),
      ])),
    ),
  ]));
}

export const network = makeEngagement(NETWORK);
export const webapp = makeEngagement(WEBAPP);
export const mobile = makeEngagement(MOBILE);
export const cloud = makeEngagement(CLOUD);
