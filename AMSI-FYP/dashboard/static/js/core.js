// Core: API client, DOM builder, shared components. No framework, no build step.
// All dynamic text goes through h() which uses textContent: event content is untrusted data.

export const state = { meta: null, runId: null, settings: {} };

// ---------- API ----------
export async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {} };
  if (opts.body !== undefined) { init.body = JSON.stringify(opts.body); init.headers['Content-Type'] = 'application/json'; }
  let res;
  try { res = await fetch('/api/v1' + path, init); }
  catch (e) { throw new Error('The application server is not reachable.'); }
  let data = null;
  try { data = await res.json(); } catch (e) { /* non-JSON */ }
  if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
  return data;
}
export const qs = (obj) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(obj)) if (v !== undefined && v !== null && v !== '') p.set(k, v); const s = p.toString(); return s ? '?' + s : ''; };

// ---------- DOM ----------
// Element.append(null) would print the text "null". Pages build their content with conditional pieces, so make
// append/replaceChildren ignore null, undefined and false everywhere.
for (const method of ['append', 'prepend', 'replaceChildren']) {
  const native = Element.prototype[method];
  Element.prototype[method] = function patched(...nodes) { return native.apply(this, nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false)); };
}
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'html') el.innerHTML = v;              // trusted, static markup only (icons)
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
export const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
export const $ = (sel, root = document) => root.querySelector(sel);

// ---------- icons (static, trusted) ----------
const P = (d) => `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
export const ICONS = {
  overview: P('<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>'),
  live: P('<path d="M1.5 8h3l1.5-4 3 8 1.5-4h4"/>'),
  experiments: P('<path d="M6 2v4L2.5 12.5A1 1 0 0 0 3.4 14h9.2a1 1 0 0 0 .9-1.5L10 6V2"/><path d="M5 2h6M4.5 10h7"/>'),
  'variant-lab': P('<circle cx="4" cy="4" r="1.8"/><circle cx="12" cy="4" r="1.8"/><circle cx="8" cy="12" r="1.8"/><path d="M4 5.8v1.7c0 1 .8 1.5 1.5 1.5h5c.7 0 1.5-.5 1.5-1.5V5.8M8 9v1.2"/>'),
  detections: P('<circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3.5 3.5M5 7h4M7 5v4"/>'),
  telemetry: P('<path d="M2 4h12M2 8h12M2 12h8"/>'),
  correlation: P('<circle cx="3.5" cy="8" r="1.7"/><circle cx="12.5" cy="3.5" r="1.7"/><circle cx="12.5" cy="12.5" r="1.7"/><path d="m5 7.2 6-3M5 8.8l6 3"/>'),
  sensors: P('<circle cx="8" cy="8" r="1.5"/><path d="M4.8 11.2a4.5 4.5 0 0 1 0-6.4M11.2 4.8a4.5 4.5 0 0 1 0 6.4M2.7 13.3a7.5 7.5 0 0 1 0-10.6M13.3 2.7a7.5 7.5 0 0 1 0 10.6"/>'),
  statistics: P('<path d="M2 14h12M4 14V9M8 14V3M12 14V6"/>'),
  rules: P('<path d="M4 2h6l3 3v9H4z"/><path d="M10 2v3h3M6 8h5M6 11h5"/>'),
  reports: P('<path d="M3 2h10v12H3z"/><path d="M5.5 5h5M5.5 8h5M5.5 11h3"/>'),
  evidence: P('<path d="M2 5.5 8 2l6 3.5v5L8 14l-6-3.5z"/><path d="M2 5.5 8 9l6-3.5M8 9v5"/>'),
  'lab-config': P('<rect x="2" y="2.5" width="12" height="4" rx="1"/><rect x="2" y="9.5" width="12" height="4" rx="1"/><path d="M4.5 4.5h.01M4.5 11.5h.01"/>'),
  settings: P('<circle cx="8" cy="8" r="2"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/>'),
  server: P('<rect x="2" y="2.5" width="12" height="4" rx="1"/><rect x="2" y="9.5" width="12" height="4" rx="1"/><path d="M4.5 4.5h.01M4.5 11.5h.01"/>'),
  play: P('<path d="M4.5 2.5v11l9-5.5z"/>'), bell: P('<path d="M4 11V7a4 4 0 0 1 8 0v4l1.5 1.5h-11zM6.5 14h3"/>'),
  user: P('<circle cx="8" cy="5.5" r="2.7"/><path d="M2.5 14a5.5 5.5 0 0 1 11 0"/>'), x: P('<path d="m3.5 3.5 9 9M12.5 3.5l-9 9"/>'),
  menu: P('<path d="M2 4h12M2 8h12M2 12h12"/>'), info: P('<circle cx="8" cy="8" r="6"/><path d="M8 7.2v4M8 4.8h.01"/>'),
  warn: P('<path d="M8 2 14.5 13.5h-13z"/><path d="M8 6.5v3.2M8 11.6h.01"/>'), check: P('<path d="m3 8.5 3.2 3.2L13 4.5"/>'),
  download: P('<path d="M8 2v8M4.8 7 8 10.2 11.2 7M2.5 13.5h11"/>'), refresh: P('<path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2.5v3h-3"/>'),
  flask: P('<path d="M6 2v4L2.5 12.5A1 1 0 0 0 3.4 14h9.2a1 1 0 0 0 .9-1.5L10 6V2M5 2h6"/>'), stop: P('<rect x="3.5" y="3.5" width="9" height="9" rx="1"/>'),
  ext: P('<path d="M6.5 3.5h-3v9h9v-3M9 2.5h4.5V7M13.5 2.5 7.5 8.5"/>'), copy: P('<rect x="5" y="5" width="8.5" height="8.5" rx="1"/><path d="M3 10.5V3a.5.5 0 0 1 .5-.5H10"/>'),
  demo: P('<path d="M2 5.5 8 2l6 3.5M2 5.5v5L8 14M14 5.5v5L8 14M2 5.5 8 9l6-3.5"/><circle cx="8" cy="9" r="1.2"/>'),
};
export const icon = (name) => h('span', { 'data-icon': name, html: ICONS[name] || '' });
export function hydrateIcons(root = document) { root.querySelectorAll('[data-icon]').forEach((el) => { if (!el.firstChild && ICONS[el.dataset.icon]) el.innerHTML = ICONS[el.dataset.icon]; }); }

// ---------- formatting ----------
export const fmt = {
  n: (v) => (v === null || v === undefined ? '—' : Number(v).toLocaleString('en-US')),
  ms: (v) => (v === null || v === undefined ? '—' : v < 1000 ? `${Math.round(v)} ms` : `${(v / 1000).toFixed(2)} s`),
  bytes: (v) => (v == null ? '—' : v < 1024 ? `${v} B` : v < 1048576 ? `${(v / 1024).toFixed(1)} KB` : `${(v / 1048576).toFixed(1)} MB`),
  ts: (s) => (s ? s.replace('T', ' ').replace(/(\.\d{3})\d*Z$/, '$1Z') : '—'),
  time: (s) => (s ? s.slice(11, 23) : '—'),
  date: (s) => (s ? s.slice(0, 16).replace('T', ' ') + 'Z' : '—'),
  pct: (r) => (r === null || r === undefined ? '—' : `${Math.round(r * 100)}%`),
  sha: (s) => (s ? s.slice(0, 12) + '…' : '—'),
  words: (s) => String(s ?? '').replace(/_/g, ' '),
  rate: (p) => (!p || p.rate == null ? 'no data (n = 0)' : `${Math.round(p.rate * 100)}%  (${p.successes}/${p.n})`),
  ci: (p) => (!p || !p.ci_exact ? '—' : `${Math.round(p.ci_exact[0] * 100)}–${Math.round(p.ci_exact[1] * 100)}%`),
};
export const sensorName = (id) => { const s = (state.meta?.sensors || []).find((x) => x.sensor_id === id); return s ? s.name : id; };
export const runLabel = (id) => { const r = (state.meta?.runs || []).find((x) => x.run_id === id); return r ? r.label : id; };
export const runOf = (id) => (state.meta?.runs || []).find((x) => x.run_id === id);

// ---------- small components ----------
export const STATE_TEXT = { detected: 'Detected', not_detected: 'Not detected', not_applicable: 'Not applicable', missing: 'Missing telemetry', unverified: 'Unverified', observed: 'Observed', not_observed: 'Not observed' };
export const STATE_HELP = {
  detected: 'A rule fired on non-synthetic evidence.',
  not_detected: 'Telemetry was collected, at least one rule could be evaluated, and none fired.',
  not_applicable: 'This sensor was not part of the test by design.',
  missing: 'The telemetry the rules need was not collected. Not counted as a non-detection.',
  unverified: 'No saved events to evaluate (count only, or the query result was not recorded). Not counted as a non-detection.',
};
export const stateChip = (s, label) => h('span', { class: 'state', 'data-tip': STATE_HELP[s] || '' }, h('span', { class: `sw ${s || 'missing'}` }), label || STATE_TEXT[s] || fmt.words(s) || '—');
const CLS = { TP: ['good', 'True positive: simulated indicator, detected'], FP: ['critical', 'False positive: benign control, a rule fired'], FN: ['serious', 'False negative: simulated indicator, rules evaluated, none fired'], TN: ['plain', 'True negative: benign control, no rule fired'], excluded: ['plain', 'Excluded from metrics: telemetry missing, unverified or not applicable'], synthetic_only: ['emu', 'Rests on a synthetic record only; excluded from measured metrics'], unattributed: ['plain', 'Not attributed to an execution'] };
export const clsBadge = (c) => (c ? h('span', { class: `badge ${CLS[c]?.[0] || 'plain'}`, 'data-tip': CLS[c]?.[1] || '' }, c === 'synthetic_only' ? 'synthetic only' : c) : '');
export const SEV = { critical: 'critical', high: 'serious', medium: 'warning', low: 'accent', informational: 'plain', warning: 'warning', error: 'critical', verbose: 'plain' };
export const sevBadge = (s) => h('span', { class: `badge ${SEV[s] || 'plain'}` }, s || '—');
const PROV = { observed: ['good', 'Measured', 'Collected from Windows event channels on the lab VM'], derived: ['emu', 'Emulated', 'Recorded lab telemetry transformed by a profile; not a lab measurement, not a bypass'], 'derived+synthetic': ['emu', 'Emulated + synthetic', 'Emulated, with labelled synthetic records added'], synthetic: ['warning', 'Synthetic', 'Fabricated record, labelled as such; excluded from measured metrics'], live: ['accent', 'Live', 'Read from a local event channel by the live collector'], mixed_with_synthetic: ['warning', 'Mixed with synthetic', 'Evidence includes a synthetic record'] };
export const provBadge = (p) => h('span', { class: `badge ${PROV[p]?.[0] || 'plain'}`, 'data-tip': PROV[p]?.[2] || '' }, PROV[p]?.[1] || p || '—');
export const tierBadge = (t) => h('span', { class: 'badge plain', 'data-tip': `Tier ${t}: ${state.meta?.tiers?.[t] || ''}` }, `T${t} ${state.meta?.tiers?.[t] || ''}`);
export const verdictBadge = (v) => h('span', { class: `badge ${{ supported: 'good', rejected: 'critical', inconclusive: 'warning' }[v] || 'plain'}` }, v || 'not evaluated');
export const banner = (kind, title, text, ic) => h('div', { class: `banner ${kind}`, role: kind === 'err' ? 'alert' : 'note' }, icon(ic || (kind === 'warn' || kind === 'err' ? 'warn' : 'info')), h('div', null, title ? h('b', null, title + ' ') : null, text));
export function provenanceBanner(run) {
  if (!run) return null;
  if (run.kind === 'lab_collection') return banner('info', 'Measured data.', `${run.label}: telemetry collected on the lab VM by ${run.harness}. Historical - collected ${fmt.date(run.started_utc)}.`);
  if (run.kind === 'variant_emulation') return banner('emu', 'Emulated profile.', `${run.label}: recorded telemetry of ${runLabel(run.parent_run_id)} transformed by a documented profile. Not a lab measurement and not a bypass; nothing was executed.`, 'flask');
  return banner('info', 'Live session.', `${run.label}: events read from this machine. Not an experiment; no ground truth.`);
}
export const card = (title, body, opts = {}) => h('section', { class: 'card' + (opts.class ? ' ' + opts.class : '') },
  title ? h('header', { class: 'card-head' }, h('h2', null, title, opts.sub ? h('span', { class: 'sub' }, opts.sub) : null), opts.actions || null) : null,
  h('div', { class: 'card-body' + (opts.flush ? ' flush' : '') }, body), opts.foot ? h('footer', { class: 'card-foot' }, opts.foot) : null);
export const empty = (title, text, action) => h('div', { class: 'empty' }, h('b', null, title), text || '', action || null);
export const errorBox = (e, retry) => h('div', { class: 'error-box', role: 'alert' }, h('b', null, 'Could not load this view. '), String(e.message || e), retry ? h('div', { class: 'mt-2' }, h('button', { class: 'btn sm', onclick: retry }, 'Retry')) : null);
export const skeleton = (kind = 'page') => kind === 'page'
  ? h('div', { 'aria-busy': 'true', 'aria-label': 'Loading' }, h('div', { class: 'grid g4 mb' }, [1, 2, 3, 4].map(() => h('div', { class: 'skel kpi' }))), h('div', { class: 'grid g2' }, h('div', { class: 'skel block' }), h('div', { class: 'skel block' })))
  : h('div', { 'aria-busy': 'true', style: 'padding:16px' }, [1, 2, 3, 4, 5].map((i) => h('div', { class: 'skel line', style: `width:${95 - i * 9}%` })));
export const kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter((p) => p && p[1] !== undefined && p[1] !== null && p[1] !== '').map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
export const pre = (v, nowrap) => h('pre', { class: 'code' + (nowrap ? ' nowrap' : ''), tabindex: '0' }, typeof v === 'string' ? v : JSON.stringify(v, null, 2));
export const dl = (path, label, small) => h('a', { class: 'btn' + (small ? ' sm' : ''), href: '/api/v1/download' + qs({ path }), download: '' }, icon('download'), label || 'Download');
export const legendStates = (states) => h('div', { class: 'legend' }, states.map((s) => stateChip(s)));

export function tabs(defs, onChange, initial) {
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const body = h('div');
  let current = null;
  const select = (key) => {
    current = key;
    [...bar.children].forEach((b) => b.setAttribute('aria-selected', String(b.dataset.key === key)));
    clear(body);
    const def = defs.find((d) => d.key === key);
    try { body.append(def.render()); } catch (e) { body.append(errorBox(e)); }
    if (onChange) onChange(key);
  };
  for (const d of defs) bar.append(h('button', { role: 'tab', dataset: { key: d.key }, 'aria-selected': 'false', onclick: () => select(d.key) }, d.label));
  select(defs.some((d) => d.key === initial) ? initial : defs[0].key);
  return h('div', null, bar, body);
}

// Client-side table for small bounded lists; server-paginated tables are built by the telemetry page.
export function table(cols, rows, opts = {}) {
  let sortKey = opts.sort || null; let dir = opts.dir || 1;
  const wrap = h('div', { class: 'table-wrap' });
  const draw = () => {
    clear(wrap);
    if (!rows.length) { wrap.append(empty(opts.emptyTitle || 'Nothing to show', opts.emptyText || '')); return; }
    let data = rows.slice();
    if (sortKey) { const c = cols.find((x) => x.key === sortKey); const val = c.value || ((r) => r[c.key]); data.sort((a, b) => { const x = val(a), y = val(b); return (x == null) - (y == null) || (x > y ? 1 : x < y ? -1 : 0) * dir; }); }
    const thead = h('tr', null, cols.map((c) => h('th', {
      class: (c.right ? 'r ' : '') + (c.sortable === false ? '' : 'sortable'), scope: 'col', 'data-tip': c.tip || null,
      tabindex: c.sortable === false ? null : '0', 'aria-sort': sortKey === c.key ? (dir > 0 ? 'ascending' : 'descending') : null,
      onclick: c.sortable === false ? null : () => { if (sortKey === c.key) dir = -dir; else { sortKey = c.key; dir = 1; } draw(); },
      onkeydown: c.sortable === false ? null : (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.currentTarget.click(); } },
    }, c.label, sortKey === c.key ? h('span', { class: 'arrow' }, dir > 0 ? '▲' : '▼') : null)));
    const tbody = h('tbody', null, data.map((r) => {
      const tr = h('tr', { class: opts.onRow ? 'click' : '', tabindex: opts.onRow ? '0' : null }, cols.map((c) => h('td', { class: (c.right ? 'r ' : '') + (c.class || '') }, c.render ? c.render(r) : (r[c.key] ?? '—'))));
      if (opts.onRow) { tr.addEventListener('click', (e) => { if (!e.target.closest('a,button')) opts.onRow(r); }); tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') opts.onRow(r); }); }
      return tr;
    }));
    wrap.append(h('table', { class: 't' + (opts.dense ? ' dense' : '') }, opts.caption ? h('caption', { class: 'muted', style: 'caption-side:bottom;text-align:left;padding:8px 12px;font-size:12px' }, opts.caption) : null, h('thead', null, thead), tbody));
  };
  draw();
  return wrap;
}

// ---------- drawer, modal, toast, tooltip ----------
let lastFocus = null;
export function openDrawer(title, content) {
  lastFocus = document.activeElement;
  $('#drawer-title').textContent = title;
  clear($('#drawer-body')).append(content);
  $('#drawer').hidden = false; $('#drawer-scrim').hidden = false;
  $('#drawer-close').focus();
}
export function closeDrawer() { if ($('#drawer').hidden) return; $('#drawer').hidden = true; $('#drawer-scrim').hidden = true; if (lastFocus && document.contains(lastFocus)) lastFocus.focus(); }
export function confirmDialog(title, body, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    const scrim = $('#modal-scrim'); const prev = document.activeElement;
    $('#modal-title').textContent = title; clear($('#modal-body')).append(body);
    const ok = $('#modal-ok'); ok.textContent = okLabel; ok.className = 'btn ' + (danger ? 'danger' : 'primary');
    const done = (v) => { scrim.hidden = true; ok.onclick = null; $('#modal-cancel').onclick = null; scrim.onkeydown = null; if (prev) prev.focus(); resolve(v); };
    ok.onclick = () => done(true); $('#modal-cancel').onclick = () => done(false);
    scrim.onkeydown = (e) => { if (e.key === 'Escape') done(false); };
    scrim.hidden = false; $('#modal-cancel').focus();
  });
}
export function toast(title, text, kind = 'info', ms = 5000) {
  const t = h('div', { class: `toast ${kind}`, role: kind === 'err' ? 'alert' : 'status' }, h('div', null, h('b', null, title), text || ''));
  $('#toasts').append(t); setTimeout(() => t.remove(), ms);
}
export function initTooltips() {
  const tip = $('#tip');
  const show = (el, x, y) => {
    const node = el.__tip; const text = el.dataset.tip;
    if (!node && !text) return;
    clear(tip).append(node ? node.cloneNode(true) : text); tip.hidden = false;
    const r = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(window.innerWidth - r.width - 8, x + 14)) + 'px';
    tip.style.top = (y + r.height + 24 > window.innerHeight ? y - r.height - 12 : y + 16) + 'px';
  };
  document.addEventListener('pointermove', (e) => { const el = e.target.closest?.('[data-tip]'); if (el && (el.dataset.tip || el.__tip)) show(el, e.clientX, e.clientY); else tip.hidden = true; });
  document.addEventListener('focusin', (e) => { const el = e.target.closest?.('[data-tip]'); if (el && (el.dataset.tip || el.__tip)) { const r = el.getBoundingClientRect(); show(el, r.left, r.bottom - 12); } });
  document.addEventListener('focusout', () => { tip.hidden = true; });
  document.addEventListener('scroll', () => { tip.hidden = true; }, true);
}
export const withTip = (el, node) => { el.dataset.tip = ''; el.__tip = node; return el; };
export const tipNode = (title, lines) => h('div', null, h('b', null, title), (lines || []).filter(Boolean).map((l) => h('small', null, l)));

// ---------- navigation ----------
export function navigate(url, replace) { if (replace) history.replaceState({}, '', url); else history.pushState({}, '', url); window.dispatchEvent(new Event('arp:navigate')); }
export const params = () => Object.fromEntries(new URLSearchParams(location.search));
export function setParams(obj, replace = true) { const p = new URLSearchParams(location.search); for (const [k, v] of Object.entries(obj)) { if (v === null || v === undefined || v === '') p.delete(k); else p.set(k, v); } const s = p.toString(); const url = location.pathname + (s ? '?' + s : ''); if (replace) history.replaceState({}, '', url); else history.pushState({}, '', url); }
export const link = (href, ...kids) => h('a', { href, 'data-link': '' }, ...kids);
export const copyBtn = (text) => h('button', { class: 'icon-btn', 'aria-label': 'Copy', 'data-tip': 'Copy', onclick: async (e) => { e.stopPropagation(); try { await navigator.clipboard.writeText(text); toast('Copied', '', 'ok', 1500); } catch (_) { toast('Copy failed', 'Clipboard is not available.', 'err'); } } }, icon('copy'));
