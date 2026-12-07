// Application shell: routing, top bar, notifications.
import { api, state, h, clear, $, hydrateIcons, initTooltips, navigate, params, closeDrawer, skeleton, errorBox, toast, icon, setParams } from './core.js';
import { disposeCharts } from './charts.js';

const ROUTES = {
  '/': ['overview', 'Overview', () => import('./pages/overview.js')],
  '/live': ['live', 'Live Monitoring', () => import('./pages/live.js')],
  '/experiments': ['experiments', 'Experiments', () => import('./pages/experiments.js')],
  '/variant-lab': ['variant-lab', 'Variant Laboratory', () => import('./pages/variantlab.js')],
  '/detections': ['detections', 'Detection Analysis', () => import('./pages/detections.js')],
  '/telemetry': ['telemetry', 'Telemetry Explorer', () => import('./pages/telemetry.js')],
  '/correlation': ['correlation', 'Event Correlation', () => import('./pages/correlation.js')],
  '/sensors': ['sensors', 'Sensor Management', () => import('./pages/sensors.js')],
  '/statistics': ['statistics', 'Statistical Analysis', () => import('./pages/statistics.js')],
  '/rules': ['rules', 'Detection Rules', () => import('./pages/rules.js')],
  '/reports': ['reports', 'Reports', () => import('./pages/outputs.js').then((m) => ({ render: m.reports }))],
  '/evidence': ['evidence', 'Evidence Repository', () => import('./pages/outputs.js').then((m) => ({ render: m.evidence }))],
  '/lab-config': ['lab-config', 'Laboratory Configuration', () => import('./pages/system.js').then((m) => ({ render: m.labConfig }))],
  '/settings': ['settings', 'System Settings', () => import('./pages/system.js').then((m) => ({ render: m.settings }))],
  '/demo': ['demo', 'Bypass Comparison', () => import('./pages/demo.js')],
};
let cleanup = null; let token = 0;

async function refreshMeta() {
  state.meta = await api('/meta');
  const sel = $('#run-select'); const cur = state.runId || params().run_id || state.meta.primary_run;
  clear(sel);
  const groups = [['lab_collection', 'Measured (lab runs)'], ['variant_emulation', 'Emulated (profiles)'], ['live_session', 'Live sessions']];
  for (const [kind, label] of groups) {
    const rs = state.meta.runs.filter((r) => r.kind === kind);
    if (!rs.length) continue;
    const og = h('optgroup', { label });
    for (const r of rs) og.append(h('option', { value: r.run_id }, r.label));
    sel.append(og);
  }
  state.runId = state.meta.runs.some((r) => r.run_id === cur) ? cur : state.meta.primary_run;
  if (state.runId) sel.value = state.runId;
  $('#chip-lab .chip-text').textContent = state.meta.lab.host ? `${state.meta.lab.host} · ${state.meta.lab.os || ''} ${state.meta.lab.build || ''}`.trim() : 'No lab manifest';
  updateStatus();
}
function updateStatus() {
  const m = state.meta; if (!m) return;
  const col = $('#chip-collection'); col.classList.toggle('live', m.collection.active);
  col.querySelector('.chip-text').textContent = m.collection.active ? 'Live collection running' : 'Historical data';
  col.title = m.collection.statement;
  const job = $('#chip-job'); job.classList.toggle('busy', !!m.job);
  job.querySelector('.chip-text').textContent = m.job ? `Running: ${m.job.title}` : 'No job running';
  job.href = m.job ? `/experiments?job=${m.job.job_id}` : '/experiments';
}
async function pollStatus() {
  try {
    const m = await api('/meta');
    const jobWas = state.meta?.job?.job_id; state.meta.collection = m.collection; state.meta.job = m.job;
    if (jobWas && !m.job) { state.meta.runs = m.runs; await refreshMeta(); refreshNotifications(); window.dispatchEvent(new CustomEvent('arp:job-finished', { detail: jobWas })); }
    updateStatus();
  } catch (_) { /* transient */ }
}
async function refreshNotifications() {
  try {
    const n = await api('/notifications');
    const c = $('#notif-count'); c.hidden = !n.count; c.textContent = n.count; c.classList.toggle('err', n.errors > 0);
    const pop = clear($('#notif-pop'));
    pop.append(h('div', { class: 'card-head' }, h('h2', null, 'Notifications'), h('span', { class: 'muted' }, `${n.count}`)));
    if (!n.items.length) pop.append(h('div', { class: 'empty' }, h('b', null, 'Nothing to report'), 'No data-quality notes or job results.'));
    for (const i of n.items) pop.append(h('a', { class: 'note-item', href: i.link, 'data-link': '' }, h('span', { class: `badge ${{ error: 'critical', warning: 'warning', success: 'good', info: 'plain' }[i.level]}` }, i.level), ' ', i.title, h('small', null, i.detail)));
  } catch (_) { /* transient */ }
}

async function render() {
  const my = ++token;
  const path = location.pathname.replace(/\/+$/, '') || '/';
  const route = ROUTES[path];
  const main = $('#main');
  if (cleanup) { try { cleanup(); } catch (_) { /* ignore */ } cleanup = null; }
  disposeCharts(); closeDrawer(); $('#notif-pop').hidden = true; $('#sidebar').classList.remove('open');
  document.querySelectorAll('.nav-item').forEach((a) => a.classList.toggle('active', route && a.dataset.page === route[0]));
  document.querySelectorAll('.nav-item.active').forEach((a) => a.setAttribute('aria-current', 'page'));
  document.querySelectorAll('.nav-item:not(.active)').forEach((a) => a.removeAttribute('aria-current'));
  if (!route) {
    $('#page-title').textContent = 'Not found'; document.title = 'Not found · AMSI Research Platform';
    clear(main).append(h('div', { class: 'empty' }, h('b', null, 'Page not found'), `No page at ${path}.`, h('div', null, h('a', { class: 'btn', href: '/', 'data-link': '' }, 'Go to Overview'))));
    return;
  }
  $('#page-title').textContent = route[1]; document.title = `${route[1]} · AMSI Research Platform`;
  const p = params();
  if (p.run_id && state.meta?.runs.some((r) => r.run_id === p.run_id)) { state.runId = p.run_id; $('#run-select').value = p.run_id; }
  clear(main).append(skeleton('page'));
  try {
    const mod = await route[2]();
    if (my !== token) return;
    const root = h('div');
    const result = await mod.render(root, { runId: state.runId, params: p, rerender: render });
    if (my !== token) { if (typeof result === 'function') result(); return; }
    clear(main).append(root); hydrateIcons(main); main.scrollTop = 0;
    if (typeof result === 'function') cleanup = result;
  } catch (e) {
    if (my !== token) return;
    console.error(e);
    clear(main).append(errorBox(e, render));
  }
}

document.addEventListener('click', (e) => {
  const a = e.target.closest('a[data-link]');
  if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0 && a.origin === location.origin) { e.preventDefault(); navigate(a.pathname + a.search); return; }
  if (!e.target.closest('#notif-pop, #notif-btn')) { $('#notif-pop').hidden = true; $('#notif-btn').setAttribute('aria-expanded', 'false'); }
});
window.addEventListener('popstate', render);
window.addEventListener('arp:navigate', render);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { if (!$('#modal-scrim').hidden) return; closeDrawer(); $('#notif-pop').hidden = true; } });
$('#drawer-close').addEventListener('click', closeDrawer);
$('#drawer-scrim').addEventListener('click', closeDrawer);
$('#menu-btn').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
$('#notif-btn').addEventListener('click', () => { const pop = $('#notif-pop'); pop.hidden = !pop.hidden; $('#notif-btn').setAttribute('aria-expanded', String(!pop.hidden)); if (!pop.hidden) { hydrateIcons(pop); } });
$('#run-select').addEventListener('change', (e) => { state.runId = e.target.value; setParams({ run_id: state.runId, execution: null, event: null, focus: null }, false); render(); });

window.arpRefreshMeta = refreshMeta;
(async function start() {
  hydrateIcons(); initTooltips();
  try {
    await refreshMeta();
    try { state.settings = await api('/settings'); } catch (_) { state.settings = {}; }
    if (!state.meta.primary_run) toast('No lab runs ingested', 'Run "python -m arp bootstrap" in the project folder.', 'err', 12000);
  } catch (e) { clear($('#main')).append(errorBox(e, () => location.reload())); return; }
  await render(); refreshNotifications();
  setInterval(pollStatus, 4000); setInterval(refreshNotifications, 30000);
})();
