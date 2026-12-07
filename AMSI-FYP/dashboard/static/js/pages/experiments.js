import { api, h, qs, clear, card, fmt, sensorName, provenanceBanner, runOf, state, setParams, stateChip, clsBadge, provBadge, banner, table, openDrawer, kv, toast, confirmDialog, tabs, icon, link, dl, verdictBadge, empty, errorBox, skeleton, pre } from '../core.js';
import { openExecution } from '../drawers.js';

export function jobPanel(job, stagesDef) {
  const st = job.stages || stagesDef.map((s) => ({ ...s, status: 'pending' }));
  const badge = { completed: 'good', failed: 'critical', running: 'accent', queued: 'plain' }[job.status] || 'plain';
  return h('div', null,
    h('div', { class: 'row between mb' }, h('div', null, h('b', null, job.title), h('div', { class: 'muted mono' }, job.job_id)), h('span', { class: `badge ${badge}` }, job.status)),
    job.status === 'failed' ? banner('err', 'Job failed.', job.result?.error || 'See the log below.') : null,
    job.status === 'completed' ? banner('ok', 'Completed.', h('span', null, `Analysis ${job.result.analysis_id}. `, job.result.hypothesis ? ['Hypothesis: ', verdictBadge(job.result.hypothesis), ' '] : null,
      link(`/experiments?run_id=${job.result.run_id}`, 'Open results'), ' · ', h('a', { href: '/api/v1/download' + qs({ path: job.result.package }) }, 'Download evidence package')), 'check') : null,
    h('ol', { class: 'stages' }, st.map((s, i) => h('li', { class: s.status }, h('span', { class: 'n' }, s.status === 'completed' ? '✓' : s.status === 'failed' ? '!' : i + 1),
      h('div', null, h('b', null, s.name), h('small', null, s.detail || { pending: 'waiting', running: 'in progress…', skipped: 'not run (an earlier stage failed)' }[s.status] || '')),
      h('span', { class: 'ms' }, s.duration_ms != null ? fmt.ms(s.duration_ms) : '')))),
    job.log ? h('details', { class: 'mt', open: job.status === 'failed' }, h('summary', { class: 't2', style: 'cursor:pointer' }, 'Execution log'), pre(job.log)) : null);
}

export async function watchJob(jobId, target, onDone) {
  let stop = false;
  const tick = async () => {
    if (stop || !document.contains(target)) return;
    try {
      const [job, list] = await Promise.all([api('/jobs/' + jobId), api('/jobs')]);
      clear(target).append(jobPanel(job, list.stages));
      if (job.status === 'completed' || job.status === 'failed') { if (onDone) onDone(job); return; }
    } catch (e) { clear(target).append(errorBox(e)); return; }
    setTimeout(tick, 700);
  };
  tick();
  return () => { stop = true; };
}

async function openExperiment(id, runId, rerender) {
  openDrawer(id, skeleton('lines'));
  try {
    const [e, profs] = await Promise.all([api('/experiments/' + id), api('/profiles')]);
    const lab = e.executions.filter((x) => x.kind === 'lab_collection');
    const emu = e.executions.filter((x) => x.kind !== 'lab_collection');
    const refRun = (lab.find((x) => x.run_id === runId) || lab[lab.length - 1] || {}).run_id;
    const jobBox = h('div');
    const profSel = h('select', null, profs.profiles.map((p) => h('option', { value: p.profile_id }, p.profile_id === 'BASELINE' ? 'BASELINE — re-analyse recorded lab telemetry' : `${p.profile_id} — ${p.name.split('— ')[1] || p.name}`)));
    const refSel = h('select', null, lab.map((x) => h('option', { value: x.run_id, selected: x.run_id === refRun }, x.label)));
    const run = async () => {
      const profile = profSel.value;
      const ok = await confirmDialog('Run this experiment?', h('div', null,
        h('p', null, `Experiment ${id} on ${refSel.selectedOptions[0].textContent}, profile ${profile}.`),
        h('p', null, h('b', null, 'Mode: replay. '), 'The platform re-processes telemetry the lab harness already recorded',
          profile === 'BASELINE' ? '.' : ' through the selected profile’s transformation.', ' Nothing is executed on this or any other machine. New lab measurements come only from running the harness on the lab VM.')), 'Run');
      if (!ok) return;
      try {
        const r = await api('/jobs', { method: 'POST', body: { run_id: refSel.value, profile_id: profile, experiment_id: id } });
        toast('Job started', r.job_id, 'info', 2500);
        watchJob(r.job_id, jobBox, (job) => { toast(job.status === 'completed' ? 'Job completed' : 'Job failed', job.title, job.status === 'completed' ? 'ok' : 'err'); });
      } catch (err) { toast('Could not start', err.message, 'err'); }
    };
    const execTable = (list, withSeq) => table([
      withSeq ? { key: 'run_sequence', label: 'Run #', right: true } : { key: 'run_profile', label: 'Profile' },
      { key: 'label', label: 'Run' }, { key: 'data_provenance', label: 'Data', render: (r) => provBadge(r.data_provenance) },
      { key: 'outcome', label: 'Outcome', render: (r) => stateChip(r.outcome) }, { key: 'classification', label: 'Class', render: (r) => clsBadge(r.classification) },
      { key: 'events', label: 'Events', right: true }, { key: 'detections', label: 'Detections', right: true }, { key: 'duration_ms', label: 'Duration', right: true, render: (r) => fmt.ms(r.duration_ms) },
      { key: 'exec_status', label: 'Harness status' }], list, { dense: true, sort: null, onRow: (r) => openExecution(r.execution_id), emptyTitle: 'No executions' });
    const cmpCols = lab.concat(emu);
    const compare = h('div', { class: 'table-wrap' }, h('table', { class: 't dense' },
      h('thead', null, h('tr', null, h('th', null, 'Scope'), cmpCols.map((x) => h('th', null, x.kind === 'lab_collection' ? x.label : x.run_profile)))),
      h('tbody', null, [['combined', 'Combined', (x) => x.outcome], ...['tier1', 'tier2', 'tier3', 'tier4'].map((t) => [t, t.replace('tier', 'Tier '), (x) => x.tiers[t]]), ...state.meta.evaluated_sensors.map((s) => [s, sensorName(s), (x) => x.sensors[s]])]
        .map(([, label, get]) => h('tr', null, h('td', null, label), cmpCols.map((x) => h('td', null, stateChip(get(x)))))))));
    openDrawer(`${e.experiment_id} · ${e.name}`, h('div', null,
      h('div', { class: 'row mb' }, h('span', { class: 'badge plain' }, `Group ${e.group_id}: ${e.group.name}`), h('span', { class: `badge ${e.ground_truth === 'positive' ? 'warning' : 'plain'}` }, `ground truth: ${e.ground_truth}`), h('span', { class: 'badge plain' }, `safety: ${e.safety_classification}`)),
      kv([['Research hypothesis', e.hypothesis], ['Description', e.description], ['Category', e.group.description], ['Variables', pre(e.variables)], ['Ground-truth rationale', e.ground_truth_rationale],
        ['Planned ID (experiments.yaml)', e.planned_id || 'none'], ['Design notes', e.design_notes || null],
        ['Expected telemetry', h('div', { class: 'row' }, Object.entries(e.expected).map(([s, v]) => h('span', { class: 'badge plain', 'data-tip': 'yes: should record · no: should not · maybe: configuration dependent' }, `${sensorName(s)}: ${v}`)))]]),
      h('h4', null, `Lab executions (${lab.length})`), execTable(lab, true),
      h('h4', null, `Profile executions (${emu.length})`), emu.length ? execTable(emu, false) : h('p', { class: 'muted' }, 'No emulation profile has replayed this experiment. Groups C–E cannot be replayed: no events were saved for them.'),
      h('h4', null, 'Compare executions'), compare,
      h('h4', null, 'Run'),
      lab.length ? h('div', null, h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Reference lab run'), refSel), h('label', { class: 'field' }, h('span', null, 'Profile'), profSel), h('button', { class: 'btn primary', style: 'align-self:flex-end', onclick: run }, icon('play'), 'Run / repeat')),
        h('p', { class: 'def mt-2' }, 'Replay mode only. Each stage is recorded; identical inputs return the stored analysis instead of creating a duplicate.'), h('div', { class: 'mt' }, jobBox)) : h('p', { class: 'muted' }, 'This experiment has not been executed in any lab run.'),
      h('h4', null, 'Export evidence'),
      h('div', { class: 'row' }, lab.concat(emu).slice(0, 8).map((x) => h('a', { class: 'btn sm', href: '/evidence', 'data-link': '' }, icon('evidence'), x.kind === 'lab_collection' ? x.label : x.run_profile)),
        h('span', { class: 'muted' }, 'Packages are built and downloaded in the Evidence Repository.'))));
  } catch (err) { openDrawer(id, errorBox(err)); }
}

export async function render(root, { runId, params, rerender }) {
  const [d, jobs] = await Promise.all([api('/experiments' + qs({ run_id: runId })), api('/jobs')]);
  const run = runOf(runId);
  let group = params.group || '';
  const listEl = h('div');
  const draw = () => {
    clear(listEl);
    const groups = d.groups.filter((g) => !group || g.group_id === group);
    for (const g of groups) {
      const rows = d.experiments.filter((e) => e.group_id === g.group_id);
      listEl.append(h('div', { class: 'mb' }, card(`Group ${g.group_id}: ${g.name}`, h('div', null, h('p', { class: 'def', style: 'padding:10px 16px 0' }, g.description), table([
        { key: 'experiment_id', label: 'ID', render: (r) => h('b', null, r.experiment_id) }, { key: 'name', label: 'Name' },
        { key: 'ground_truth', label: 'Truth', render: (r) => h('span', { class: `badge ${r.ground_truth === 'positive' ? 'warning' : 'plain'}`, 'data-tip': r.ground_truth_rationale }, r.ground_truth === 'positive' ? 'simulated indicator' : 'benign') },
        { key: 'outcome', label: 'Detection result', render: (r) => (r.executed ? h('span', { class: 'row', style: 'gap:6px', 'data-tip': r.reason }, stateChip(r.outcome), clsBadge(r.classification)) : h('span', { class: 'muted' }, 'not in this run')) },
        { key: 'sensors', label: 'Telemetry by sensor', sortable: false, render: (r) => (r.executed ? h('span', { class: 'row', style: 'gap:3px' }, state.meta.evaluated_sensors.map((s) => h('span', { class: `sw ${r.sensors[s].observation || 'missing'}`, 'data-tip': `${sensorName(s)}: ${fmt.words(r.sensors[s].observation)}${r.sensors[s].event_count != null ? ' (' + r.sensors[s].event_count + ', ' + fmt.words(r.sensors[s].basis) + ')' : ''}` }))) : '') },
        { key: 'event_count', label: 'Events', right: true, render: (r) => (r.executed ? r.event_count : '—') },
        { key: 'duration_ms', label: 'Duration', right: true, render: (r) => (r.executed ? fmt.ms(r.duration_ms) : '—') },
        { key: 'lab_runs', label: 'Lab runs', right: true, tip: 'Number of lab runs in which this experiment was executed' },
        { key: 'exec_status', label: 'Harness', render: (r) => (r.executed ? h('span', { class: `badge ${r.exec_status === 'passed' ? 'good' : r.exec_status === 'replayed' ? 'emu' : 'critical'}`, 'data-tip': d.pass_fail_note }, r.exec_status) : '—') },
        { key: 'safety_classification', label: 'Safety' },
      ], rows, { sort: null, onRow: (r) => { setParams({ experiment: r.experiment_id }); openExperiment(r.experiment_id, runId, rerender); } })), { flush: true, sub: `${rows.length} experiments` })));
    }
  };
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Group filter' }, [['', 'All groups'], ...d.groups.map((g) => [g.group_id, 'Group ' + g.group_id])].map(([v, t]) => h('button', { 'aria-pressed': String(group === v), onclick: (e) => { group = v; setParams({ group: v }); [...seg.children].forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); draw(); } }, t)));
  const counts = d.experiments.filter((e) => e.executed).reduce((a, e) => { a[e.classification] = (a[e.classification] || 0) + 1; return a; }, {});
  const jobBox = h('div');
  const jobsCard = card('Execution history', h('div', null,
    table([{ key: 'created_utc', label: 'Started (UTC)', render: (j) => fmt.date(j.created_utc) }, { key: 'title', label: 'Job' }, { key: 'status', label: 'Status', render: (j) => h('span', { class: `badge ${{ completed: 'good', failed: 'critical', running: 'accent' }[j.status] || 'plain'}` }, j.status) },
      { key: 'r', label: 'Result', sortable: false, render: (j) => (j.result?.run_id ? link(`/experiments?run_id=${j.result.run_id}`, j.result.run_id) : j.result?.error || '—') }],
      jobs.jobs, { dense: true, sort: null, onRow: (j) => { clear(jobBox); watchJob(j.job_id, jobBox); jobBox.scrollIntoView({ block: 'nearest' }); }, emptyTitle: 'No jobs yet', emptyText: 'Open an experiment and use Run / repeat.' }),
    h('div', { style: 'padding:0 16px 16px' }, jobBox)), { flush: true, sub: 'pipeline jobs, ten recorded stages each' });
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Experiments'), h('p', null, 'The 23-experiment matrix as executed by the lab harness, in five groups. Results shown are for the selected dataset; open an experiment for its definition, every execution, and to run it again.')), seg),
    provenanceBanner(run),
    banner('info', 'Reading the result column.', `${counts.TP || 0} true positive, ${counts.FP || 0} false positive, ${counts.TN || 0} true negative, ${counts.FN || 0} false negative; ${(counts.excluded || 0) + (counts.synthetic_only || 0)} excluded because their telemetry is missing, unverified or synthetic. "Harness: passed" only means the test ran.`),
    listEl, jobsCard);
  draw();
  if (params.job) { watchJob(params.job, jobBox); }
  if (params.execution) openExecution(params.execution); else if (params.experiment) openExperiment(params.experiment, runId, rerender);
  const onJob = () => { if (document.getElementById('drawer').hidden) rerender(); };
  window.addEventListener('arp:job-finished', onJob);
  return () => window.removeEventListener('arp:job-finished', onJob);
}
