import { api, h, qs, clear, card, fmt, sensorName, state, setParams, stateChip, clsBadge, provBadge, verdictBadge, banner, table, toast, confirmDialog, icon, link, legendStates, empty, errorBox, navigate, pre, kv, STATE_TEXT } from '../core.js';
import { barChart, heatmap, ciPlot, C } from '../charts.js';
import { openExecution } from '../drawers.js';
import { watchJob } from './experiments.js';

const checksList = (hyp) => h('ul', { class: 'checks' }, hyp.checks.map((c) => h('li', null, h('span', { class: `mk ${c.passed === true ? 'y' : c.passed === false ? 'n' : 'u'}` }, c.passed === true ? '✓' : c.passed === false ? '✕' : '?'), h('div', null, c.check, h('small', null, c.detail)))));

export async function render(root, { params, rerender }) {
  const refParam = params.reference || (state.meta.runs.find((r) => r.run_id === state.runId)?.kind === 'lab_collection' ? state.runId : null) || state.meta.primary_run;
  const d = await api('/profiles' + qs({ reference: refParam }));
  const ref = d.reference_run_id; const c = C();
  let selected = params.profile || 'VAR-B';
  const defaults = d.profiles.flatMap((p) => p.runs.filter((r) => !r.customised && p.kind !== 'reference').map((r) => r.run_id));
  let chosen = new Set((params.runs ? params.runs.split(',') : defaults).filter((r) => d.profiles.some((p) => p.runs.some((x) => x.run_id === r))));
  const profEl = h('div', { class: 'grid g3 mb' }); const detailEl = h('div'); const cmpEl = h('div'); const jobBox = h('div');

  const drawProfiles = () => {
    clear(profEl);
    for (const p of d.profiles) {
      const dflt = p.runs.find((r) => !r.customised);
      profEl.append(h('button', { class: 'pcard', 'aria-pressed': String(selected === p.profile_id), onclick: () => { selected = p.profile_id; setParams({ profile: selected }); drawProfiles(); drawDetail(); } },
        h('h3', null, h('span', null, p.name), p.kind === 'reference' ? h('span', { class: 'badge good' }, 'measured') : dflt?.hypothesis ? verdictBadge(dflt.hypothesis.verdict) : h('span', { class: 'badge plain' }, 'not run')),
        h('p', null, p.description), h('p', { class: 'muted' }, `${p.profile_id} · ${p.execution_status}`)));
    }
  };

  const drawDetail = () => {
    clear(detailEl);
    const p = d.profiles.find((x) => x.profile_id === selected);
    const dflt = p.runs.find((r) => !r.customised);
    const vars = { ...p.variables };
    const form = h('div', { class: 'grid g3' });
    const V = d.variables;
    const field = (key, node) => h('label', { class: 'field' }, h('span', null, fmt.words(key)), node, h('small', null, V.help[key]));
    const single = (key) => field(key, h('select', { disabled: p.kind === 'reference', onchange: (e) => { const raw = e.target.value; vars[key] = raw === 'true' ? true : raw === 'false' ? false : (typeof V.defaults[key] === 'number' ? Number(raw) : raw); } },
      V.choices[key].map((v) => h('option', { value: String(v), selected: String(vars[key]) === String(v) }, key === 'timing_offset_s' ? `${v} s` : fmt.words(String(v))))));
    const multi = (key) => field(key, h('div', { class: 'row', style: 'gap:10px;min-height:30px' }, V.choices[key].map((v) => h('label', { class: 'check' }, h('input', { type: 'checkbox', disabled: p.kind === 'reference', checked: (vars[key] || []).includes(v),
      onchange: (e) => { const s = new Set(vars[key] || []); if (e.target.checked) s.add(v); else s.delete(v); vars[key] = [...s]; } }), sensorName(v)))));
    form.append(single('script_content'), multi('content_withheld_sensors'), multi('sensors_unavailable'), single('timing_profile'), single('timing_offset_s'), single('event_sequence'), single('process_context'), single('include_synthetic'), single('correlation_strategy'));
    const run = async () => {
      const changed = JSON.stringify(vars) !== JSON.stringify(p.variables);
      const ok = await confirmDialog(`Run ${p.profile_id}?`, h('div', null,
        h('p', null, `Reference: ${d.references.find((r) => r.run_id === ref)?.label}. ${changed ? 'Variables differ from the profile’s defaults, so the result is recorded as a custom run and the predefined hypothesis test will not apply.' : 'Default variables.'}`),
        h('p', null, h('b', null, 'This is a replay. '), 'Recorded telemetry is transformed and re-scored. Nothing is executed on any machine and no security control is touched.')), 'Run profile');
      if (!ok) return;
      try {
        const r = await api('/jobs', { method: 'POST', body: { run_id: ref, profile_id: p.profile_id, variables: changed ? vars : null } });
        watchJob(r.job_id, jobBox, async (job) => { toast(job.status === 'completed' ? 'Profile run completed' : 'Profile run failed', job.title, job.status === 'completed' ? 'ok' : 'err'); if (job.status === 'completed') { setParams({ focus: job.result.run_id }); } });
        jobBox.scrollIntoView({ block: 'nearest' });
      } catch (e) { toast('Could not start', e.message, 'err'); }
    };
    const hyp = dflt?.hypothesis;
    detailEl.append(h('div', { class: 'grid g-main mb' },
      card(`${p.profile_id} · configuration`, h('div', null,
        p.kind === 'reference' ? banner('info', 'Measured baseline.', 'This profile is the lab run itself. It has no variables and is not emulated; every other profile is compared against it.') : null,
        form,
        p.kind !== 'reference' ? h('div', { class: 'row mt' }, h('button', { class: 'btn primary', onclick: run }, icon('play'), 'Run profile'), h('button', { class: 'btn ghost', onclick: drawDetail }, 'Reset to defaults'),
          h('span', { class: 'muted' }, 'Safe analysis parameters only: each one changes what evidence the detector is given, never how a host or security control behaves.')) : null,
        h('div', { class: 'mt' }, jobBox),
        p.runs.length ? h('div', { class: 'mt' }, h('h4', { style: 'margin-bottom:8px' }, 'Runs of this profile'), table([
          { key: 'run_id', label: 'Run', render: (r) => h('span', { class: 'mono' }, r.run_id) }, { key: 'customised', label: 'Variables', render: (r) => (r.customised ? h('span', { class: 'badge warning' }, 'custom') : h('span', { class: 'badge plain' }, 'default')) },
          { key: 'data_provenance', label: 'Data', render: (r) => provBadge(r.data_provenance) }, { key: 'v', label: 'Hypothesis', sortable: false, render: (r) => (r.hypothesis ? verdictBadge(r.hypothesis.verdict) : '—') },
          { key: 'cmp', label: 'Compare', sortable: false, render: (r) => (p.kind === 'reference' ? h('span', { class: 'muted' }, 'always') : h('input', { type: 'checkbox', 'aria-label': `Include ${r.run_id} in comparison`, checked: chosen.has(r.run_id), onclick: (e) => e.stopPropagation(), onchange: (e) => { if (e.target.checked) chosen.add(r.run_id); else chosen.delete(r.run_id); setParams({ runs: [...chosen].join(',') }); drawCompare(); } })) },
          { key: 'open', label: '', sortable: false, render: (r) => link(`/experiments?run_id=${r.run_id}`, 'results') }], p.runs, { dense: true, sort: null })) : null), { sub: p.safety_classification }),
      card('Hypothesis', h('div', null,
        h('p', null, p.hypothesis),
        kv([['Identifier', p.profile_id], ['Expected telemetry', pre(p.expected)], ['Ground truth', p.ground_truth], ['Safety classification', p.safety_classification], ['Execution status', p.execution_status],
          ['Evidence', p.evidence ? h('a', { href: '/api/v1/download' + qs({ path: p.evidence.p }) }, 'Download evidence package') : 'not built yet']]),
        hyp ? h('div', { class: 'mt' }, h('div', { class: 'row mb' }, h('b', null, 'Result:'), verdictBadge(hyp.verdict), h('span', { class: 'muted' }, `n = ${hyp.n_executions} executions`)), checksList(hyp), h('p', { class: 'def mt-2' }, hyp.scope_of_claim))
          : p.kind === 'reference' ? h('p', { class: 'def mt' }, 'The baseline has no hypothesis test of its own; its measured outcomes are the reference for the others.') : h('p', { class: 'def mt' }, 'Not evaluated: run the profile with its default variables.')), { sub: 'supported / rejected / inconclusive' })));
  };

  const drawCompare = async () => {
    clear(cmpEl);
    if (!chosen.size) { cmpEl.append(card('Comparison workspace', empty('Select profile runs to compare', 'Tick "Compare" on one or more profile runs above. The measured baseline is always included.'))); return; }
    let cmp;
    try { cmp = await api('/profiles/compare' + qs({ reference: ref, runs: [...chosen].join(',') })); } catch (e) { cmpEl.append(errorBox(e, drawCompare)); return; }
    const P = cmp.profiles; const lab = (p) => (p.customised ? p.profile_id + '*' : p.profile_id);
    const sensors = state.meta.sensors.filter((s) => state.meta.evaluated_sensors.includes(s.sensor_id));
    const hm = heatmap({ columns: sensors, rows: P.map((p) => ({ key: p.run_id, label: lab(p), sublabel: p.is_baseline ? 'measured' : 'emulated', cells: Object.fromEntries(Object.entries(p.sensors).map(([s, v]) => [s, { ...v, outcome: v.state, note: `${v.detected} detected of ${v.evaluable} evaluable simulated-indicator executions; ${v.false_positives} false positive(s)` }])) })),
      cellText: (cell, st) => (cell.evaluable ? `${cell.detected}/${cell.evaluable}` : { missing: '', unverified: '?', not_applicable: '–' }[st] || ''),
      onCell: (r) => navigate('/experiments' + qs({ run_id: r.key })), onRow: (r) => navigate('/experiments' + qs({ run_id: r.key })) });
    const barEl = h('div', { class: 'chart' }); const tiers = ['tier1', 'tier2', 'tier3', 'tier4'];
    barChart(barEl, { categories: P.map(lab), series: tiers.map((t, i) => ({ name: `Tier ${i + 1} detected`, data: P.map((p) => p.metrics[t].tp), color: [c.s1, c.s2, c.s3, c.s4][i] })),
      tooltipExtra: (i) => P[i].footprint?.statement || 'Measured baseline', onClick: (i) => navigate('/experiments' + qs({ run_id: P[i].run_id })) });
    const volEl = h('div', { class: 'chart sm' }); const vs = ['ps_4104', 'ps_4103', 'sec_4688', 'sysmon'];
    barChart(volEl, { categories: P.map(lab), stacked: true, series: vs.map((s, i) => ({ name: sensorName(s), data: P.map((p) => p.event_volume[s] || 0), color: [c.s1, c.s2, c.s3, c.s4][i] })),
      tooltipExtra: () => 'Fewer events is not fewer detections: see the footprint table.' });
    const row = (label, fn, tip) => h('tr', null, h('th', { scope: 'row', 'data-tip': tip || null, style: 'position:static' }, label), P.map((p) => h('td', null, fn(p))));
    const side = h('div', { class: 'table-wrap' }, h('table', { class: 't dense' },
      h('thead', null, h('tr', null, h('th', null, ''), P.map((p) => h('th', null, lab(p), ' ', provBadge(p.data_provenance))))),
      h('tbody', null,
        row('Hypothesis', (p) => (p.hypothesis ? verdictBadge(p.hypothesis.verdict) : h('span', { class: 'muted' }, 'reference'))),
        row('Expected observations', (p) => { const pr = d.profiles.find((x) => x.profile_id === p.profile_id); return h('span', { class: 'def' }, Object.entries(pr?.expected || {}).map(([k, v]) => `${fmt.words(k)}: ${v}`).join('; ')); }),
        row('Actual: confirmed detections', (p) => `${p.metrics.combined.tp} of ${p.metrics.combined.positives} evaluable`, 'Simulated-indicator executions detected by at least one rule'),
        row('Missed (rules ran, none fired)', (p) => p.metrics.combined.fn), row('False positives', (p) => (p.metrics.combined.fp ? h('span', { class: 'badge critical' }, p.metrics.combined.fp) : '0')),
        row('Excluded outcomes', (p) => Object.entries(p.metrics.combined.excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ') || '0', 'Missing, unverified or synthetic-only; never counted as misses'),
        ...tiers.map((t, i) => row(`Tier ${i + 1} detected / evaluable`, (p) => { const m = p.metrics[t]; return m.evaluable ? `${m.tp} / ${m.positives}` : h('span', { class: 'row', style: 'gap:6px' }, stateChip(Object.keys(m.excluded)[0] || 'missing')); })),
        row('Sensor coverage', (p) => h('span', { class: 'row', style: 'gap:3px' }, sensors.map((s) => h('span', { class: `sw ${p.sensors[s.sensor_id].state}`, 'data-tip': `${s.name}: ${STATE_TEXT[p.sensors[s.sensor_id].state]}` })))),
        row('Missing events vs baseline', (p) => (p.is_baseline ? '—' : p.footprint.delta_event_volume)), row('Events available', (p) => p.event_total), row('Synthetic records', (p) => p.synthetic_events),
        row('Rule detections', (p) => p.detections_total + (p.detections_synthetic_only ? ` (+${p.detections_synthetic_only} on synthetic only)` : '')),
        row('Time to first detection', (p) => (p.metrics.combined.time_to_detect_ms.n ? `${fmt.ms(p.metrics.combined.time_to_detect_ms.median)} (n = ${p.metrics.combined.time_to_detect_ms.n})` : '—'), 'First supporting event minus execution start, true positives only'),
        row('Execution duration', (p) => (p.is_baseline ? `${fmt.ms(p.reference_duration_ms)} (lab)` : `${fmt.ms((p.processing_s || 0) * 1000)} processing; lab timings replayed`), 'Emulated profiles execute nothing; only processing time is theirs'),
        row('Paired test vs baseline (Tier 3)', (p) => (p.is_baseline ? '—' : h('span', { 'data-tip': p.paired_vs_baseline.tier3.mcnemar.assumptions.map((a) => `${a.name}: ${a.detail}`).join(' ') }, fmt.words(p.paired_vs_baseline.tier3.mcnemar.verdict), ` (${p.paired_vs_baseline.tier3.baseline_only} vs ${p.paired_vs_baseline.tier3.profile_only} discordant)`)), 'Exact McNemar test on executions evaluable under both'),
        row('Detection footprint', (p) => (p.is_baseline ? 'reference' : h('span', { class: 'def' }, p.footprint.statement))))));
    const recall = ciPlot(P.flatMap((p) => tiers.concat('combined').map((t) => ({ label: `${lab(p)} · ${t === 'combined' ? 'combined' : t.replace('tier', 'T')}`, p: p.metrics[t].recall, color: p.is_baseline ? c.s1 : c.s5, emptyText: `not evaluable (${Object.keys(p.metrics[t].excluded).map(fmt.words).join(', ') || 'no positives'})`, onClick: () => navigate('/experiments' + qs({ run_id: p.run_id })) }))), { labelWidth: 170 });
    cmpEl.append(
      h('div', { class: 'section-title' }, h('h2', null, 'Comparison workspace'), h('span', { class: 'muted' }, `${P.length} profiles · ${cmp.n_executions} paired executions (${cmp.positives} simulated-indicator, ${cmp.negatives} benign) · * = custom variables`)),
      banner('info', 'How to read this.', cmp.reading_guide),
      h('div', { class: 'grid g2 mb' },
        card('Detection matrix', h('div', null, h('div', { class: 'mb' }, legendStates(['detected', 'not_detected', 'missing', 'unverified', 'not_applicable'])), hm), { sub: 'profile × sensor · detected / evaluable' }),
        card('Confirmed detections by tier', barEl, { sub: 'grouped by profile' })),
      h('div', { class: 'mb' }, card('Side by side', side, { flush: true, actions: h('div', { class: 'row' }, h('button', { class: 'btn sm', onclick: async () => { try { const r = await api('/reports/generate', { method: 'POST', body: { kind: 'comparison', reference_run_id: ref, run_ids: [...chosen], formats: ['html', 'pdf', 'csv', 'json'] } }); toast('Comparison report generated', `${r.reports.length} files`, 'ok'); navigate('/reports'); } catch (e) { toast('Report failed', e.message, 'err'); } } }, icon('reports'), 'Generate report')) })),
      h('div', { class: 'grid g2' },
        card('Detection coverage with 95% intervals', recall, { sub: 'recall on evaluable simulated-indicator executions', foot: 'Blue: measured baseline. Pink: emulated. Rows without a mark could not be evaluated.' }),
        card('Telemetry availability', volEl, { sub: 'events available to the detector, by sensor', foot: 'A reduction here is a change in what could be seen, not in what was detected.' })));
  };

  const refSel = h('select', { 'aria-label': 'Reference lab run', onchange: (e) => navigate('/variant-lab' + qs({ reference: e.target.value })) }, d.references.map((r) => h('option', { value: r.run_id, selected: r.run_id === ref }, r.label)));
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Variant laboratory'), h('p', null, 'Controlled observation profiles, each a documented transformation of recorded lab telemetry, scored by the same detection engine as the baseline.')),
      h('label', { class: 'field' }, h('span', null, 'Reference lab run'), refSel)),
    banner('emu', 'Emulation, not evasion.', 'A profile changes the evidence the detector is given: which sensors exist, whether script text is available, how events are timed. It never produces a command, never touches a host and is not a bypass variant. A result here says nothing about whether any technique would evade Microsoft Defender.', 'flask'),
    profEl, detailEl, cmpEl);
  drawProfiles(); drawDetail(); await drawCompare();
  const onJob = () => { if (document.getElementById('drawer').hidden) rerender(); };
  window.addEventListener('arp:job-finished', onJob);
  return () => window.removeEventListener('arp:job-finished', onJob);
}
