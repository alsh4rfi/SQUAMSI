import { api, h, qs, card, fmt, sensorName, provenanceBanner, runOf, table, tabs, banner, stateChip, setParams, navigate, state, empty, runLabel } from '../core.js';
import { ciPlot, barChart, C } from '../charts.js';

const VERDICT = { significant: ['accent', 'Significant at α = 0.05'], not_significant: ['plain', 'Not significant at α = 0.05'], insufficient_data: ['warning', 'Insufficient data'] };
export function testCard(title, t, what) {
  if (!t) return card(title, empty('Not applicable', 'There is no data this test could be run on.'));
  const v = VERDICT[t.verdict];
  return card(title, h('div', null,
    h('p', { class: 'def' }, what),
    h('div', { class: 'row mb' }, h('span', { class: `badge ${v[0]}` }, v[1]), h('span', { class: 't2' }, `statistic ${t.statistic ?? '—'}${t.df != null ? ` · df ${t.df}` : ''} · p ${t.valid && t.p_value != null ? t.p_value : t.p_value != null ? t.p_value + ' (not interpretable)' : '—'} · n ${t.n}`)),
    h('ul', { class: 'checks' }, t.assumptions.map((a) => h('li', null, h('span', { class: `mk ${a.met ? 'y' : 'n'}` }, a.met ? '✓' : '✕'), h('div', null, a.name, h('small', null, a.detail))))),
    t.note ? h('p', { class: 'def mt-2' }, t.note) : null));
}

export async function render(root, { runId, params }) {
  const d = await api('/statistics' + qs({ run_id: runId }));
  const run = runOf(runId); const c = C(); const M = d.metrics;
  const go = () => navigate('/detections' + qs({ run_id: runId }));
  const scopes = [['combined', 'All tiers combined'], ['tier1', 'Tier 1 Basic'], ['tier2', 'Tier 2 Contextual'], ['tier3', 'Tier 3 Correlated'], ['tier4', 'Tier 4 Behavioural']];
  const metricRow = (m, label) => ({ label, tp: m.tp, fp: m.fp, tn: m.tn, fn: m.fn, m });
  const metricCols = [{ key: 'label', label: 'Scope' }, { key: 'tp', label: 'TP', right: true }, { key: 'fp', label: 'FP', right: true }, { key: 'tn', label: 'TN', right: true }, { key: 'fn', label: 'FN', right: true },
    { key: 'p', label: 'Precision', sortable: false, render: (r) => fmt.rate(r.m.precision) }, { key: 'r', label: 'Recall / coverage', sortable: false, render: (r) => fmt.rate(r.m.recall) }, { key: 's', label: 'Specificity', sortable: false, render: (r) => fmt.rate(r.m.specificity) },
    { key: 'fpr', label: 'False-positive rate', sortable: false, render: (r) => fmt.rate(r.m.false_positive_rate) }, { key: 'f1', label: 'F1', right: true, sortable: false, render: (r) => r.m.f1 ?? '—' },
    { key: 'mttd', label: 'Time to detect (median)', sortable: false, render: (r) => (r.m.time_to_detect_ms.n ? `${fmt.ms(r.m.time_to_detect_ms.median)} (n = ${r.m.time_to_detect_ms.n})` : '—'), tip: 'First supporting event minus execution start; true positives only' },
    { key: 'acc', label: 'Accuracy', sortable: false, render: (r) => h('span', { class: 'muted', 'data-tip': r.m.accuracy_caveat }, fmt.rate(r.m.accuracy)) },
    { key: 'ex', label: 'Excluded', right: true, sortable: false, render: (r) => h('span', { 'data-tip': Object.entries(r.m.excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ') || 'none' }, r.m.excluded_total) }];

  const overview = () => h('div', { class: 'stack' },
    h('div', { class: 'grid g2' },
      card('Detection coverage (recall) with exact 95% intervals', ciPlot(scopes.map(([s, l]) => ({ label: l, p: M[s].recall, sub: `Excluded: ${M[s].excluded_total}`, onClick: go })), { labelWidth: 150 }), { sub: 'simulated-indicator executions', foot: 'The whisker is the Clopper–Pearson interval. With n = 4 it spans most of the scale: the point estimate alone should not be quoted.' }),
      card('Precision with exact 95% intervals', ciPlot(scopes.map(([s, l]) => ({ label: l, p: M[s].precision, color: c.s3, emptyText: 'no rule fired (n = 0)', onClick: go })), { labelWidth: 150 }), { sub: 'of executions on which a rule fired' })),
    card('Core metrics', table(metricCols, scopes.map(([s, l]) => metricRow(M[s], l)), { dense: true, sort: null }), { flush: true, sub: `unit: execution · ${d.sample.evaluable} of ${d.sample.executions} evaluable (${d.sample.positives} positive, ${d.sample.negatives} negative)`,
      foot: `${M.combined.accuracy_caveat} Excluded at the combined scope: ${Object.entries(d.sample.excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ') || 'none'}.` }),
    card('Per-rule metrics', table(metricCols.map((x) => (x.key === 'label' ? { ...x, label: 'Rule' } : x)), Object.entries(d.rules).map(([r, m]) => metricRow(m, r)), { dense: true, sort: 'label' }), { flush: true }));

  const sensors = () => {
    const sc = d.sensor_comparison; const ids = state.meta.evaluated_sensors;
    const el = h('div', { class: 'chart sm' }); const keys = ['detected', 'not_detected', 'unverified', 'missing', 'not_applicable'];
    barChart(el, { categories: ids.map(sensorName), stacked: true, series: keys.map((k, i) => ({ name: fmt.words(k), data: ids.map((s) => sc.sensors[s].states[k]), color: [c.s1, '#4a5a70', c.warning, '#2c3746', '#1a222d'][i] })) });
    return h('div', { class: 'stack' },
      h('div', { class: 'grid g2' },
        card('Sensor-specific coverage', ciPlot(ids.map((s) => ({ label: sensorName(s), p: M[`sensor:${s}`].recall, emptyText: `not evaluable: ${Object.entries(M[`sensor:${s}`].excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ')}`, onClick: () => navigate('/sensors' + qs({ run_id: runId })) })), { labelWidth: 130 }),
          { sub: 'rule detections with evidence from the sensor', foot: 'A sensor without a mark could not be evaluated at all; that is not the same as 0%.' }),
        card('Outcome states per sensor', el, { sub: 'all executions in the run', foot: 'Only "detected" and "not detected" enter any rate.' })),
      testCard('Do the sensors differ? (chi-squared)', sc.chi_squared, `Detected versus not detected, across the ${sc.compared_sensors.length} sensor(s) with evaluable positives. ${sc.note}`),
      testCard('Tier 1 versus Tier 3 false positives (Fisher’s exact)', d.tier_false_positive_test, 'Benign controls on which a rule fired, Tier 1 against Tier 3. The same controls are scored under both tiers, so this is descriptive.'));
  };

  const ablation = () => {
    const ab = d.ablation;
    if (!ab) return empty('Ablation not computed', 'Run the experiment pipeline for this dataset.');
    return h('div', { class: 'stack' },
      banner('info', 'What this is.', `Each sensor in turn is withheld from the rule engine and the same recorded events are re-scored (strategy: ${ab.strategy}). This replaces experiments E01–E05, which counted channel events for a cmd.exe launch and were not ablations.`),
      card('Effect of withholding one sensor', table([
        { key: 'sensor', label: 'Sensor withheld', render: (r) => sensorName(r.sensor) }, { key: 'detections_with', label: 'Detections before', right: true }, { key: 'detections_without', label: 'After', right: true }, { key: 'detections_lost', label: 'Lost', right: true },
        { key: 'rules', label: 'Rules that stop firing', sortable: false, render: (r) => r.rules_lost_entirely.join(', ') || '—' },
        { key: 'became_unevaluable', label: 'Tier outcomes made unevaluable', right: true, tip: 'Changed to missing or unverified: loss of visibility' },
        { key: 'became_not_detected', label: 'Changed to not detected', right: true, tip: 'Rules still evaluable through another sensor, and they did not fire' },
        { key: 'combined_changes', label: 'Combined outcome changed', right: true }],
        Object.entries(ab.sensors).map(([sensor, v]) => ({ sensor, ...v })), { dense: true, sort: null }), { flush: true, sub: `${ab.baseline_detections} baseline detections on non-synthetic evidence`, foot: 'Only sensors with collected events can be withheld. Defender and ETW contributed nothing because they were never collected.' }),
      card('Outcome changes', table([{ key: 'sensor', label: 'Sensor withheld', render: (r) => sensorName(r.sensor) }, { key: 'exp', label: 'Experiment' }, { key: 'scope', label: 'Scope' }, { key: 'from', label: 'Before', render: (r) => stateChip(r.from) }, { key: 'to', label: 'After', render: (r) => stateChip(r.to) }],
        Object.entries(ab.sensors).flatMap(([sensor, v]) => v.outcome_changes.filter((x) => x.from === 'detected').map((x) => ({ sensor, exp: x.execution_id.split(':').pop(), scope: x.scope, from: x.from, to: x.to }))),
        { dense: true, sort: null, emptyTitle: 'No detection was affected' }), { flush: true, sub: 'detections that changed' }));
  };

  const crossRun = () => {
    const cr = d.cross_run;
    if (!cr) return empty('Cross-run analysis not computed', 'At least two lab runs must be ingested.');
    const runs = cr.runs; const sc = cr.scopes;
    const consistency = (scope, title) => {
      const s = sc[scope]; const exps = s.common_experiments;
      return card(title, h('div', null, h('div', { class: 'table-wrap' }, h('table', { class: 't dense' },
        h('thead', null, h('tr', null, h('th', null, 'Experiment'), runs.map((r) => h('th', null, r.label)), h('th', null, 'Consistent'))),
        h('tbody', null, exps.map((e) => { const vals = runs.map((r) => s.outcomes[e][r.run_id]); const same = new Set(vals).size === 1; const comparable = s.complete_experiments.includes(e);
          return h('tr', null, h('td', null, h('b', null, e)), vals.map((v, i) => h('td', { 'data-tip': s.reasons?.[e]?.[runs[i].run_id] || null }, stateChip(v))), h('td', null, !comparable ? h('span', { class: 'badge warning', 'data-tip': 'At least one run lacks the telemetry to evaluate this scope' }, 'not comparable') : same ? h('span', { class: 'badge good' }, 'same') : h('span', { class: 'badge serious' }, 'differs'))); })))),
        h('p', { class: 'def mt-2' }, `${s.identical_outcome} of ${s.compared} comparable experiment(s) have the same outcome in every run` + (s.not_comparable ? `; ${s.not_comparable} cannot be compared because telemetry is missing in at least one run.` : '.'))),
        { sub: `${exps.length} experiments common to all ${runs.length} runs` });
    };
    const el = h('div', { class: 'chart sm' }); const sens = Object.keys(cr.event_counts).filter((s) => cr.event_counts[s].some((v) => v != null));
    barChart(el, { categories: runs.map((r) => r.label), series: sens.map((s, i) => ({ name: sensorName(s), data: cr.event_counts[s], color: [c.s1, c.s2, c.s3, c.s4, c.s5][i] })), tooltipExtra: () => 'A missing bar means the sensor was not collected in that run, not that it recorded zero.' });
    return h('div', { class: 'stack' },
      banner('warn', 'Repeated measures, not independent samples.', cr.independence_note + (cr.environment_differences.length ? ` The lab environment also differed between runs in: ${cr.environment_differences.map(fmt.words).join(', ')}.` : '')),
      h('div', { class: 'grid g2' }, consistency('combined', 'Combined outcome across runs'), consistency('tier3', 'Tier 3 (correlated) outcome across runs')),
      h('div', { class: 'grid g2' },
        testCard('Cochran’s Q on the combined detection outcome', sc.combined.cochrans_q, 'Rows: experiments executed in every run with an evaluable outcome. Columns: runs. Tests whether the detection outcome differs between runs.'),
        testCard('Friedman test on event counts', cr.friedman_event_counts, `Blocks: sensors verified in every run (${cr.event_count_blocks.map(sensorName).join(', ') || 'none'}). Tests whether event volume differs between runs.`)),
      card('Events collected per run', el, { sub: 'unique observed events by sensor' }),
      card('Environment per run', table([{ key: 'label', label: 'Run' }, { key: 'os_build', label: 'OS build' }, { key: 'sysmon_installed', label: 'Sysmon installed', render: (r) => String(r.sysmon_installed) }, { key: 'defender_signature_version', label: 'Defender signatures' },
        ...state.meta.evaluated_sensors.slice(0, 5).map((s) => ({ key: s, label: sensorName(s), sortable: false, render: (r) => fmt.words(r.sensor_states[s]) }))], cr.environments, { dense: true, sort: null }), { flush: true }));
  };

  const methods = () => card('Definitions and assumptions', h('dl', { class: 'kv' }, Object.entries(d.definitions).flatMap(([k, v]) => [h('dt', null, fmt.words(k)), h('dd', null, v)])), { sub: 'apply to every figure in the application' });

  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Statistical analysis'), h('p', null, 'Metrics with their sample sizes and intervals, and significance tests with their assumptions checked. A test that cannot be trusted at this sample size says so instead of reporting a verdict.'))),
    provenanceBanner(run),
    banner('warn', 'Small sample.', `${d.sample.evaluable} evaluable executions (${d.sample.positives} positive, ${d.sample.negatives} negative) in ${runLabel(runId)}; ${d.sample.executions - d.sample.evaluable} excluded. Rules were written with this dataset in view, so every rate is in-sample.`),
    tabs([{ key: 'metrics', label: 'Metrics', render: overview }, { key: 'sensors', label: 'Sensors', render: sensors }, { key: 'ablation', label: 'Ablation', render: ablation }, { key: 'crossrun', label: 'Cross-run consistency', render: crossRun }, { key: 'methods', label: 'Definitions', render: methods }],
      (k) => setParams({ tab: k }), params.tab));
}
