import { api, h, qs, clear, card, fmt, sensorName, provenanceBanner, runOf, state, setParams, clsBadge, provBadge, sevBadge, tierBadge, banner, table, tabs, legendStates, link, navigate } from '../core.js';
import { barChart, heatmap, ciPlot, C } from '../charts.js';
import { openExecution, openDetection } from '../drawers.js';

export async function render(root, { runId, params }) {
  const [d, mx, st] = await Promise.all([api('/detections' + qs({ run_id: runId })), api('/detection-matrix' + qs({ run_id: runId })), api('/statistics' + qs({ run_id: runId }))]);
  const c = C(); const run = runOf(runId);
  const filt = { tier: params.tier || '', rule_id: params.rule_id || '', severity: params.severity || '', classification: params.classification || '', sensor: params.sensor || '', group: params.group || '', activity: params.activity || '' };
  const scopes = ['tier1', 'tier2', 'tier3', 'tier4', 'combined'];
  const names = { tier1: 'Tier 1 Basic', tier2: 'Tier 2 Contextual', tier3: 'Tier 3 Correlated', tier4: 'Tier 4 Behavioural', combined: 'All tiers combined' };

  const tierEl = h('div', { class: 'chart' });
  barChart(tierEl, { categories: scopes.map((s) => names[s]), stacked: true,
    series: [{ name: 'True positive', data: scopes.map((s) => d.metrics[s].tp), color: c.s1 }, { name: 'False negative', data: scopes.map((s) => d.metrics[s].fn), color: '#4a5a70' },
      { name: 'False positive', data: scopes.map((s) => d.metrics[s].fp), color: c.critical }, { name: 'True negative', data: scopes.map((s) => d.metrics[s].tn), color: '#2a3545' },
      { name: 'Excluded', data: scopes.map((s) => d.metrics[s].excluded_total), color: '#1a222d' }],
    tooltipExtra: (i) => { const m = d.metrics[scopes[i]]; return `Precision ${fmt.rate(m.precision)} · recall ${fmt.rate(m.recall)}. Excluded: ${Object.entries(m.excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ') || 'none'}`; } });
  const tierTable = table([{ key: 'scope', label: 'Tier', render: (r) => names[r.scope] }, { key: 'tp', label: 'TP', right: true }, { key: 'fp', label: 'FP', right: true }, { key: 'tn', label: 'TN', right: true }, { key: 'fn', label: 'FN', right: true },
    { key: 'ex', label: 'Excluded', right: true, tip: 'Missing, unverified, not applicable or synthetic-only: not in any denominator' },
    { key: 'p', label: 'Precision', render: (r) => fmt.rate(r.m.precision) }, { key: 'pc', label: '95% CI', render: (r) => fmt.ci(r.m.precision) }, { key: 'r', label: 'Recall', render: (r) => fmt.rate(r.m.recall) }, { key: 'rc', label: '95% CI', render: (r) => fmt.ci(r.m.recall) }],
    scopes.map((s) => ({ scope: s, m: d.metrics[s], tp: d.metrics[s].tp, fp: d.metrics[s].fp, tn: d.metrics[s].tn, fn: d.metrics[s].fn, ex: d.metrics[s].excluded_total })), { dense: true, sort: null });

  const listEl = h('div');
  const actOf = (x) => x; // activity filter is applied via sensors of the supporting evidence on the server-computed distribution
  const drawList = () => {
    const rows = d.detections.filter((x) => (!filt.tier || String(x.tier) === filt.tier) && (!filt.rule_id || x.rule_id === filt.rule_id) && (!filt.severity || x.severity === filt.severity)
      && (!filt.classification || x.classification === filt.classification) && (!filt.sensor || x.sensors.includes(filt.sensor)) && (!filt.group || (x.experiment_id || '').startsWith(filt.group)));
    clear(listEl).append(table([
      { key: 'ts_utc', label: 'Time (UTC)', class: 'nw', render: (r) => h('span', { class: 'mono' }, fmt.time(r.ts_utc)) }, { key: 'rule_id', label: 'Rule', class: 'nw' }, { key: 'name', label: 'Detection name' },
      { key: 'tier', label: 'Tier', render: (r) => tierBadge(r.tier) }, { key: 'severity', label: 'Severity', render: (r) => sevBadge(r.severity) },
      { key: 'confidence_class', label: 'Confidence class', tip: d.confidence_note, render: (r) => h('span', { 'data-tip': state.meta.confidence_classes[r.confidence_class] }, fmt.words(r.confidence_class)) },
      { key: 'experiment_id', label: 'Experiment', render: (r) => r.experiment_id || '—' }, { key: 'classification', label: 'Class', render: (r) => clsBadge(r.classification) },
      { key: 'sensors', label: 'Source telemetry', sortable: false, render: (r) => r.sensors.map(sensorName).join(', ') }, { key: 'n', label: 'Events', right: true, value: (r) => r.event_uids.length, render: (r) => r.event_uids.length },
      { key: 'evidence_provenance', label: 'Evidence', render: (r) => provBadge(r.evidence_provenance) }], rows,
      { dense: true, sort: 'ts_utc', onRow: openDetection, emptyTitle: 'No detections match', emptyText: d.detections.length ? 'Clear a filter to see more.' : 'No rule fired in this dataset.' }));
  };
  const opt = (key, label, values, fmtv) => h('label', { class: 'field' }, h('span', null, label), h('select', { onchange: (e) => { filt[key] = e.target.value; setParams({ [key]: e.target.value }); drawList(); } }, h('option', { value: '' }, 'All'), values.map((v) => h('option', { value: v, selected: String(filt[key]) === String(v) }, fmtv ? fmtv(v) : v))));
  const uniq = (f) => [...new Set(d.detections.flatMap(f))].sort();
  const filters = h('div', { class: 'filters' }, opt('tier', 'Tier', [1, 2, 3, 4], (t) => `Tier ${t} ${state.meta.tiers[t]}`), opt('rule_id', 'Rule', uniq((x) => [x.rule_id])), opt('severity', 'Severity', uniq((x) => [x.severity])),
    opt('classification', 'Classification', uniq((x) => [x.classification])), opt('sensor', 'Sensor', uniq((x) => x.sensors), sensorName), opt('group', 'Experiment group', ['A', 'B', 'C', 'D', 'E'], (g) => 'Group ' + g));

  const rules = Object.entries(d.by_rule);
  const ruleTable = table([{ key: 'rule', label: 'Rule', render: (r) => link(`/rules?rule=${r.rule}`, r.rule) }, { key: 'tp', label: 'TP', right: true }, { key: 'fp', label: 'FP', right: true }, { key: 'tn', label: 'TN', right: true }, { key: 'fn', label: 'FN', right: true },
    { key: 'ex', label: 'Excluded', right: true }, { key: 'why', label: 'Why excluded', sortable: false, render: (r) => Object.entries(r.m.excluded).map(([k, v]) => `${v} ${fmt.words(k)}`).join(', ') || '—' },
    { key: 'p', label: 'Precision', render: (r) => fmt.rate(r.m.precision) }, { key: 'rr', label: 'Recall', render: (r) => fmt.rate(r.m.recall) }],
    rules.map(([rule, m]) => ({ rule, m, tp: m.tp, fp: m.fp, tn: m.tn, fn: m.fn, ex: m.excluded_total })), { dense: true, sort: 'rule' });

  const ab = st.ablation;
  let contrib;
  if (ab && Object.keys(ab.sensors).length) {
    const ks = Object.keys(ab.sensors); const el = h('div', { class: 'chart sm' });
    barChart(el, { categories: ks.map(sensorName), series: [{ name: 'Detections using this sensor’s evidence', data: ks.map((k) => ab.sensors[k].evidence_contributed_to), color: c.s1 }, { name: 'Detections lost when it is withheld', data: ks.map((k) => ab.sensors[k].detections_lost), color: c.s2 }],
      tooltipExtra: (i) => { const s = ab.sensors[ks[i]]; return `Rules that stop firing entirely: ${s.rules_lost_entirely.join(', ') || 'none'}. Tier outcomes made unevaluable: ${s.became_unevaluable}.`; }, onClick: () => navigate('/statistics' + qs({ run_id: runId, tab: 'ablation' })) });
    contrib = card('Sensor contribution', el, { sub: `of ${ab.baseline_detections} rule detections on non-synthetic evidence`, foot: 'Computed by withholding one sensor from the rule engine and re-scoring the same recorded events (a real ablation, unlike experiments E01–E05).' });
  } else contrib = card('Sensor contribution', h('div', { class: 'empty' }, h('b', null, 'Not computed'), 'Run the experiment pipeline for this dataset to compute the ablation.'));

  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Detection analysis'), h('p', null, 'What the rule set did on the selected dataset: by tier, by rule, by sensor, and each individual detection with its supporting events.'))),
    provenanceBanner(run), banner('info', 'Confidence class is not a probability.', d.confidence_note),
    h('div', { class: 'grid g2 mb' },
      card('Outcomes by detection tier', h('div', null, tierEl, tierTable), { sub: 'executions' }),
      card('Detection matrix', h('div', null, h('div', { class: 'mb' }, legendStates(['detected', 'not_detected', 'missing', 'unverified', 'not_applicable'])),
        heatmap({ columns: mx.sensors, rows: mx.rows, extraCol: { id: 'combined', label: 'Combined', get: (r) => r.combined }, onCell: (r) => openExecution(r.key), onRow: (r) => openExecution(r.key) })), { sub: 'experiment × sensor · select a cell for the evidence' })),
    h('div', { class: 'grid g2 mb' }, contrib, card('Per-rule results', ruleTable, { flush: true, sub: 'against ground truth' })),
    h('section', { class: 'card' }, h('header', { class: 'card-head' }, h('h2', null, 'Detections', h('span', { class: 'sub' }, `${d.detections.length} in ${run.label} · analysis ${d.analysis_id}`))), filters, listEl));
  drawList();
}
