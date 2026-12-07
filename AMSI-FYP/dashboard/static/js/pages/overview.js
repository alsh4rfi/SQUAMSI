import { api, h, qs, card, fmt, sensorName, provenanceBanner, banner, table, navigate, link, tabs, state, verdictBadge, icon, legendStates } from '../core.js';
import { barChart, heatmap, C } from '../charts.js';
import { openEvent, openExecution } from '../drawers.js';

export async function render(root, { runId }) {
  const [o, mx] = await Promise.all([api('/overview' + qs({ run_id: runId })), api('/detection-matrix' + qs({ run_id: runId }))]);
  const c = C();
  const run = o.run;
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Research overview'),
      h('p', null, state.meta.project.title)),
      h('div', { class: 'actions' }, link('/experiments' + qs({ run_id: runId }), h('span', { class: 'btn' }, icon('experiments'), 'Experiments')), link('/reports', h('span', { class: 'btn' }, icon('reports'), 'Reports')))),
    provenanceBanner(run),
    o.data_mode === 'historical' ? null : banner('ok', 'Live collection is running.', 'The figures on this page still describe the selected historical dataset. Live events are on the Live Monitoring page.'));

  // KPI cards
  root.append(h('div', { class: 'grid g4 mb' }, o.kpis.map((k) => h('a', { class: 'kpi', href: k.link, 'data-link': '' },
    h('div', { class: 'kpi-label' }, k.label, h('span', { class: `pip ${k.status}`, 'data-tip': { good: 'Healthy', warning: 'Needs attention: see the description', critical: 'Problem measured', neutral: 'Informational' }[k.status] })),
    h('div', { class: 'kpi-value' }, k.value ?? '—'),
    h('div', { class: 'kpi-desc' }, k.description),
    k.delta ? h('div', { class: 'kpi-delta' }, `${k.delta.change > 0 ? '+' : ''}${k.delta.change} vs ${k.delta.against} (${k.delta.previous})`) : h('div', { class: 'kpi-delta muted' }, run.kind === 'lab_collection' && run.run_number === 1 ? 'first run: no earlier run to compare' : ' ')))));

  // Coverage per sensor + insights
  const cov = o.sensor_coverage;
  const covEl = h('div', { class: 'chart' });
  barChart(covEl, {
    categories: cov.map((s) => sensorName(s.sensor_id)), stacked: true,
    series: [{ name: 'Detected (TP)', data: cov.map((s) => s.tp), color: c.s1 }, { name: 'Not detected (FN)', data: cov.map((s) => s.fn), color: '#4a5a70' },
      { name: 'Excluded: missing / unverified / n.a.', data: cov.map((s) => Object.entries(s.excluded).filter(([k]) => k !== 'synthetic_only').reduce((a, [, v]) => a + v, 0)), color: '#2f3d50' }],
    tooltipExtra: (i) => (cov[i].recall.rate == null ? 'No evaluable positives for this sensor' : `Coverage ${Math.round(cov[i].recall.rate * 100)}% of ${cov[i].recall.n} evaluable (95% CI ${fmt.ci(cov[i].recall)})`),
    onClick: () => navigate('/statistics' + qs({ run_id: runId })),
  });
  const insights = h('div', null, o.insights.length ? o.insights.map((i) => h('a', { class: 'insight', href: i.link, 'data-link': '' }, h('h3', null, i.title), h('div', { class: 'v' }, i.value), h('p', null, i.detail), h('div', { class: 'basis' }, i.basis)))
    : h('div', { class: 'empty' }, h('b', null, 'No observations'), 'Nothing could be computed for this dataset.'));
  root.append(h('div', { class: 'grid g-main mb' },
    card('Detection coverage by sensor', covEl, { sub: 'simulated-indicator executions, by rule outcome', foot: 'Counts executions, not events. Excluded executions are shown, not scored as misses.' }),
    card('Research insights', insights, { flush: true, sub: 'computed from stored data', foot: 'Facts with their sample sizes. Interpretation is the authors’.' })));

  // Detection matrix + profile comparison
  const matrix = heatmap({ columns: mx.sensors, rows: mx.rows, extraCol: { id: 'combined', label: 'Combined', get: (r) => r.combined },
    onCell: (r) => openExecution(r.key), onRow: (r) => openExecution(r.key) });
  let cmpCard;
  if (o.comparison) {
    const el = h('div', { class: 'chart' });
    const scopes = ['tier1', 'tier2', 'tier3', 'tier4'];
    barChart(el, { categories: o.comparison.map((p) => p.profile_id),
      series: scopes.map((s, i) => ({ name: `Tier ${i + 1}`, data: o.comparison.map((p) => p.metrics[s].tp), color: [c.s1, c.s2, c.s3, c.s4][i] })),
      tooltipExtra: (i) => `Confirmed detections (TP) per tier. Hypothesis: ${o.comparison[i].hypothesis || 'n/a (measured baseline)'}`,
      onClick: (i) => navigate('/variant-lab' + qs({ reference: runId, focus: o.comparison[i].run_id })) });
    cmpCard = card('Baseline vs variant profiles', h('div', null, el, h('div', { class: 'row mt-2' }, o.comparison.filter((p) => p.hypothesis).map((p) => h('span', { class: 'row', style: 'gap:6px' }, h('span', { class: 'muted' }, p.profile_id), verdictBadge(p.hypothesis))))),
      { sub: 'confirmed detections by tier', actions: link('/variant-lab' + qs({ reference: runId }), 'Open laboratory'), foot: 'BASELINE is measured. Other profiles are emulations over the same recorded telemetry.' });
  } else {
    cmpCard = card('Baseline vs variant profiles', h('div', { class: 'empty' }, h('b', null, 'Select a lab run'), 'Profile comparison is shown against a measured lab run.', h('div', null, link('/variant-lab', h('span', { class: 'btn' }, 'Open Variant Laboratory')))));
  }
  root.append(h('div', { class: 'grid g2 mb' },
    card('Detection matrix', h('div', null, h('div', { class: 'mb' }, legendStates(['detected', 'not_detected', 'missing', 'unverified', 'not_applicable'])), matrix), { sub: 'experiment × sensor', actions: link('/detections' + qs({ run_id: runId }), 'Detection analysis') }),
    cmpCard));

  // Sensor performance (event volume per run) + activity timeline
  const perfEl = h('div', { class: 'chart sm' });
  const sens = state.meta.evaluated_sensors.slice(0, 5);
  barChart(perfEl, { categories: o.timeline.map((t) => t.label), series: sens.map((s, i) => ({ name: sensorName(s), data: o.timeline.map((t) => t.by_sensor[s] ?? 0), color: [c.s1, c.s2, c.s3, c.s4, c.s5][i] })),
    onClick: (i) => navigate('/sensors' + qs({ run_id: o.timeline[i].run_id })) });
  const actEl = h('div', { class: 'chart sm' });
  barChart(actEl, { categories: o.timeline.map((t) => `${t.label} · ${fmt.time(t.started_utc).slice(0, 5)}Z`), series: [{ name: 'Experiments executed', data: o.timeline.map((t) => t.executions), color: c.s1 }, { name: 'Events collected (unique)', data: o.timeline.map((t) => t.events), color: c.s3 }],
    labels: true, onClick: (i) => navigate('/experiments' + qs({ run_id: o.timeline[i].run_id })) });
  root.append(h('div', { class: 'grid g2 mb' },
    card('Sensor event volume by run', perfEl, { sub: 'unique observed events', foot: 'Zero can mean "not collected" - see Sensor Management for each sensor’s state. Volume is not detection.' }),
    card('Experiment activity timeline', actEl, { sub: 'lab runs, 2026-10-26', foot: 'Three runs within 25 minutes on one host. Repeated measures, not independent samples.' })));

  // Distribution
  const distTab = (key, label, nameFn) => ({ key, label, render: () => {
    const entries = Object.entries(o.distribution[key]);
    if (!entries.length) return h('div', { class: 'empty' }, h('b', null, 'No detections'), 'No rule fired on non-synthetic evidence in this dataset.');
    const el = h('div', { class: 'chart sm' });
    barChart(el, { categories: entries.map(([k]) => (nameFn ? nameFn(k) : fmt.words(k))), horizontal: true, labels: true, series: [{ name: 'Rule detections', data: entries.map(([, v]) => v), color: c.s1 }],
      onClick: (i) => navigate('/detections' + qs({ run_id: runId, [{ severity: 'severity', sensor: 'sensor', rule: 'rule_id', group: 'group', activity: 'activity' }[key]]: entries[i][0] })) });
    return el;
  } });
  const dist = tabs([distTab('severity', 'Severity'), distTab('sensor', 'Sensor', sensorName), distTab('rule', 'Detection rule'), distTab('group', 'Experiment group', (g) => 'Group ' + g), distTab('activity', 'Activity category')]);
  const recent = table([
    { key: 'ts_utc', label: 'Time (UTC)', class: 'nw', render: (r) => h('span', { class: 'mono' }, fmt.time(r.ts_utc)) },
    { key: 'sensor_id', label: 'Source', class: 'nw', render: (r) => sensorName(r.sensor_id) }, { key: 'event_code', label: 'ID', right: true },
    { key: 'summary', label: 'Activity', class: 'clip', render: (r) => r.summary }], o.recent_events, { dense: true, sort: null, onRow: (r) => openEvent(r.event_uid) });
  root.append(h('div', { class: 'grid g2' },
    card('Detection distribution', dist, { sub: 'rule detections on non-synthetic evidence' }),
    card('Recent security events', recent, { flush: true, sub: o.data_mode === 'live' ? 'historical dataset (live events are on Live Monitoring)' : 'historical experiment data - not live',
      actions: link('/telemetry' + qs({ run_id: runId }), 'Explore all'), foot: `Latest events of ${run.label}, collected ${fmt.date(run.started_utc)}.` })));
}
