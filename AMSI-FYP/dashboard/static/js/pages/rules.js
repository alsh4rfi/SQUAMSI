import { api, h, qs, clear, card, fmt, sensorName, table, tabs, banner, openDrawer, kv, pre, sevBadge, tierBadge, stateChip, clsBadge, provBadge, toast, icon, dl, setParams, skeleton, errorBox, state, copyBtn } from '../core.js';

const statusBadge = (s) => h('span', { class: `badge ${s.startsWith('validated') ? 'good' : s.startsWith('no applicable') ? 'warning' : 'plain'}` }, s);
const BACKENDS = { splunk: 'Splunk SPL', elastic: 'Elastic (Lucene)', kql: 'Defender XDR (KQL)' };

async function openRule(r, data) {
  openDrawer(`${r.rule_id} · ${r.name}`, skeleton('lines'));
  let src;
  try { src = await api(`/rules/${r.rule_id}/source`); } catch (e) { openDrawer(r.rule_id, errorBox(e)); return; }
  setParams({ rule: r.rule_id });
  const conv = r.conversions || {};
  openDrawer(`${r.rule_id} · ${r.name}`, h('div', null,
    h('div', { class: 'row mb' }, tierBadge(r.tier), sevBadge(r.severity), statusBadge(r.status), h('span', { class: 'badge plain' }, `v${r.version}`)),
    h('p', { class: 'def' }, r.description),
    kv([['Rule ID', r.rule_id], ['Sigma name', h('span', { class: 'mono' }, r.sigma_name)], ['Kind', r.kind === 'event' ? 'single-event rule' : `Sigma correlation (${fmt.words(r.kind)}, ${r.timespan_s} s) over ${r.base_rules.join(' + ')}`],
      ['Supported telemetry', r.telemetry.map(sensorName).join(', ') || '—'], ['Confidence class', h('span', { 'data-tip': state.meta.confidence_classes[r.confidence_class] }, fmt.words(r.confidence_class))],
      ['Last validation', fmt.ts(r.last_validation)], ['ATT&CK tags', r.tags.join(', ')], ['File', h('span', null, h('span', { class: 'mono' }, r.file), ' ', dl(`detection-rules/sigma/${r.file}`, 'YAML', true))], ['SHA-256', h('span', { class: 'mono' }, r.sha256)], ['Changes', r.changes]]),
    h('h4', null, 'False positives'), h('ul', { class: 'plain' }, r.falsepositives.map((x) => h('li', null, x))),
    r.blind_spots.length ? h('div', null, h('h4', null, 'Blind spots'), h('ul', { class: 'plain' }, r.blind_spots.map((x) => h('li', null, x)))) : null,
    h('h4', null, 'Validation against lab telemetry'),
    table([{ key: 'label', label: 'Run' }, { key: 'tp', label: 'TP', right: true }, { key: 'fp', label: 'FP', right: true }, { key: 'tn', label: 'TN', right: true }, { key: 'fn', label: 'FN', right: true },
      { key: 'ex', label: 'Not evaluable', sortable: false, render: (v) => (v.building_block ? 'building block' : Object.entries(v.excluded || {}).map(([k, n]) => `${n} ${fmt.words(k)}`).join(', ') || '0') }], r.validation, { dense: true, sort: null }),
    h('h4', null, 'Sigma source'), pre(src.yaml, true),
    h('h4', null, 'SIEM conversions'),
    data.conversion ? h('div', null, banner('warn', 'Generated, not tested.', data.conversion.status_note),
      Object.entries(BACKENDS).map(([k, label]) => { const cv = conv[k]; return h('div', { class: 'mb' }, h('div', { class: 'row between' }, h('b', null, label), cv?.ok ? h('span', { class: 'row' }, h('span', { class: 'badge plain' }, 'generated · untested'), copyBtn(cv.queries.join('\n\n'))) : h('span', { class: 'badge serious' }, 'conversion failed')),
        cv?.ok ? pre(cv.queries.join('\n\n')) : h('p', { class: 'def' }, cv?.error || 'Not converted.')); }))
      : h('p', { class: 'muted' }, 'Not converted yet. Use "Convert with pySigma" on the rules page.'),
    h('h4', null, 'Versions'), table([{ key: 'version', label: 'Version' }, { key: 'registered_utc', label: 'Registered (UTC)', render: (v) => fmt.ts(v.registered_utc) }, { key: 'sha256', label: 'SHA-256', render: (v) => h('span', { class: 'mono' }, fmt.sha(v.sha256)) }], src.versions, { dense: true, sort: null })));
}

export async function render(root, { params, rerender }) {
  const d = await api('/rules');
  const out = h('div');
  const dsSel = h('select', { 'aria-label': 'Test dataset' }, d.datasets.map((x) => h('option', { value: x.key }, x.label)));
  const ruleSel = h('select', { 'aria-label': 'Rule' }, h('option', { value: '' }, 'All rules'), d.rules.map((r) => h('option', { value: r.rule_id }, r.rule_id)));
  const stratSel = h('select', { 'aria-label': 'Correlation strategy' }, ['standard', 'enhanced'].map((s) => h('option', { value: s }, `${s} correlation`)));
  const runTest = async () => {
    clear(out).append(skeleton('lines'));
    try {
      const r = await api('/rules/test', { method: 'POST', body: { dataset: dsSel.value, rule_id: ruleSel.value || null, strategy: stratSel.value } });
      clear(out).append(banner(r.provenance === 'synthetic' ? 'warn' : 'info', r.provenance === 'synthetic' ? 'Synthetic fixtures.' : 'Lab telemetry.', r.statement), h('div', { class: 'stack' }, r.results.filter((x) => (x.cases || []).length).map((x) => card(x.rule_id,
        r.dataset === 'fixtures'
          ? table([{ key: 'label', label: 'Fixture event' }, { key: 'expected', label: 'Expected', render: (c) => (c.expected ? 'match' : 'no match') }, { key: 'matched', label: 'Actual', render: (c) => (c.matched ? 'match' : 'no match') }, { key: 'pass', label: 'Result', render: (c) => h('span', { class: `badge ${c.pass ? 'good' : 'critical'}` }, c.pass ? 'pass' : 'FAIL') }], x.cases, { dense: true, sort: null })
          : table([{ key: 'experiment_id', label: 'Experiment' }, { key: 'ground_truth', label: 'Truth' }, { key: 'outcome', label: 'Outcome', render: (c) => stateChip(c.outcome) }, { key: 'classification', label: 'Class', render: (c) => clsBadge(c.classification) }, { key: 'reason', label: 'Reason', sortable: false, class: 'clip', render: (c) => h('span', { 'data-tip': c.reason }, c.reason) }], x.cases, { dense: true, sort: null }),
        { flush: true, sub: r.dataset === 'fixtures' ? `${x.passed} of ${x.total} cases pass` : `TP ${x.tp} · FP ${x.fp} · TN ${x.tn} · FN ${x.fn}` }))),
        r.results.every((x) => !(x.cases || []).length) ? h('p', { class: 'muted' }, 'No cases for this selection. Correlation rules are exercised by the unit tests and by lab telemetry, not by single-event fixtures.') : null);
    } catch (e) { clear(out).append(errorBox(e, runTest)); }
  };
  const convert = async (btn) => { btn.disabled = true; try { const r = await api('/rules/convert', { method: 'POST', body: {} }); toast('Conversion finished', Object.entries(r.summary).map(([k, v]) => `${k}: ${v.converted} ok, ${v.failed} failed`).join(' · '), 'ok', 7000); rerender(); } catch (e) { toast('Conversion failed', e.message, 'err'); btn.disabled = false; } };
  const cv = d.conversion;
  const list = table([
    { key: 'rule_id', label: 'Rule ID', class: 'nw', render: (r) => h('b', null, r.rule_id) }, { key: 'name', label: 'Name' }, { key: 'tier', label: 'Tier', render: (r) => tierBadge(r.tier) }, { key: 'severity', label: 'Severity', render: (r) => sevBadge(r.severity) },
    { key: 'status', label: 'Status', render: (r) => statusBadge(r.status) }, { key: 'telemetry', label: 'Supported telemetry', sortable: false, render: (r) => r.telemetry.map(sensorName).join(', ') },
    { key: 'last_validation', label: 'Last validation', class: 'nw', render: (r) => fmt.date(r.last_validation) },
    { key: 'v', label: 'Validation results (lab runs)', sortable: false, render: (r) => h('span', { class: 'row', style: 'gap:6px' }, r.validation.map((v) => h('span', { class: 'badge plain', 'data-tip': `${v.label}: ` + (v.building_block ? 'building block' : `TP ${v.tp}, FP ${v.fp}, TN ${v.tn}, FN ${v.fn}; ${v.evaluable} of ${v.executions} evaluable`) }, v.building_block ? '—' : `${v.tp}/${v.fp}/${v.fn}`))), tip: 'TP / FP / FN per lab run' },
    { key: 'c', label: 'Conversions', sortable: false, render: (r) => h('span', { class: 'row', style: 'gap:4px' }, Object.keys(BACKENDS).map((k) => h('span', { class: `badge ${r.conversions?.[k]?.ok ? 'plain' : 'serious'}`, 'data-tip': r.conversions?.[k]?.ok ? `${BACKENDS[k]}: generated, untested` : `${BACKENDS[k]}: ${r.conversions?.[k]?.error || 'not converted'}` }, k))) },
  ], d.rules, { sort: null, onRow: (r) => openRule(r, d) });
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Detection rules'), h('p', null, 'Nine Sigma rules in four tiers: the original four (revised) and five added. Tier 3 and 4 are Sigma correlation rules over the single-event rules.')),
      h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: (e) => convert(e.currentTarget) }, icon('refresh'), 'Convert with pySigma'), dl('detection-rules/converted/rules.json', 'JSON export'))),
    cv ? banner('warn', 'SIEM conversions are generated text.', `${Object.entries(cv.summary).map(([k, v]) => `${BACKENDS[k]}: ${v.converted} converted, ${v.failed} failed`).join(' · ')}. ${cv.status_note} Tooling: ${Object.entries(cv.tooling).map(([k, v]) => `${k} ${v}`).join(', ')}.`)
      : banner('info', 'No conversions yet.', 'Use "Convert with pySigma" to generate Splunk, Elastic and KQL queries.'),
    h('div', { class: 'mb' }, card('Rule set', list, { flush: true, sub: `${d.rules.length} rules · original v1 files kept in ${d.archive}` })),
    h('div', { class: 'grid g-main' },
      card('Rule testing', h('div', null, h('p', { class: 'def' }, 'Evaluate the current rule files against a historical lab run or the labelled synthetic fixtures. Nothing is stored.'),
        h('div', { class: 'row mb' }, h('label', { class: 'field' }, h('span', null, 'Dataset'), dsSel), h('label', { class: 'field' }, h('span', null, 'Rule'), ruleSel), h('label', { class: 'field' }, h('span', null, 'Strategy'), stratSel), h('button', { class: 'btn primary', style: 'align-self:flex-end', onclick: runTest }, icon('play'), 'Run test')), out)),
      card('Hunting content', h('div', null, h('ul', { class: 'plain' }, d.hunting.map((x) => h('li', null, h('b', null, x.kind), h('div', { class: 'row mt-2' }, h('span', { class: 'mono' }, x.path), dl(x.path, 'Download', true))))),
        h('p', { class: 'def mt' }, 'The hand-written KQL queries have not been run in Microsoft Sentinel or Defender. The PowerShell script reads local event logs only.')), { sub: 'KQL and PowerShell' })));
  if (params.rule) { const r = d.rules.find((x) => x.rule_id === params.rule); if (r) openRule(r, d); }
}
