// Charts. ECharts for bars, timeline and graph; hand-built HTML/SVG for the heatmap, CI plot and process tree
// (those need five explicit states, whiskers and keyboard access that are simpler to get right directly).
import { h, clear, fmt, sensorName, STATE_TEXT, STATE_HELP, withTip, tipNode, empty } from './core.js';

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
export const C = () => ({ s1: css('--s1'), s2: css('--s2'), s3: css('--s3'), s4: css('--s4'), s5: css('--s5'), text: css('--text'), text2: css('--text-2'), muted: css('--muted'), grid: css('--grid'), axis: css('--axis'), surface: css('--surface'), good: css('--good'), warning: css('--warning'), serious: css('--serious'), critical: css('--critical') });
const live = new Set();
export function disposeCharts() { for (const c of live) { try { c.dispose(); } catch (_) { /* gone */ } } live.clear(); }
window.addEventListener('resize', () => { for (const c of live) c.resize(); });

export function mount(el, option, onClick) {
  requestAnimationFrame(() => {
    if (!document.contains(el) || !window.echarts) { if (!window.echarts) clear(el).append(empty('Chart library not loaded', 'static/vendor/echarts.min.js is missing.')); return; }
    const chart = window.echarts.init(el, null, { renderer: 'svg' });
    chart.setOption(option); live.add(chart);
    if (onClick) { chart.on('click', onClick); chart.getZr().setCursorStyle('pointer'); }
  });
  return el;
}
function base() {
  const c = C();
  return {
    c, textStyle: { fontFamily: css('--font'), color: c.text2, fontSize: 12 }, animationDuration: 250,
    tooltip: { backgroundColor: '#0a0f16', borderColor: c.axis, textStyle: { color: c.text, fontSize: 12 }, extraCssText: 'box-shadow:0 8px 28px rgba(0,0,0,.45);max-width:340px;white-space:normal;' },
    axisCat: { axisLine: { lineStyle: { color: c.axis } }, axisTick: { show: false }, axisLabel: { color: c.text2, fontSize: 11.5, interval: 0, hideOverlap: false, width: 96, overflow: 'break' } },
    axisVal: { axisLine: { show: false }, axisTick: { show: false }, splitLine: { lineStyle: { color: c.grid } }, axisLabel: { color: c.muted, fontSize: 11 }, minInterval: 1 },
    legend: { top: 0, left: 0, icon: 'roundRect', itemWidth: 10, itemHeight: 10, itemGap: 16, textStyle: { color: c.text2, fontSize: 12 } },
  };
}
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[m]));

// Grouped or stacked bars. series: [{name, data, color}]; onClick(categoryIndex, seriesName)
export function barChart(el, { categories, series, stacked = false, horizontal = false, onClick, unit = '', labels = false, tooltipExtra }) {
  const b = base();
  const cat = { type: 'category', data: categories, ...b.axisCat };
  const val = { type: 'value', ...b.axisVal };
  return mount(el, {
    textStyle: b.textStyle, animationDuration: b.animationDuration,
    tooltip: { ...b.tooltip, trigger: 'axis', axisPointer: { type: 'shadow', shadowStyle: { color: 'rgba(255,255,255,.04)' } },
      formatter: (ps) => `<b>${esc(ps[0].axisValueLabel)}</b><br>` + ps.map((p) => `${p.marker} ${esc(p.seriesName)} <b style="float:right;margin-left:16px">${p.value ?? '—'}${unit}</b>`).join('<br>') + (tooltipExtra ? '<br><span style="color:#adb8c7">' + esc(tooltipExtra(ps[0].dataIndex)) + '</span>' : '') },
    legend: series.length > 1 ? b.legend : undefined,
    grid: { left: 8, right: 16, top: series.length > 1 ? 34 : 12, bottom: 4, containLabel: true },
    xAxis: horizontal ? val : cat, yAxis: horizontal ? { ...cat, inverse: true } : val,
    series: series.map((s) => ({
      name: s.name, type: 'bar', data: s.data, stack: stacked ? 'a' : undefined, barMaxWidth: 22, barGap: '12%',
      itemStyle: { color: s.color, borderColor: b.c.surface, borderWidth: stacked ? 1 : 0, borderRadius: stacked ? 0 : (horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0]) },
      emphasis: { itemStyle: { opacity: .85 } },
      label: labels ? { show: true, position: horizontal ? 'right' : 'top', color: b.c.text2, fontSize: 11, formatter: (p) => (p.value ? p.value + unit : '') } : undefined,
    })),
  }, onClick ? (p) => onClick(p.dataIndex, p.seriesName) : null);
}

// Five-state heatmap. rows: [{key,label,sublabel,cells:{col:{outcome,classification,note,...}}, link}]
export function heatmap({ columns, rows, onCell, onRow, cellText, extraCol }) {
  if (!rows.length) return empty('No rows', 'Nothing has been scored for this selection.');
  const cols = columns.length + (extraCol ? 1 : 0);
  const grid = h('div', { class: 'hm', role: 'table', style: `grid-template-columns: minmax(170px, max-content) repeat(${cols}, minmax(58px, 1fr));` });
  grid.append(h('div', { class: 'hm-h l', role: 'columnheader' }, ''));
  if (extraCol) grid.append(h('div', { class: 'hm-h', role: 'columnheader' }, extraCol.label));
  for (const c of columns) grid.append(h('div', { class: 'hm-h', role: 'columnheader' }, c.name));
  const cell = (r, colId, colName, d) => {
    const synthExp = d?.classification === 'synthetic_only';
    const synth = synthExp && d?.outcome === 'detected';
    // an experiment that consists only of a fabricated record has nothing real to detect on other sensors
    const st = synthExp && !synth ? 'not_applicable' : (d?.outcome || 'missing');
    const txt = cellText ? cellText(d, st) : (synth ? 'syn' : { detected: d?.classification === 'FP' ? 'FP' : '●', not_detected: '○', missing: '', unverified: '?', not_applicable: '–' }[st]);
    const b = h('button', { class: `hm-c ${synth ? 'synthetic' : st}${d?.classification === 'FP' ? ' fp' : ''}`, role: 'cell',
      'aria-label': `${r.label}, ${colName}: ${STATE_TEXT[st]}${d?.classification ? ', ' + d.classification : ''}`, onclick: () => onCell && onCell(r, colId, d) }, txt);
    return withTip(b, tipNode(`${r.label} · ${colName}`, [
      (synth ? 'Detected on a synthetic record only' : STATE_TEXT[st]) + (d?.classification && !['excluded', 'synthetic_only'].includes(d.classification) ? ` (${d.classification})` : ''),
      synthExp && !synth ? 'The experiment consists of a synthetic record only; there is nothing real for this sensor to detect.' : (d?.note || STATE_HELP[st]), d?.event_count != null ? `${d.event_count} event(s), basis: ${fmt.words(d.basis)}` : null]));
  };
  for (const r of rows) {
    grid.append(h('button', { class: 'hm-r', role: 'rowheader', onclick: () => onRow && onRow(r) }, h('b', null, r.label), r.sublabel ? h('small', null, r.sublabel) : null));
    if (extraCol) grid.append(cell(r, extraCol.id, extraCol.label, extraCol.get(r)));
    for (const c of columns) grid.append(cell(r, c.sensor_id, c.name, r.cells[c.sensor_id]));
  }
  return h('div', { class: 'table-wrap' }, grid);
}

// Proportions with exact 95% CI whiskers. rows: [{label, sub, p:{rate,successes,n,ci_exact}, onClick, color}]
export function ciPlot(rows, { labelWidth = 150, valueWidth = 150 } = {}) {
  const c = C();
  const W = 760; const rowH = 30; const top = 22; const H = top + rows.length * rowH + 8;
  const x0 = labelWidth; const x1 = W - valueWidth; const X = (v) => x0 + v * (x1 - x0);
  const ns = 'http://www.w3.org/2000/svg';
  const s = (tag, attrs, text) => { const el = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v); if (text !== undefined) el.textContent = text; return el; };
  const svg = s('svg', { class: 'ci', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Rates with exact 95% confidence intervals' });
  for (const t of [0, .25, .5, .75, 1]) {
    svg.append(s('line', { x1: X(t), x2: X(t), y1: top - 4, y2: H - 6, stroke: c.grid, 'stroke-width': 1 }));
    svg.append(s('text', { x: X(t), y: 11, 'text-anchor': 'middle', fill: c.muted, 'font-size': 10.5 }, `${t * 100}%`));
  }
  rows.forEach((r, i) => {
    const y = top + i * rowH + rowH / 2;
    const g = s('g', { tabindex: r.onClick ? 0 : -1 });
    const hit = s('rect', { class: 'hit', x: 0, y: y - rowH / 2, width: W, height: rowH });
    g.append(hit);
    g.append(s('text', { class: 'lbl', x: x0 - 10, y: y + 4, 'text-anchor': 'end' }, r.label));
    const p = r.p;
    if (!p || p.rate == null) {
      g.append(s('text', { x: X(.5), y: y + 4, 'text-anchor': 'middle', fill: c.muted }, r.emptyText || 'no evaluable observations (n = 0)'));
    } else {
      const [lo, hi] = p.ci_exact;
      g.append(s('line', { x1: X(lo), x2: X(hi), y1: y, y2: y, stroke: r.color || c.s1, 'stroke-width': 2, 'stroke-linecap': 'round' }));
      for (const v of [lo, hi]) g.append(s('line', { x1: X(v), x2: X(v), y1: y - 5, y2: y + 5, stroke: r.color || c.s1, 'stroke-width': 2 }));
      g.append(s('circle', { cx: X(p.rate), cy: y, r: 5, fill: r.color || c.s1, stroke: c.surface, 'stroke-width': 2 }));
      g.append(s('text', { class: 'val', x: x1 + 12, y: y + 4 }, `${Math.round(p.rate * 100)}%  ${p.successes}/${p.n}  [${Math.round(lo * 100)}–${Math.round(hi * 100)}%]`));
    }
    if (r.onClick) { g.style.cursor = 'pointer'; g.addEventListener('click', r.onClick); g.addEventListener('keydown', (e) => { if (e.key === 'Enter') r.onClick(); }); }
    withTip(g, tipNode(r.label, [p && p.rate != null ? `${p.successes} of ${p.n} · exact 95% CI ${Math.round(p.ci_exact[0] * 100)}–${Math.round(p.ci_exact[1] * 100)}%` : 'No evaluable observations', r.sub, p?.note]));
    svg.append(g);
  });
  return svg;
}

// Event timeline: x = time, y = sensor lane. Colour = matched by a rule / not / synthetic.
export function timelineChart(el, { events, executions }, onClick) {
  const b = base(); const c = b.c;
  const lanes = [...new Set(events.map((e) => e.sensor_id))];
  const order = ['ps_4104', 'ps_4103', 'ps_aux', 'sec_4688', 'sysmon', 'defender'];
  lanes.sort((x, y) => order.indexOf(x) - order.indexOf(y));
  const groups = { matched: [], other: [], synthetic: [], harness: [] };
  for (const e of events) {
    const k = e.provenance === 'synthetic' ? 'synthetic' : e.is_harness ? 'harness' : e.rules_matched.length ? 'matched' : 'other';
    groups[k].push({ value: [e.ts_utc, lanes.indexOf(e.sensor_id)], e });
  }
  // Only experiments that have events get a labelled band; narrow neighbours are staggered so labels do not collide.
  const withEvents = new Set(events.map((e) => e.execution_id));
  const shown = executions.filter((x) => x.started_utc && (withEvents.has(x.execution_id) || executions.length <= 12));
  const t0 = Math.min(...events.map((e) => Date.parse(e.ts_utc))); const t1 = Math.max(...events.map((e) => Date.parse(e.ts_utc))); const span = Math.max(1, t1 - t0);
  let narrow = 0;
  const areas = shown.map((x, i) => {
    const w = (Date.parse(x.window_end_utc || x.finished_utc) - Date.parse(x.started_utc)) / span;
    const dist = w < 0.05 ? 4 + (narrow++ % 3) * 13 : 4;
    if (w >= 0.05) narrow = 0;
    return [{ xAxis: x.started_utc, name: x.experiment_id, itemStyle: { color: i % 2 ? 'rgba(255,255,255,.04)' : 'rgba(255,255,255,.015)' }, label: { color: x.ground_truth === 'positive' ? c.text : c.muted, fontSize: 10.5, position: 'insideTop', distance: dist } }, { xAxis: x.window_end_utc || x.finished_utc }];
  });
  const mk = (name, data, color, symbol, size) => ({ name, type: 'scatter', data, symbol, symbolSize: size, itemStyle: { color, borderColor: c.surface, borderWidth: 1.5 }, emphasis: { scale: 1.5 } });
  return mount(el, {
    textStyle: b.textStyle, animationDuration: b.animationDuration,
    tooltip: { ...b.tooltip, trigger: 'item', formatter: (p) => { const e = p.data.e; return `<b>${esc(fmt.time(e.ts_utc))}</b> · ${esc(sensorName(e.sensor_id))} ${e.event_code ?? ''}<br>${esc(e.summary).slice(0, 160)}` + (e.rules_matched.length ? `<br><span style="color:#9bd8ff">matched: ${esc(e.rules_matched.join(', '))}</span>` : '') + (e.execution_id ? `<br><span style="color:#adb8c7">${esc(e.execution_id.split(':').pop())}</span>` : ''); } },
    legend: { ...b.legend },
    grid: { left: 8, right: 20, top: 44, bottom: 46, containLabel: true },
    dataZoom: [{ type: 'inside', filterMode: 'none' }, { type: 'slider', height: 16, bottom: 8, borderColor: c.axis, fillerColor: 'rgba(79,182,240,.15)', handleStyle: { color: c.s1 }, textStyle: { color: c.muted }, dataBackground: { lineStyle: { color: c.axis }, areaStyle: { color: c.grid } } }],
    xAxis: { type: 'time', ...b.axisVal, axisLine: { lineStyle: { color: c.axis } }, axisLabel: { color: c.muted, fontSize: 11, formatter: (v) => new Date(v).toISOString().slice(11, 19) } },
    yAxis: { type: 'category', data: lanes.map(sensorName), ...b.axisCat, splitLine: { show: true, lineStyle: { color: c.grid } } },
    series: [
      { ...mk('Matched by a rule', groups.matched, c.s1, 'circle', 12), markArea: { silent: true, data: areas } },
      mk('No rule matched', groups.other, '#6b7a8f', 'circle', 9),
      mk('Synthetic record', groups.synthetic, c.s5, 'diamond', 12),
      mk('Harness / collector', groups.harness, '#3a4656', 'rect', 7),
    ].filter((s) => s.data.length || s.markArea),
  }, (p) => { if (p.data?.e && onClick) onClick(p.data.e); });
}

// Process tree as a nested, keyboard-accessible list.
export function processTree(tree, onNode) {
  const nodes = tree?.nodes || {};
  if (!tree?.roots?.length) return empty('No process events', 'This selection has no process-creation telemetry (Sysmon Event 1 or Security 4688).');
  const render = (key) => {
    const n = nodes[key];
    const btn = h('button', { class: 'tnode' + (n.inferred ? ' inferred' : ''), onclick: () => !n.inferred && onNode && onNode(n) },
      h('b', null, n.image), h('span', { class: 'mono' }, `pid ${n.pid}`),
      n.lifetime_ms != null ? h('small', null, fmt.ms(n.lifetime_ms)) : null,
      n.execution_id ? h('span', { class: 'badge plain' }, n.execution_id.split(':').pop()) : null,
      n.sensors.map((s) => h('span', { class: 'badge accent' }, sensorName(s))),
      n.inferred ? h('small', null, 'creation not observed') : null);
    withTip(btn, tipNode(`${n.image} (pid ${n.pid})`, [n.inferred ? 'Parent inferred from a child record; its own creation is not in the dataset.' : `Created ${fmt.ts(n.created)}`, n.terminated ? `Terminated ${fmt.ts(n.terminated)}` : null, n.path, n.sensors.length > 1 ? 'Seen by both process sensors (cross-sensor match).' : null]));
    return h('li', null, btn, n.children.length ? h('ul', null, n.children.map(render)) : null);
  };
  return h('div', { class: 'tree' }, h('ul', null, tree.roots.map(render)));
}

export function graphChart(el, graph, onClick) {
  const b = base(); const c = b.c;
  const cats = [['profile', 'Profile', c.s5], ['experiment', 'Experiment', c.s4], ['rule', 'Detection rule', c.s1], ['sensor', 'Sensor', c.s3], ['process', 'Process', c.s2]];
  const size = { profile: 30, experiment: 24, rule: 22, sensor: 20, process: 16 };
  return mount(el, {
    textStyle: b.textStyle,
    tooltip: { ...b.tooltip, formatter: (p) => (p.dataType === 'edge' ? `${esc(p.data.sourceName)} → ${esc(p.data.targetName)}<br><span style="color:#adb8c7">${esc(p.data.kind)}</span>` : `<b>${esc(p.data.name)}</b><br><span style="color:#adb8c7">${esc(cats[p.data.category][1])}${p.data.detail ? ' · ' + esc(p.data.detail) : ''}</span>`) },
    legend: { ...b.legend, data: cats.map((x) => x[1]) }, color: cats.map((x) => x[2]),
    series: [{
      type: 'graph', layout: 'force', roam: true, draggable: true, top: 40, zoom: 1.15, force: { repulsion: 620, edgeLength: [90, 190], gravity: .08, friction: .5 }, labelLayout: { moveOverlap: 'shiftY', hideOverlap: false },
      categories: cats.map((x) => ({ name: x[1] })),
      data: graph.nodes.map((n) => ({ ...n, category: cats.findIndex((x) => x[0] === n.category), symbolSize: size[n.category], itemStyle: { borderColor: c.surface, borderWidth: 2 }, label: { show: true, position: 'right', color: c.text, fontSize: 11.5 } })),
      links: graph.links.map((l) => ({ ...l, sourceName: graph.nodes.find((n) => n.id === l.source)?.name, targetName: graph.nodes.find((n) => n.id === l.target)?.name })),
      lineStyle: { color: c.axis, width: 1.2, curveness: .08 }, emphasis: { focus: 'adjacency', lineStyle: { width: 2.5, color: c.text2 } },
    }],
  }, (p) => { if (p.dataType === 'node' && onClick) onClick(p.data); });
}
