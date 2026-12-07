import { api, h, qs, card, fmt, sensorName, provenanceBanner, runOf, table, tabs, banner, navigate, empty, setParams } from '../core.js';
import { processTree, graphChart, timelineChart } from '../charts.js';
import { openEvent, openExecution } from '../drawers.js';

export async function render(root, { runId, params }) {
  const [d, tl] = await Promise.all([api('/correlation' + qs({ run_id: runId })), api('/timeline' + qs({ run_id: runId }))]);
  const run = runOf(runId);
  const xs = d.cross_sensor.summary;
  const graphEl = h('div', { class: 'chart xl' });
  const tlEl = h('div', { class: 'chart lg' });
  const view = tabs([
    { key: 'graph', label: 'Correlation graph', render: () => {
      if (!d.graph.nodes.length || d.graph.nodes.length < 2) return empty('Nothing to relate', 'No rule fired in this dataset, so there are no relationships between rules, sensors and processes to draw.');
      graphChart(graphEl, d.graph, (n) => n.link && navigate(n.link));
      return h('div', null, h('p', { class: 'def' }, 'Profile → experiment → rule that matched → sensor that supplied the evidence and processes involved. Only relationships backed by a stored detection are drawn. Drag to rearrange; select a node to open it.'), graphEl);
    } },
    { key: 'tree', label: `Process tree (${d.process_tree.instance_count ?? 0})`, render: () => h('div', null,
      h('p', { class: 'def' }, 'Process instances rebuilt from Sysmon Event 1/5 and Security 4688. A node seen by both sensors carries both badges. Dashed nodes are parents whose own creation is not in the dataset.'),
      processTree(d.process_tree, (n) => n.event_uids[0] && openEvent(n.event_uids[0]))) },
    { key: 'timeline', label: 'Event sequence', render: () => { if (!tl.events.length) return empty('No events', 'This dataset has no stored events.'); timelineChart(tlEl, tl, (e) => openEvent(e.event_uid)); return tlEl; } },
    { key: 'sessions', label: `Host sessions (${d.sessions.length})`, render: () => h('div', null,
      h('p', { class: 'def' }, `Script-content evidence grouped with the process chains started by the same PowerShell host, when they lie within ${d.parameters.session_window_s} s. Tier 3 and Tier 4 rules are evaluated on these groups.`),
      table([{ key: 'key', label: 'Experiment / host' }, { key: 'strategy', label: 'Strategy' }, { key: 'sensors', label: 'Sensors', sortable: false, render: (r) => r.sensors.map(sensorName).join(', ') },
        { key: 'c', label: 'Content events', right: true, value: (r) => r.content_uids.length, render: (r) => r.content_uids.length }, { key: 'p', label: 'Process events linked', right: true, value: (r) => r.process_uids.length, render: (r) => r.process_uids.length },
        { key: 'o', label: 'Outside window', right: true, value: (r) => r.out_of_window_uids.length, render: (r) => r.out_of_window_uids.length, tip: 'Process events of the same host that fall outside the correlation window' },
        { key: 'sequence', label: 'Sequence', sortable: false, class: 'clip', render: (r) => h('span', { class: 'mono', 'data-tip': r.sequence.join(' → ') }, r.sequence.join(' → ')) }],
        d.sessions, { dense: true, sort: null, onRow: (r) => r.execution_id && openExecution(r.execution_id), emptyTitle: 'No sessions', emptyText: 'No script-content events with a host PID in this dataset.' })) },
    { key: 'cross', label: `Cross-sensor matches (${d.cross_sensor.matches.length})`, render: () => h('div', null,
      h('p', { class: 'def' }, `The same process creation reported by Security 4688 and by Sysmon: same PID and image within ${d.parameters.cross_sensor_tolerance_s} s.`),
      xs ? h('p', null, h('b', null, `${xs.matched_count} matched`), `, ${xs.only_sec_4688.length} only in Security 4688, ${xs.only_sysmon.length} only in Sysmon`, xs.agreement != null ? ` · agreement ${fmt.pct(xs.agreement)}` : '') : null,
      table([{ key: 'image', label: 'Process' }, { key: 'pid', label: 'PID', right: true }, { key: 'delta_ms', label: 'Sysmon − 4688', right: true, render: (r) => fmt.ms(r.delta_ms), tip: 'Difference between the two sensors’ timestamps for the same creation' },
        { key: 'sec_4688', label: 'Security 4688 event', render: (r) => h('a', { href: '#', class: 'mono', onclick: (e) => { e.preventDefault(); openEvent(r.sec_4688); } }, r.sec_4688.split(':').slice(1).join(':')) },
        { key: 'sysmon', label: 'Sysmon event', render: (r) => h('a', { href: '#', class: 'mono', onclick: (e) => { e.preventDefault(); openEvent(r.sysmon); } }, r.sysmon.split(':').slice(1).join(':')) }],
        d.cross_sensor.matches, { dense: true, sort: null, emptyTitle: 'No cross-sensor matches', emptyText: 'Needs process-creation events from both Security 4688 and Sysmon in the same run.' }),
      xs && (xs.only_sec_4688.length || xs.only_sysmon.length) ? h('p', { class: 'def mt-2' }, 'Unmatched: ', [...xs.only_sec_4688, ...xs.only_sysmon].map((u) => h('a', { href: '#', class: 'mono', style: 'margin-right:10px', onclick: (e) => { e.preventDefault(); openEvent(u); } }, u.split(':').slice(1).join(':')))) : null) },
    { key: 'reuse', label: `PID reuse (${d.pid_reuse.length})`, render: () => h('div', null,
      h('p', { class: 'def' }, 'A PID naming more than one process instance within the run. Parent links are resolved by creation time so a reused PID does not attach a child to the wrong parent.'),
      table([{ key: 'pid', label: 'PID', right: true }, { key: 'first_image', label: 'First process' }, { key: 'second_image', label: 'Second process' }, { key: 'gap_s', label: 'Gap (s)', right: true }], d.pid_reuse,
        { dense: true, emptyTitle: 'No PID reuse detected', emptyText: 'Every PID in this run names a single process instance.' })) },
    { key: 'gaps', label: `Missing telemetry (${d.gaps.length})`, render: () => h('div', null,
      h('p', { class: 'def' }, 'Per experiment: sensors that were not collected, could not be verified, or recorded nothing where the activity should have produced events.'),
      table([{ key: 'experiment_id', label: 'Experiment' }, { key: 'n', label: 'Gaps', right: true, value: (r) => r.gaps.length, render: (r) => r.gaps.length },
        { key: 'd', label: 'Detail', sortable: false, render: (r) => h('div', null, r.gaps.map((g) => h('div', null, h('span', { class: `badge ${g.kind === 'expected_absent' ? 'serious' : g.kind === 'unexpected_present' ? 'accent' : 'plain'}` }, fmt.words(g.kind)), ' ', h('b', null, sensorName(g.sensor)), ' — ', g.detail))) }],
        d.gaps, { dense: true, sort: 'experiment_id', onRow: (r) => openExecution(r.execution_id), emptyTitle: 'No gaps' })) },
  ], (k) => setParams({ tab: k }), params.tab);
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Event correlation'), h('p', null, 'How events relate: process lineage, the same activity seen by two sensors, the host sessions correlated rules are evaluated on, and where telemetry is missing.'))),
    provenanceBanner(run),
    run?.kind === 'lab_collection' && !d.process_tree.instance_count ? banner('warn', 'No process telemetry in this run.', 'Neither Sysmon nor Security 4688 events were collected, so there is no process tree and Tier 3 / Tier 4 rules cannot be evaluated.') : null,
    card(null, view));
}
