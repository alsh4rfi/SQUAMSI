import { api, h, qs, clear, card, fmt, sensorName, table, banner, toast, confirmDialog, icon, state, sevBadge, tierBadge, link, empty, errorBox } from '../core.js';
import { openEvent, openDetection } from '../drawers.js';
const refreshMeta = () => window.arpRefreshMeta();

const tri = (v, y = 'yes', n = 'no') => (v === null || v === undefined ? h('span', { class: 'muted' }, 'unknown') : v ? h('span', { class: 'badge good' }, y) : h('span', { class: 'badge serious' }, n));

export async function render(root, { rerender }) {
  let st = await api('/live/status');
  let timer = null; let stopped = false; let q = ''; let sensor = '';
  const picked = new Set((state.settings.live_channels || ['ps_operational']).filter((k) => st.available_channels.some((c) => c.key === k)));
  const statusEl = h('div'); const sensorsEl = h('div'); const streamEl = h('div'); const detEl = h('div'); const errEl = h('div'); const kpiEl = h('div', { class: 'grid g4 mb' });
  const sessionId = () => st.run_id || st.last_session?.run_id;

  const drawStatus = () => {
    clear(statusEl).append(st.active
      ? banner('ok', 'Live collection is running.', `Reading ${st.channels.join(', ')} on this machine every ${st.interval_s} s since ${fmt.ts(st.started_utc)}. Events shown below are live and are not part of any experiment.`, 'live')
      : banner('info', 'Not collecting. This page shows historical data.', (sessionId() ? `The table below is the stored session ${sessionId()} (ended). ` : 'No live session has been recorded. ') + 'Experiment results elsewhere in the application are historical lab data collected on 2026-10-26.'));
    clear(kpiEl).append(
      kpi('Collection status', st.active ? 'Running' : 'Stopped', st.active ? `since ${fmt.time(st.started_utc)} UTC · ${st.polls} poll(s)` : st.stopped_utc ? `stopped ${fmt.ts(st.stopped_utc)}` : 'never started in this session'),
      kpi('Event ingestion rate', st.active ? `${st.rate_per_min} / min` : '—', st.active ? 'events ingested in the last 60 seconds' : 'no collection running'),
      kpi('Events this session', fmt.n(st.events_total), st.last_poll_utc ? `last poll ${fmt.time(st.last_poll_utc)} UTC` : 'no poll yet'),
      kpi('Collection errors', st.errors.length, st.errors.length ? st.errors[0].error.slice(0, 80) : 'none recorded'));
    clear(errEl);
    if (st.errors.length) errEl.append(card('Collection errors', table([{ key: 'utc', label: 'Time (UTC)', class: 'nw', render: (e) => fmt.ts(e.utc) }, { key: 'channel', label: 'Channel' }, { key: 'error', label: 'Error' }], st.errors, { dense: true, sort: null }), { flush: true, sub: 'most recent first',
      foot: 'Reading the Security log needs an elevated process. A denied channel is reported here and its sensor is never shown as collecting.' }));
    clear(sensorsEl).append(table([
      { key: 'name', label: 'Sensor' }, { key: 'selected', label: 'Selected', render: (s) => (s.selected ? 'yes' : h('span', { class: 'muted' }, 'no')) },
      { key: 'registered', label: 'Registered', render: (s) => tri(s.registered) }, { key: 'enabled', label: 'Enabled', render: (s) => tri(s.enabled) },
      { key: 'readable', label: 'Subscription', render: (s) => (s.sensor_id.startsWith('etw_') ? h('span', { class: 'badge plain', 'data-tip': s.note }, 'none (never subscribed)') : tri(s.readable, 'readable', 'denied')) },
      { key: 'available', label: 'Events available', render: (s) => tri(s.available) },
      { key: 'verified', label: 'Collection verified', render: (s) => (s.verified ? h('span', { class: 'badge good' }, 'verified') : h('span', { class: 'badge plain' }, 'not verified')) },
      { key: 'ingested', label: 'Ingested', right: true }, { key: 'last_event_utc', label: 'Latest event (UTC)', class: 'nw', render: (s) => h('span', { class: 'mono' }, s.last_event_utc ? fmt.ts(s.last_event_utc) : '—') }], st.sensors, { dense: true, sort: null }));
    clear(detEl).append(st.detections.length ? table([{ key: 'ts_utc', label: 'Time (UTC)', class: 'nw', render: (d) => h('span', { class: 'mono' }, fmt.time(d.ts_utc)) }, { key: 'rule_id', label: 'Rule' }, { key: 'name', label: 'Name' }, { key: 'tier', label: 'Tier', render: (d) => tierBadge(d.tier) },
      { key: 'severity', label: 'Severity', render: (d) => sevBadge(d.severity) }, { key: 's', label: 'Sensors', sortable: false, render: (d) => d.sensors.map(sensorName).join(', ') }], st.detections, { dense: true, sort: null, onRow: openDetection })
      : empty(st.active ? 'No rule has matched a live event' : 'No live detections', st.active ? 'Rules are evaluated on every poll.' : 'Detections are shown while a session is running.'));
  };
  const kpi = (label, value, desc) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, value), h('div', { class: 'kpi-desc' }, desc));

  const drawStream = async () => {
    const rid = sessionId();
    if (!rid) { clear(streamEl).append(empty('No live events', 'Start a session to read events from this machine.')); return; }
    try {
      const d = await api('/events' + qs({ run_id: rid, q, sensor, sort: 'ts_utc', dir: 'desc', page_size: 100, include_harness: 1 }));
      clear(streamEl).append(table([
        { key: 'ts_utc', label: 'Timestamp (UTC)', class: 'nw', render: (e) => h('span', { class: 'mono' }, fmt.ts(e.ts_utc).slice(11)) }, { key: 'event_code', label: 'Event ID', right: true }, { key: 'sensor_id', label: 'Source', class: 'nw', render: (e) => sensorName(e.sensor_id) },
        { key: 'process_name', label: 'Process', render: (e) => e.process_name || '—' }, { key: 'pid', label: 'PID', right: true, render: (e) => e.pid ?? '—' }, { key: 'ppid', label: 'Parent PID', right: true, render: (e) => e.ppid ?? '—' },
        { key: 'summary', label: 'Activity', class: 'clip', render: (e) => h('span', null, e.is_harness ? [h('span', { class: 'badge plain', 'data-tip': 'Generated by the live collector’s own query script' }, 'collector'), ' '] : null, e.summary) },
        { key: 'severity', label: 'Severity', render: (e) => sevBadge(e.severity) }, { key: 'd', label: 'Detection', sortable: false, render: (e) => (e.rules_matched.length ? h('span', { class: 'badge accent' }, e.rules_matched.join(', ')) : h('span', { class: 'muted' }, 'none')) },
        { key: 'x', label: 'Experiment', sortable: false, render: () => h('span', { class: 'muted', 'data-tip': 'Live events are not part of an experiment' }, 'none') }],
        d.items, { dense: true, sort: null, onRow: (e) => openEvent(e.event_uid), emptyTitle: q || sensor ? 'No events match' : 'No events yet', emptyText: st.active ? 'Waiting for the next poll. Run a PowerShell command on this machine to produce a 4103/4104 event.' : '' }),
        h('div', { class: 'pager' }, h('span', null, `${fmt.n(d.total)} event(s) in ${rid}${d.total > 100 ? ' · showing the latest 100' : ''}`), link(`/telemetry?run_id=${rid}&include_harness=1`, 'Open in Telemetry Explorer')));
    } catch (e) { clear(streamEl).append(errorBox(e, drawStream)); }
  };

  const poll = async () => {
    if (stopped) return;
    try { st = await api('/live/status'); drawStatus(); drawControls(); if (st.active) await drawStream(); } catch (_) { /* transient */ }
    if (!stopped) timer = setTimeout(poll, st.active ? 2500 : 8000);
  };
  const controls = h('div');
  const drawControls = () => {
    clear(controls).append(h('div', { class: 'row' },
      h('div', { class: 'field' }, h('span', null, 'Channels to read on this machine'), h('div', { class: 'row', style: 'min-height:30px' }, st.available_channels.map((c) => h('label', { class: 'check', 'data-tip': c.log }, h('input', { type: 'checkbox', disabled: st.active, checked: st.active ? st.channels.includes(c.key) : picked.has(c.key), onchange: (e) => { if (e.target.checked) picked.add(c.key); else picked.delete(c.key); } }), c.sensors.map(sensorName).join(' / '))))),
      st.active ? h('button', { class: 'btn danger', style: 'align-self:flex-end', onclick: stop }, icon('stop'), 'Stop collection') : h('button', { class: 'btn primary', style: 'align-self:flex-end', disabled: !st.supported, onclick: start }, icon('play'), 'Start collection'),
      !st.active && sessionId() ? h('button', { class: 'btn ghost', style: 'align-self:flex-end', onclick: del }, 'Delete stored session') : null),
      !st.supported ? h('p', { class: 'def mt-2' }, 'Live collection reads Windows event channels and is unavailable on this operating system.') : null);
  };
  const start = async () => {
    const ok = await confirmDialog('Start live collection?', h('div', null, h('p', null, 'The application will read the selected event channels on this computer until you stop it. PowerShell logs can contain the text of scripts you run.'),
      h('p', null, 'Events are stored locally in the platform database, marked as live, and kept out of every experiment metric. Nothing is changed on the system and nothing is sent anywhere.')), 'Start');
    if (!ok) return;
    try { await api('/settings', { method: 'PUT', body: { live_channels: [...picked] } }); st = await api('/live/start', { method: 'POST', body: { channels: [...picked] } }); st = await api('/live/status'); toast('Live collection started', st.run_id, 'ok'); await refreshMeta(); drawStatus(); drawControls(); drawStream(); } catch (e) { toast('Could not start', e.message, 'err'); }
  };
  const stop = async () => { try { await api('/live/stop', { method: 'POST', body: {} }); st = await api('/live/status'); toast('Live collection stopped', `${st.events_total} event(s) stored`, 'ok'); await refreshMeta(); drawStatus(); drawControls(); drawStream(); } catch (e) { toast('Could not stop', e.message, 'err'); } };
  const del = async () => {
    const rid = sessionId();
    if (!(await confirmDialog('Delete this live session?', h('p', null, `All events of ${rid} will be removed from the database. Lab and emulated runs are not affected and cannot be deleted here.`), 'Delete session', true))) return;
    try { const r = await api('/live/session/' + rid, { method: 'DELETE' }); toast('Session deleted', `${r.deleted_events} event(s) removed`, 'ok'); await refreshMeta(); rerender(); } catch (e) { toast('Could not delete', e.message, 'err'); }
  };

  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Live monitoring'), h('p', null, 'Opt-in collection from this machine’s event channels, with each sensor’s state reported as it actually is. Off unless you start it.'))),
    statusEl, kpiEl,
    h('div', { class: 'mb' }, card('Collection', controls, { sub: 'this machine, not the lab VM' })),
    h('div', { class: 'mb' }, card('Sensor health', sensorsEl, { flush: true, sub: 'registered · enabled · readable · available · verified are separate facts' })),
    errEl, h('div', { class: 'mb' }),
    h('div', { class: 'mb' }, h('section', { class: 'card' }, h('header', { class: 'card-head' }, h('h2', null, 'Event stream', h('span', { class: 'sub' }, 'newest first'))),
      h('div', { class: 'filters' }, h('label', { class: 'field grow' }, h('span', null, 'Search'), h('input', { type: 'search', placeholder: 'Text in summary, fields or process', oninput: (e) => { q = e.target.value; clearTimeout(timer); drawStream().then(() => { if (!stopped) timer = setTimeout(poll, 2500); }); } })),
        h('label', { class: 'field' }, h('span', null, 'Sensor'), h('select', { onchange: (e) => { sensor = e.target.value; drawStream(); } }, h('option', { value: '' }, 'All'), ['ps_4104', 'ps_4103', 'ps_aux', 'sec_4688', 'sysmon', 'defender'].map((s) => h('option', { value: s }, sensorName(s)))))),
      streamEl)),
    card('Live rule matches', detEl, { flush: true, sub: 'current rule set, enhanced correlation', foot: 'Live matches have no ground truth and are not counted in any metric.' }));
  drawStatus(); drawControls(); await drawStream();
  timer = setTimeout(poll, st.active ? 2500 : 8000);
  return () => { stopped = true; clearTimeout(timer); };
}
