import { api, h, qs, card, fmt, provenanceBanner, runOf, table, banner, openDrawer, kv, link, sensorName } from '../core.js';
import { openEvent } from '../drawers.js';

const STATE = {
  verified: ['good', 'Collection verified', 'Events were collected, parsed and stored for this run.'],
  replayed: ['emu', 'Replayed', 'Events replayed from the reference lab run by an emulation profile.'],
  content_withheld: ['emu', 'Content withheld', 'Events replayed with their script text removed by the profile.'],
  withheld_by_profile: ['emu', 'Withheld by profile', 'The profile treats this sensor as not collected.'],
  collected_empty: ['plain', 'Collected, empty', 'The query ran and returned no events.'],
  not_collected: ['warning', 'Not collected', 'The harness did not save this sensor in this run.'],
  unavailable: ['serious', 'Unavailable', 'The sensor was not installed on the host for this run.'],
  unverified: ['warning', 'Unverified', 'No output and no recorded query result: zero events and a failed query cannot be told apart.'],
  registered_only: ['warning', 'Registered only', 'The ETW provider is registered, but no trace session was opened and nothing was collected.'],
  collection_error: ['critical', 'Collection error', 'The harness recorded a failed query.'],
};
const tri = (v, yes = 'Yes', no = 'No') => (v === null || v === undefined ? h('span', { class: 'muted', 'data-tip': 'Not recorded in the preflight manifest' }, 'not recorded') : v ? h('span', { class: 'badge good' }, yes) : h('span', { class: 'badge serious' }, no));
export const stateBadge = (s) => h('span', { class: `badge ${STATE[s]?.[0] || 'plain'}`, 'data-tip': STATE[s]?.[2] || '' }, STATE[s]?.[1] || fmt.words(s) || 'no record');

export async function render(root, { runId }) {
  const d = await api('/sensors' + qs({ run_id: runId }));
  const run = runOf(runId);
  const open = (s) => openDrawer(s.name, h('div', null,
    h('p', { class: 'def' }, s.description),
    kv([['Channel / provider', h('span', { class: 'mono' }, s.channel)], ['Event IDs', s.event_ids], ['Category', fmt.words(s.category)], ['State in this run', stateBadge(s.state)], ['Evidence for the state', s.evidence],
      ['Provider registered', tri(s.provider_registered)], ['Channel enabled', tri(s.channel_enabled)], ['Logging configured', tri(s.logging_configured)], ['Collection attempted', tri(s.collection_attempted)],
      ['Events collected', s.events_collected], ['Last collection (latest event, UTC)', h('span', { class: 'mono' }, fmt.ts(s.last_event_utc))], ['Collection errors', s.errors || 'none recorded']]),
    h('h4', null, 'Across lab runs'),
    table([{ key: 'label', label: 'Run' }, { key: 'state', label: 'State', render: (r) => stateBadge(r.state) }, { key: 'events', label: 'Events', right: true }], s.history, { dense: true, sort: null }),
    h('h4', null, 'Latest event'),
    s.latest_event ? h('p', null, h('a', { href: '#', onclick: (e) => { e.preventDefault(); openEvent(s.latest_event.event_uid); } }, `${fmt.ts(s.latest_event.ts_utc)} · ${s.latest_event.summary}`)) : h('p', { class: 'muted' }, 'No event from this sensor in this run.'),
    h('div', { class: 'mt' }, link(`/telemetry?run_id=${runId}&sensor=${s.sensor_id}`, 'Open this sensor in Telemetry Explorer'))));
  const main = d.sensors.filter((s) => s.evaluated); const aux = d.sensors.filter((s) => !s.evaluated);
  const cols = [
    { key: 'name', label: 'Sensor', render: (s) => h('div', null, h('b', null, s.name), h('div', { class: 'muted' }, s.description.split(':')[0])) },
    { key: 'provider_registered', label: 'Registered', tip: d.legend.provider_registered, render: (s) => tri(s.provider_registered) },
    { key: 'channel_enabled', label: 'Channel enabled', tip: d.legend.channel_enabled, render: (s) => tri(s.channel_enabled) },
    { key: 'logging_configured', label: 'Logging on', tip: d.legend.logging_configured, render: (s) => tri(s.logging_configured, 'On', 'Off') },
    { key: 'collection_attempted', label: 'Collection attempted', tip: d.legend.collection_attempted, render: (s) => tri(s.collection_attempted) },
    { key: 'state', label: 'Verified state', tip: d.legend.verified, render: (s) => stateBadge(s.state) },
    { key: 'events_collected', label: 'Total events', right: true },
    { key: 'last_event_utc', label: 'Last collection (UTC)', class: 'nw', render: (s) => h('span', { class: 'mono' }, s.last_event_utc ? fmt.ts(s.last_event_utc) : '—') },
    { key: 'latest', label: 'Latest event', sortable: false, class: 'clip', render: (s) => (s.latest_event ? s.latest_event.summary : h('span', { class: 'muted' }, 'none')) },
    { key: 'errors', label: 'Errors', sortable: false, render: (s) => s.errors || h('span', { class: 'muted' }, 'none recorded') },
  ];
  const verified = main.filter((s) => ['verified', 'replayed'].includes(s.state)).length;
  const liveRows = d.live;
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Sensor management'), h('p', null, 'For each telemetry source: whether it is registered, enabled, configured, queried, and whether events were actually collected. These are separate facts and a sensor is only called working when the last one holds.'))),
    provenanceBanner(run),
    banner(verified === main.length ? 'ok' : 'warn', `${verified} of ${main.length} sensors verified in ${run.label}.`, 'A registered provider or an existing channel is not evidence of collection. Sensors that are not verified produce excluded outcomes, never non-detections.'),
    h('div', { class: 'mb' }, card('Sensors in the selected dataset', table(cols, main, { sort: null, onRow: open }), { flush: true, sub: 'from the run’s preflight manifest and collected files' })),
    aux.length ? h('div', { class: 'mb' }, card('Supplementary channels', table(cols.filter((c) => !['provider_registered', 'logging_configured'].includes(c.key)), aux, { sort: null, onRow: open }), { flush: true, sub: 'context only; not one of the seven evaluated sensors' })) : null,
    card('This machine (live collector)', h('div', null,
      h('p', { class: 'def', style: 'padding:12px 16px 0' }, d.live_status.active ? 'Live collection is running; states below are current.' : 'The live collector is stopped. Start it on the Live Monitoring page to check which channels this machine can read. Values below are from the last live session, if any.'),
      table([{ key: 'name', label: 'Sensor' }, { key: 'selected', label: 'Selected', render: (s) => (s.selected ? 'yes' : h('span', { class: 'muted' }, 'no')) },
        { key: 'registered', label: 'Registered', render: (s) => tri(s.registered) }, { key: 'enabled', label: 'Enabled', render: (s) => tri(s.enabled) },
        { key: 'readable', label: 'Subscription / read', tip: 'A query succeeded under the current account', render: (s) => (s.sensor_id.startsWith('etw_') ? h('span', { class: 'badge plain', 'data-tip': s.note }, 'never subscribed') : tri(s.readable, 'Readable', 'Denied')) },
        { key: 'available', label: 'Events available', render: (s) => tri(s.available) }, { key: 'verified', label: 'Collection verified', render: (s) => (s.verified ? h('span', { class: 'badge good' }, `${s.ingested} ingested`) : h('span', { class: 'badge plain' }, 'not verified')) },
        { key: 'error', label: 'Error', sortable: false, class: 'clip', render: (s) => s.error || s.note || h('span', { class: 'muted' }, '—') }], liveRows, { sort: null, dense: true })),
      { flush: true, sub: 'not the lab VM', actions: link('/live', 'Live Monitoring') }));
}
