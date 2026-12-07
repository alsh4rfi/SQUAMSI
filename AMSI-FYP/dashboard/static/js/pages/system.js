import { api, h, qs, card, fmt, table, banner, provBadge, toast, icon, dl, state, openDrawer, pre, kv, provenanceBanner, runOf, tabs, setParams, sensorName } from '../core.js';
const refreshMeta = () => window.arpRefreshMeta();

// ---------------- Laboratory configuration ----------------
export async function labConfig(root, { runId, params }) {
  const d = await api('/lab-config' + qs({ run_id: runId }));
  const run = runOf(runId); const m = d.manifest || {};
  const yn = (v) => (v === null || v === undefined ? h('span', { class: 'muted' }, 'not recorded') : v === true ? h('span', { class: 'badge good' }, 'yes') : v === false ? h('span', { class: 'badge serious' }, 'no') : String(v));
  const envKeys = [['hostname', 'Host'], ['os_caption', 'Operating system'], ['os_build', 'Build'], ['ps_version', 'PowerShell'], ['is_admin', 'Administrator'], ['defender_realtime', 'Defender real-time'], ['defender_signature_version', 'Defender signatures'],
    ['defender_tamper_protection', 'Tamper protection'], ['sysmon_installed', 'Sysmon installed'], ['sysmon_status', 'Sysmon service'], ['scriptblock_logging', 'Script Block Logging'], ['module_logging', 'Module Logging'], ['timezone', 'Time zone'], ['utc_offset', 'Declared UTC offset']];
  const differs = (k) => new Set(d.environments.map((e) => String(e[k]))).size > 1;
  const envTable = h('div', { class: 'table-wrap' }, h('table', { class: 't dense' },
    h('thead', null, h('tr', null, h('th', null, 'Setting'), d.environments.map((e) => h('th', null, e.label)), h('th', null, ''))),
    h('tbody', null, envKeys.map(([k, label]) => h('tr', null, h('td', null, label), d.environments.map((e) => h('td', null, yn(e[k]))), h('td', null, differs(k) ? h('span', { class: 'badge warning', 'data-tip': 'This setting was not the same in every run, so the runs are not replicates of one condition.' }, 'differs between runs') : ''))))));
  const channels = Object.entries(m.event_channels || {}).map(([name, v]) => ({ name, ...v }));
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Laboratory configuration'), h('p', null, 'The lab environment as recorded by the harness before each run, the harness scripts, and the configuration files. Read from the run’s own preflight manifest; nothing here is typed in.'))),
    provenanceBanner(run),
    run?.kind !== 'lab_collection' ? banner('info', 'Manifest of the reference run.', `This dataset is not a lab collection. The manifest shown is that of ${d.manifest_run || 'no run'}.`) : null,
    (run?.notes || []).length ? card('Data-quality notes recorded at ingestion', h('ul', { class: 'plain' }, run.notes.map((n) => h('li', null, n))), { sub: run.label }) : null, h('div', { class: 'mb' }),
    tabs([
      { key: 'environment', label: 'Environment', render: () => h('div', { class: 'stack' },
        card('Environment by lab run', envTable, { flush: true, sub: 'from preflight.json', foot: `Manifest SHA-256 for ${d.manifest_run}: ${d.manifest_sha256 || '—'}` }),
        h('div', { class: 'grid g2' },
          card('Event channels at preflight', table([{ key: 'name', label: 'Channel' }, { key: 'enabled', label: 'Enabled', render: (r) => yn(r.enabled) }, { key: 'records', label: 'Records', right: true }], channels, { dense: true, sort: null, emptyTitle: 'Not recorded' }), { flush: true }),
          card('ETW providers at preflight', h('div', null, table([{ key: 'name', label: 'Provider' }, { key: 'registered', label: 'Registered', render: (r) => yn(r.registered) }], Object.entries(m.etw_providers || {}).map(([name, registered]) => ({ name, registered })), { dense: true, sort: null, emptyTitle: 'Not recorded' }),
            h('p', { class: 'def', style: 'padding:10px 16px' }, 'Registered means the provider exists on the host. No trace session was ever opened: ETW was not collected in any run.')), { flush: true })),
        card('Safety boundary', h('ul', { class: 'plain' }, d.safety.map((s) => h('li', null, s))))) },
      { key: 'harness', label: 'Harness', render: () => card('Collection harness', table([{ key: 'path', label: 'Script', render: (r) => h('span', { class: 'mono' }, r.path) }, { key: 'role', label: 'Role' }, { key: 'size', label: 'Size', right: true, render: (r) => fmt.bytes(r.size) },
        { key: 'sha256', label: 'SHA-256', render: (r) => h('span', { class: 'mono', 'data-tip': r.sha256 }, fmt.sha(r.sha256)) }, { key: 'a', label: '', sortable: false, render: (r) => dl(r.path, 'Download', true) }], d.harness, { sort: null }),
        { flush: true, foot: 'Lab collection is run on the lab VM by an administrator. The application ingests the resulting directory (System Settings › Ingest new lab runs); it never starts the harness itself.' }) },
      { key: 'files', label: 'Configuration files', render: () => h('div', { class: 'stack' }, d.configs.map((c) => card(c.name, h('div', null, h('p', { class: 'def' }, c.role), h('details', null, h('summary', { class: 't2', style: 'cursor:pointer' }, 'Show contents'), pre(c.content, true))), { sub: `sha256 ${fmt.sha(c.sha256)}`, actions: dl(c.path, 'Download', true) }))) },
      { key: 'snapshots', label: `Configuration snapshots (${d.config_versions.length})`, render: () => card('Job configuration snapshots', table([{ key: 'config_id', label: 'ID', render: (r) => h('span', { class: 'mono' }, r.config_id) }, { key: 'created_utc', label: 'Created (UTC)', render: (r) => fmt.ts(r.created_utc) }, { key: 'name', label: 'Kind' }, { key: 'sha256', label: 'SHA-256', render: (r) => h('span', { class: 'mono' }, fmt.sha(r.sha256)) }],
        d.config_versions, { dense: true, sort: null, emptyTitle: 'No snapshots yet', emptyText: 'A snapshot is stored each time a pipeline job runs.' }), { flush: true, sub: 'what each job was run with' }) },
    ], (k) => setParams({ tab: k }), params.tab));
}

// ---------------- System settings ----------------
export async function settings(root, { rerender }) {
  const [s, sys] = await Promise.all([api('/settings'), api('/system')]);
  const author = h('input', { type: 'text', value: s.author_name, placeholder: 'Shown as the author of interpretations', style: 'width:100%' });
  const pageSize = h('select', null, [25, 50, 100, 200].map((n) => h('option', { value: n, selected: s.table_page_size === n }, `${n} rows`)));
  const interval = h('input', { type: 'number', min: 2, max: 60, step: 1, value: s.live_poll_interval_s, style: 'width:100px' });
  const save = async () => { try { state.settings = await api('/settings', { method: 'PUT', body: { author_name: author.value, table_page_size: Number(pageSize.value), live_poll_interval_s: Number(interval.value) } }); toast('Settings saved', '', 'ok'); } catch (e) { toast('Could not save', e.message, 'err'); } };
  const ingest = async (btn) => { btn.disabled = true; try { const r = await api('/system/ingest', { method: 'POST', body: {} }); const added = r.results.filter((x) => x.status === 'ingested'); const refused = r.results.filter((x) => x.status === 'refused');
    toast(added.length ? `${added.length} new run(s) ingested` : 'No new lab runs found', refused.length ? `${refused.length} refused: ${refused[0].error}` : r.results.map((x) => `${x.run_id.slice(-6)}: ${x.status}`).join(' · '), refused.length ? 'err' : 'ok', 9000);
    if (added.length) { await refreshMeta(); rerender(); } } catch (e) { toast('Ingestion failed', e.message, 'err'); } btn.disabled = false; };
  const hist = sys.analysis_history;
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'System settings'), h('p', null, 'Preferences, data ingestion, and a record of every analysis the platform has stored.'))),
    h('div', { class: 'grid g2 mb' },
      card('Preferences', h('div', { class: 'stack' },
        h('label', { class: 'field' }, h('span', null, 'Author name(s)'), author, h('small', null, 'Pre-filled when an interpretation is saved on the Reports page.')),
        h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Telemetry table page size'), pageSize), h('label', { class: 'field' }, h('span', null, 'Live poll interval (seconds)'), interval)),
        h('div', null, h('button', { class: 'btn primary', onclick: save }, 'Save preferences')))),
      card('Data', h('div', { class: 'stack' },
        h('p', { class: 'def' }, `Lab runs are read from ${sys.paths.lab_runs}. Ingestion only adds: a run already in the database is skipped if unchanged and refused if its files have changed, so recorded results cannot be silently replaced.`),
        h('div', null, h('button', { class: 'btn', onclick: (e) => ingest(e.currentTarget) }, icon('refresh'), 'Ingest new lab runs')),
        kv([['Database', h('span', { class: 'mono' }, `${sys.database.path} (${fmt.bytes(sys.database.size)})`)], ['Earlier database', sys.database.legacy], ['Platform outputs', h('span', { class: 'mono' }, sys.paths.platform_outputs)], ['Rules', h('span', { class: 'mono' }, sys.paths.rules)],
          ['Events by provenance', h('span', { class: 'row' }, Object.entries(sys.provenance_counts).map(([k, v]) => h('span', { class: 'row', style: 'gap:5px' }, provBadge(k), v)))]])))),
    h('div', { class: 'grid g2 mb' },
      card('Versions', kv([['Platform', sys.versions.platform], ['Analysis code', sys.versions.analysis], ['Database schema', sys.versions.schema], ['Python', sys.versions.python], ['Operating system', sys.versions.os],
        ...Object.entries(sys.versions.dependencies).map(([k, v]) => [k, v])])),
      card('Stored records', table([{ key: 't', label: 'Table' }, { key: 'n', label: 'Rows', right: true }], Object.entries(sys.database.tables).map(([t, n]) => ({ t: fmt.words(t), n })), { dense: true, sort: null }), { flush: true })),
    card('Analysis history', table([
      { key: 'created_utc', label: 'Created (UTC)', class: 'nw', render: (a) => fmt.ts(a.created_utc) }, { key: 'analysis_id', label: 'Analysis', render: (a) => h('span', { class: 'mono' }, a.analysis_id) }, { key: 'kind', label: 'Kind', render: (a) => fmt.words(a.kind) },
      { key: 'scope', label: 'Scope', render: (a) => h('span', { class: 'mono' }, a.scope) }, { key: 'analysis_version', label: 'Code' },
      { key: 'is_current', label: 'Status', render: (a) => (a.is_current ? h('span', { class: 'badge good' }, 'current') : h('span', { class: 'badge plain' }, 'superseded, preserved')) },
      { key: 'supersedes', label: 'Supersedes', render: (a) => (a.supersedes ? h('span', { class: 'mono' }, a.supersedes) : '—') }, { key: 'change_note', label: 'Why', sortable: false, render: (a) => a.change_note || '—' }],
      hist, { dense: true, sort: null, onRow: (a) => openDrawer(a.analysis_id, h('div', null, kv([['Kind', a.kind], ['Scope', a.scope], ['Created', fmt.ts(a.created_utc)], ['Analysis code', a.analysis_version], ['Rule set SHA-256', h('span', { class: 'mono' }, a.ruleset_sha256 || '—')], ['Input SHA-256', h('span', { class: 'mono' }, a.input_sha256)], ['Supersedes', a.supersedes || '—'], ['Change note', a.change_note || '—']]), h('h4', null, 'Parameters'), pre(a.params))) }),
      { flush: true, sub: `${hist.length} analyses`, foot: 'Analyses are never edited. When rules, data or code change, a new analysis is stored and the earlier one is kept and marked superseded.' }));
}
