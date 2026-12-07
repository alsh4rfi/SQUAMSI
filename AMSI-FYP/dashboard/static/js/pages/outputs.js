import { api, h, qs, clear, card, fmt, table, banner, provBadge, toast, icon, dl, state, openDrawer, pre, kv, runLabel, confirmDialog, errorBox, skeleton } from '../core.js';

// ---------------- Reports ----------------
export async function reports(root, { rerender }) {
  const d = await api('/reports');
  const runs = state.meta.runs.filter((r) => r.kind !== 'live_session');
  const lab = runs.filter((r) => r.kind === 'lab_collection');
  const kindSel = h('select', { 'aria-label': 'Report type' }, h('option', { value: 'run' }, 'Single run'), h('option', { value: 'comparison' }, 'Baseline vs profiles'));
  const runSel = h('select', { 'aria-label': 'Run' }, runs.map((r) => h('option', { value: r.run_id, selected: r.run_id === state.runId }, r.label)));
  const refSel = h('select', { 'aria-label': 'Reference run', hidden: true }, lab.map((r) => h('option', { value: r.run_id, selected: r.run_id === state.meta.primary_run }, r.label)));
  const fmts = ['html', 'pdf', 'csv', 'json']; const picked = new Set(fmts);
  const noteKey = () => (kindSel.value === 'run' ? `interpretation:${runSel.value}` : `interpretation:compare:${refSel.value}`);
  const text = h('textarea', { rows: 7, placeholder: 'Written by the project authors. What do these results mean, and what do they not show? Leave empty and the report will say that no interpretation has been entered.', 'aria-label': 'Interpretation' });
  const author = h('input', { type: 'text', placeholder: 'Author name(s)', value: state.settings.author_name || '', style: 'width:260px', 'aria-label': 'Author' });
  const saved = h('span', { class: 'muted' });
  const loadNote = async () => { try { const n = await api('/notes/' + noteKey()); text.value = n.text || ''; if (n.author) author.value = n.author; saved.textContent = n.updated_utc ? `Saved ${fmt.date(n.updated_utc)}` : 'Nothing entered yet'; } catch (e) { saved.textContent = e.message; } };
  kindSel.addEventListener('change', () => { runSel.hidden = kindSel.value !== 'run'; refSel.hidden = kindSel.value === 'run'; loadNote(); });
  runSel.addEventListener('change', loadNote); refSel.addEventListener('change', loadNote);
  const saveNote = async () => { try { const n = await api('/notes/' + noteKey(), { method: 'PUT', body: { text: text.value, author: author.value } }); saved.textContent = `Saved ${fmt.date(n.updated_utc)}`; toast('Interpretation saved', 'It will appear in reports generated from now on.', 'ok'); } catch (e) { toast('Save failed', e.message, 'err'); } };
  const generate = async (btn) => {
    if (!picked.size) { toast('Choose a format', 'Select at least one output format.', 'err'); return; }
    btn.disabled = true;
    try {
      const body = kindSel.value === 'run' ? { run_id: runSel.value, formats: [...picked] } : { kind: 'comparison', reference_run_id: refSel.value, formats: [...picked] };
      const r = await api('/reports/generate', { method: 'POST', body });
      toast('Reports generated', `${r.reports.length} file(s)` + (r.reports[0].interpretation_entered ? '' : ' · interpretation section is empty'), 'ok', 6000); rerender();
    } catch (e) { toast('Generation failed', e.message, 'err'); btn.disabled = false; }
  };
  const gen = table([
    { key: 'label', label: 'Dataset' }, { key: 'kind', label: 'Format', render: (r) => h('span', { class: 'badge plain' }, r.kind.replace('report_', '').toUpperCase()) },
    { key: 'name', label: 'File', value: (r) => r.rel_path, render: (r) => h('span', { class: 'mono' }, r.rel_path.split('/').pop()) }, { key: 'data_provenance', label: 'Data', render: (r) => provBadge(r.data_provenance) },
    { key: 'registered_utc', label: 'Generated (UTC)', render: (r) => fmt.date(r.registered_utc) }, { key: 'size', label: 'Size', right: true, render: (r) => fmt.bytes(r.size) }, { key: 'sha256', label: 'SHA-256', render: (r) => h('span', { class: 'mono', 'data-tip': r.sha256 }, fmt.sha(r.sha256)) },
    { key: 'a', label: '', sortable: false, render: (r) => h('span', { class: 'row', style: 'gap:6px' }, ['report_html', 'report_pdf'].includes(r.kind) ? h('a', { class: 'btn sm', href: '/api/v1/download' + qs({ path: r.rel_path, inline: 1 }), target: '_blank', rel: 'noopener' }, icon('ext'), 'Open') : null, dl(r.rel_path, 'Download', true)) }],
    d.generated, { sort: null, dense: true, emptyTitle: 'No reports generated yet', emptyText: 'Choose a dataset and formats above, then Generate.' });
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Reports'), h('p', null, 'Reports are generated from the database on demand, in HTML, PDF, CSV and JSON. Each one states whether its data is measured or emulated and lists what was excluded.'))),
    h('div', { class: 'grid g-main mb' },
      card('Generate a report', h('div', null,
        h('div', { class: 'row mb' }, h('label', { class: 'field' }, h('span', null, 'Type'), kindSel), h('label', { class: 'field' }, h('span', null, 'Dataset'), runSel, refSel),
          h('div', { class: 'field' }, h('span', null, 'Formats'), h('div', { class: 'row', style: 'min-height:30px' }, fmts.map((f) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: true, onchange: (e) => { if (e.target.checked) picked.add(f); else picked.delete(f); } }), f.toUpperCase())))),
          h('button', { class: 'btn primary', style: 'align-self:flex-end', onclick: (e) => generate(e.currentTarget) }, icon('reports'), 'Generate')),
        h('h4', { style: 'margin:18px 0 8px' }, 'Interpretation (written by the authors)'),
        h('p', { class: 'def' }, 'The platform reports facts. What they mean is yours to write: the UGFYP framework requires that interpretation is the students’ own. This text is inserted verbatim into the report’s Interpretation section.'),
        text, h('div', { class: 'row mt-2' }, author, h('button', { class: 'btn', onclick: saveNote }, 'Save interpretation'), saved)), { sub: 'from stored results' }),
      card('Report contents', h('ol', { class: 'plain' }, d.sections.map((s) => h('li', null, s))), { sub: 'every run report' })),
    h('div', { class: 'mb' }, card('Generated reports', gen, { flush: true, sub: `${d.generated.length} files` })),
    card('Earlier project documents', h('div', null, h('div', { style: 'padding:12px 16px 0' }, banner('warn', 'Superseded.', d.legacy_warning)),
      table([{ key: 'name', label: 'File' }, { key: 'size', label: 'Size', right: true, render: (r) => fmt.bytes(r.size) }, { key: 'a', label: '', sortable: false, render: (r) => dl(r.rel_path, 'Download', true) }], d.legacy, { dense: true, sort: null })),
      { flush: true, sub: 'reports/ · produced 2026-10-26, before the audit' }));
  await loadNote();
}

// ---------------- Evidence ----------------
export async function evidence(root, { rerender }) {
  const d = await api('/evidence');
  const act = async (btn, fn, okTitle) => { btn.disabled = true; try { const r = await fn(); okTitle(r); } catch (e) { toast('Failed', e.message, 'err'); } btn.disabled = false; };
  const build = (r, btn) => act(btn, () => api('/evidence/build', { method: 'POST', body: { run_id: r.run_id } }), (x) => { toast(x.created ? 'Evidence package built' : 'Package already current', x.zip, 'ok'); rerender(); });
  const verifyPkg = (r, btn, reproduce) => act(btn, () => api('/evidence/verify', { method: 'POST', body: { package: r.package.rel_path.replace('.zip', ''), reproduce } }), (x) => {
    const integrity = reproduce ? x.integrity : x;
    openDrawer(reproduce ? 'Reproduction result' : 'Integrity check', h('div', null,
      banner(integrity.ok ? 'ok' : 'err', integrity.ok ? 'All checksums match.' : 'Checksum failures.', `${integrity.checked} file(s) re-hashed with SHA-256; ${integrity.failed.length} failed.`, integrity.ok ? 'check' : 'warn'),
      reproduce ? banner(x.reproduced ? 'ok' : 'err', x.reproduced ? 'Analysis reproduced.' : 'Analysis did NOT reproduce.', `The packaged events were re-scored with the packaged rule files and compared with the packaged outcomes: ${x.outcomes_compared} outcome(s) compared, ${x.differences.length} difference(s). Packaged analysis code ${x.packaged_analysis_version}; current ${x.current_analysis_version}.`, x.reproduced ? 'check' : 'warn') : null,
      integrity.failed.length ? pre(integrity.failed) : null, reproduce && x.differences.length ? pre(x.differences.slice(0, 50)) : null));
  });
  const verifyAll = (btn) => act(btn, () => api('/evidence/verify', { method: 'POST', body: {} }), (x) => { if (x.failed.length) openDrawer('Checksum failures', pre(x.failed)); toast(x.failed.length ? 'Checksum failures' : 'All registered files verified', `${x.verified} verified, ${x.failed.length} failed`, x.failed.length ? 'err' : 'ok', 7000); });
  const inspect = (r) => openDrawer(`Evidence · ${r.label}`, h('div', null,
    kv([['Run', h('span', { class: 'mono' }, r.run_id)], ['Data', provBadge(r.data_provenance)], ['Dataset SHA-256', h('span', { class: 'mono' }, r.dataset_sha256 || '—')], ['Analysis', h('span', { class: 'mono' }, r.analysis_id || 'not analysed')],
      ['Package', r.package ? h('span', null, h('span', { class: 'mono' }, r.package.rel_path), ' ', dl(r.package.rel_path, 'Download zip', true)) : 'not built for the current analysis']]),
    h('h4', null, `Package contents (${r.package_contents.length})`),
    r.package_contents.length ? table([{ key: 'path', label: 'File', render: (f) => h('span', { class: 'mono' }, f.path) }, { key: 'size', label: 'Size', right: true, render: (f) => fmt.bytes(f.size) }, { key: 'sha256', label: 'SHA-256', render: (f) => h('span', { class: 'mono', 'data-tip': f.sha256 }, fmt.sha(f.sha256)) },
      { key: 'a', label: '', sortable: false, render: (f) => dl(`${r.package.rel_path.replace('.zip', '')}/${f.path}`, 'Get', true) }], r.package_contents, { dense: true, sort: null }) : h('p', { class: 'muted' }, 'Build the package to list its contents.'),
    h('h4', null, `Source files registered for this run (${r.files.length})`),
    table([{ key: 'rel_path', label: 'File', render: (f) => h('span', { class: 'mono' }, f.rel_path) }, { key: 'kind', label: 'Kind', render: (f) => fmt.words(f.kind) }, { key: 'provenance', label: 'Provenance', render: (f) => provBadge(f.provenance) }, { key: 'size', label: 'Size', right: true, render: (f) => fmt.bytes(f.size) },
      { key: 'sha256', label: 'SHA-256', render: (f) => h('span', { class: 'mono', 'data-tip': f.sha256 }, fmt.sha(f.sha256)) }, { key: 'a', label: '', sortable: false, render: (f) => dl(f.rel_path, 'Get', true) }], r.files, { dense: true, sort: null })));
  root.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Evidence repository'), h('p', null, 'One reproducible package per run and analysis: configuration, environment manifest, sensor state, raw telemetry, normalised events, the rule files used, detections, outcomes, statistics, logs and SHA-256 checksums.')),
      h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: (e) => verifyAll(e.currentTarget) }, icon('check'), 'Verify all checksums'))),
    banner('info', 'Reproducibility.', 'A package can be checked without this application or its database: "Verify" re-hashes every file; "Reproduce" re-scores the packaged events with the packaged rules and compares the result with the packaged outcomes. Raw lab files are never modified.'),
    card('Runs', table([
      { key: 'label', label: 'Run', render: (r) => h('div', null, h('b', null, r.label), h('div', { class: 'muted mono' }, r.run_id)) }, { key: 'data_provenance', label: 'Data', render: (r) => provBadge(r.data_provenance) },
      { key: 'files', label: 'Source files', right: true, value: (r) => r.files.length, render: (r) => r.files.length }, { key: 'dataset_sha256', label: 'Dataset SHA-256', render: (r) => h('span', { class: 'mono', 'data-tip': r.dataset_sha256 }, fmt.sha(r.dataset_sha256)) },
      { key: 'analysis_id', label: 'Analysis', render: (r) => h('span', { class: 'mono' }, r.analysis_id || '—') },
      { key: 'pkg', label: 'Package', sortable: false, render: (r) => (r.package ? h('span', { class: 'badge good' }, `current · ${fmt.bytes(r.package.size)}`) : h('span', { class: 'badge warning' }, 'not built')) },
      { key: 'a', label: 'Actions', sortable: false, render: (r) => h('span', { class: 'row', style: 'gap:6px' },
        r.package ? [dl(r.package.rel_path, 'Download', true), h('button', { class: 'btn sm', onclick: (e) => verifyPkg(r, e.currentTarget, false) }, 'Verify'), h('button', { class: 'btn sm', onclick: (e) => verifyPkg(r, e.currentTarget, true) }, 'Reproduce')]
          : h('button', { class: 'btn sm primary', disabled: !r.analysis_id, onclick: (e) => build(r, e.currentTarget) }, 'Build package')) }],
      d.runs, { sort: null, onRow: inspect }), { flush: true, sub: `${d.runs.length} runs · select a row to inspect its files`, foot: 'Required contents: ' + d.required_contents.join(', ') }));
}
