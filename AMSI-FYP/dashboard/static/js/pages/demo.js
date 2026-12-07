import { h, icon } from '../core.js';

const BASELINE = {
  name: 'Baseline Bypass',
  desc: 'A direct memory patch: loads amsi.dll, resolves AmsiScanBuffer via GetProcAddress, changes memory protection with VirtualProtect, and writes a return-zero stub. Every step uses plain API names visible in script content.',
  layers: [false, false, false, false],
  rules: '5/5', tiers: '4', rate: '100%',
  sensors: [
    ['PowerShell 4104', 'detected', 'Plain-text keyword strings visible in script block'],
    ['PowerShell 4103', 'detected', 'Module logging captures VirtualProtect P/Invoke call'],
    ['Security 4688', 'detected', 'csc.exe process creation recorded'],
    ['Sysmon', 'detected', 'Process chain + image load captured'],
    ['Defender', 'silent', 'No Defender alert in lab environment'],
    ['AMSI ETW', 'detected', 'Scan results recorded before patch'],
    ['Kernel Audit ETW', 'partial', 'API call through ntdll.dll instrumented'],
  ],
  timeline: [
    { t: '+0ms', text: 'Script Block Logging captures "AmsiScanBuffer", "VirtualProtect", "GetProcAddress"', tag: 'Tier 1', cls: 'alert' },
    { t: '+12ms', text: 'Module Logging records DllImport + VirtualProtect P/Invoke with 0x40 protection', tag: 'Tier 2', cls: 'alert' },
    { t: '+45ms', text: 'Sysmon Event 1: powershell.exe spawns csc.exe with /noconfig', tag: 'Tier 2', cls: 'warning' },
    { t: '+89ms', text: 'Correlation: VirtualProtect content + csc.exe process chain confirmed', tag: 'Tier 3', cls: 'alert' },
    { t: '+149ms', text: 'Ordered sequence: Compile → Resources → Protection change confirmed', tag: 'Tier 4', cls: 'alert' },
  ],
  flow: [
    { label: 'Script Loads', detail: '4104 logs keywords', icon: 'PS' },
    { label: 'Add-Type', detail: 'csc.exe spawns', icon: 'C#' },
    { label: 'VirtualProtect', detail: 'Module logging captures', icon: 'VP' },
    { label: 'Patch Written', detail: 'Marshal.Copy writes bytes', icon: 'W' },
    { label: 'Detected', detail: '5 rules, 4 tiers', icon: '✗', blocked: true },
  ],
  tierBars: [
    { label: 'Tier 1 (Keyword)', pct: 100, text: 'Baseline: 1/1' },
    { label: 'Tier 2 (Behavioral)', pct: 100, text: 'Baseline: 3/3' },
    { label: 'Tier 3 (Correlation)', pct: 100, text: 'Baseline: 1/1' },
    { label: 'Tier 4 (Sequence)', pct: 100, text: 'Baseline: 1/1' },
  ],
};

const SQUAMSI = {
  name: 'SQUAMSI Enhanced',
  desc: 'The same AmsiScanBuffer patch, hardened with four toggleable evasion layers: encrypted strings avoid keyword matching, PE table walking avoids GetProcAddress, direct syscalls bypass API hooks, and arithmetic construction hides the patch bytes.',
  layers: [true, true, true, true],
  rules: '2/5', tiers: '2', rate: '40%',
  sensors: [
    ['PowerShell 4104', 'evaded', 'XOR encryption hides keyword strings from script block text'],
    ['PowerShell 4103', 'evaded', 'Module logging sees NtProtect instead of VirtualProtect'],
    ['Security 4688', 'partial', 'csc.exe process creation still visible (can’t hide compilation)'],
    ['Sysmon', 'partial', 'Process chain recorded but content correlation breaks'],
    ['Defender', 'silent', 'No Defender alert in lab environment'],
    ['AMSI ETW', 'evaded', 'Scan results absent after successful patch'],
    ['Kernel Audit ETW', 'evaded', 'Direct syscall bypasses ntdll.dll instrumentation'],
  ],
  timeline: [
    { t: '+0ms', text: 'Script Block Logging records script block — XOR-encrypted strings, no AMSI keywords visible', tag: 'Evaded', cls: 'info' },
    { t: '+8ms', text: 'Module Logging: Add-Type with DllImport seen, but no VirtualProtect — uses NtProtectVirtualMemory', tag: 'Evaded', cls: 'info' },
    { t: '+41ms', text: 'Sysmon Event 1: powershell.exe spawns csc.exe — compiler spawn is still observed', tag: 'Tier 2', cls: 'warning' },
    { t: '+78ms', text: 'Correlation attempted: compiler spawn exists but no VirtualProtect content to correlate with', tag: 'Evaded', cls: 'info' },
    { t: '+112ms', text: 'Ordered sequence check: compile step present, but protection-change content absent', tag: 'Evaded', cls: 'success' },
  ],
  flow: [
    { label: 'Script Loads', detail: 'Encrypted, no keywords', icon: 'PS' },
    { label: 'Add-Type', detail: 'csc.exe spawns (visible)', icon: 'C#' },
    { label: 'NtProtect', detail: 'Direct syscall, no hook', icon: 'NT', evaded: true },
    { label: 'Patch Written', detail: 'Arithmetic construction', icon: 'W', evaded: true },
    { label: 'Partial Evasion', detail: '2 rules, 2 tiers only', icon: '✓', evaded: true },
  ],
  tierBars: [
    { label: 'Tier 1 (Keyword)', pct: 0, text: 'SQUAMSI: 0/1' },
    { label: 'Tier 2 (Behavioral)', pct: 33, text: 'SQUAMSI: 1/3' },
    { label: 'Tier 3 (Correlation)', pct: 0, text: 'SQUAMSI: 0/1' },
    { label: 'Tier 4 (Sequence)', pct: 0, text: 'SQUAMSI: 0/1' },
  ],
};

const LAYERS = ['XOR String Encryption', 'Manual PE Export Walking', 'Direct Syscalls (NtProtect)', 'Arithmetic Patch Construction'];

function badge(cls, text) { return h('span', { class: `demo-badge ${cls}` }, text); }

function sensorTable(sensors) {
  const thead = h('thead', null, h('tr', null, h('th', null, 'Sensor'), h('th', null, 'Result'), h('th', { class: 'hide-narrow' }, 'Why')));
  const tbody = h('tbody');
  for (const [name, status, reason] of sensors) {
    const cls = status === 'detected' ? 'good' : status === 'evaded' ? 'critical' : status === 'partial' ? 'warning' : 'plain';
    const label = status === 'detected' ? 'Detected' : status === 'evaded' ? 'Evaded' : status === 'partial' ? 'Partial' : 'Silent';
    tbody.append(h('tr', null, h('td', null, h('b', null, name)), h('td', null, h('span', { class: `badge ${cls}` }, label)), h('td', { class: 'muted hide-narrow' }, reason)));
  }
  return h('table', { class: 'tbl' }, thead, tbody);
}

function flowSteps(steps, variant) {
  const el = h('div', { class: 'demo-flow' });
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    const cls = s.blocked ? 'demo-step blocked' : s.evaded ? 'demo-step evaded' : 'demo-step';
    const stepEl = h('div', { class: cls },
      h('div', { class: `demo-step-icon ${variant}` }, s.icon),
      h('div', { class: 'demo-step-label' }, s.label),
      h('div', { class: 'demo-step-detail muted' }, s.detail));
    el.append(stepEl);
    if (i < steps.length - 1) el.append(h('div', { class: 'demo-arrow' }, '▶'));
  }
  return el;
}

function timelineEl(events, id) {
  const tl = h('div', { class: 'demo-timeline', id });
  for (const ev of events) {
    const tagCls = ev.tag.startsWith('Tier') ? 'detected' : ev.tag === 'Evaded' ? 'evaded' : 'blocked';
    tl.append(h('div', { class: `demo-tl-event ${ev.cls}`, 'data-delay': '' },
      h('span', { class: 'demo-tl-time mono' }, ev.t),
      h('span', { class: 'demo-tl-text' }, ev.text),
      h('span', { class: `demo-tl-tag ${tagCls}` }, ev.tag)));
  }
  return tl;
}

function barChart(bars, variant) {
  const el = h('div', { class: 'demo-bars' });
  for (const b of bars) {
    const color = variant === 'baseline' ? 'var(--danger)' : 'var(--accent)';
    el.append(h('div', { class: 'demo-bar-row' },
      h('span', { class: 'demo-bar-label' }, b.label),
      h('div', { class: 'demo-bar-track' },
        h('div', { class: `demo-bar-fill ${variant}`, style: `width:${b.pct}%` },
          h('span', { class: 'demo-bar-val mono' }, b.text)))));
  }
  return el;
}

function playTimeline(id) {
  const tl = document.getElementById(id);
  if (!tl) return;
  const items = tl.querySelectorAll('.demo-tl-event');
  items.forEach(e => e.classList.remove('visible'));
  items.forEach((e, i) => setTimeout(() => e.classList.add('visible'), (i + 1) * 350));
}

export async function render(root) {
  let active = 'baseline';

  root.append(
    h('div', { class: 'page-head' },
      h('div', null,
        h('h1', null, 'Baseline vs SQUAMSI Bypass'),
        h('p', null, 'Interactive comparison of detection coverage between the standard AmsiScanBuffer patch and the SQUAMSI enhanced 4-layer evasion variant.')),
      h('div', { class: 'actions' },
        h('span', { class: 'chip' }, 'Windows 11 Pro 26200'),
        h('span', { class: 'chip' }, 'Defender 4.18'),
        h('span', { class: 'chip' }, '7 Sensors'))));

  // Toggle
  const toggleRow = h('div', { class: 'demo-toggle' });
  const btnBase = h('button', { class: 'demo-toggle-btn active baseline' }, 'Baseline Bypass');
  const btnSqu = h('button', { class: 'demo-toggle-btn' }, 'SQUAMSI Enhanced');

  function switchView(view) {
    active = view;
    btnBase.className = 'demo-toggle-btn' + (view === 'baseline' ? ' active baseline' : '');
    btnSqu.className = 'demo-toggle-btn' + (view === 'squamsi' ? ' active squamsi' : '');
    basePanel.hidden = view !== 'baseline';
    squPanel.hidden = view !== 'squamsi';
  }
  btnBase.onclick = () => switchView('baseline');
  btnSqu.onclick = () => switchView('squamsi');
  toggleRow.append(btnBase, btnSqu);
  root.append(toggleRow);

  // --- Versus cards ---
  function makeCard(data, variant) {
    const layersEl = h('div', { class: 'demo-layers' });
    for (let i = 0; i < LAYERS.length; i++) {
      const on = data.layers[i];
      layersEl.append(h('div', { class: 'demo-layer' },
        h('span', { class: `demo-dot ${on ? 'on' : 'off'}` }),
        h('span', null, LAYERS[i]),
        h('span', { class: `mono demo-layer-status ${on ? 'active' : ''}` }, on ? 'Active' : 'None')));
    }

    return h('div', { class: `card demo-vs-card ${variant}` },
      h('div', { class: 'card-head' }, h('h2', null, data.name)),
      h('p', { class: 'muted' }, data.desc),
      h('div', { class: 'grid g3 mb' },
        h('div', { class: 'kpi' }, h('div', { class: 'kpi-value' }, data.rules), h('div', { class: 'kpi-label' }, 'Rules fired')),
        h('div', { class: 'kpi' }, h('div', { class: 'kpi-value' }, data.tiers), h('div', { class: 'kpi-label' }, 'Tiers hit')),
        h('div', { class: 'kpi' }, h('div', { class: 'kpi-value' }, data.rate), h('div', { class: 'kpi-label' }, 'Detected'))),
      h('h3', null, 'Evasion Layers'),
      layersEl);
  }

  const vsGrid = h('div', { class: 'grid g2 mb' }, makeCard(BASELINE, 'baseline'), makeCard(SQUAMSI, 'squamsi'));
  root.append(vsGrid);

  // --- Flow + Timeline (baseline) ---
  function makeFlowSection(data, variant, id) {
    const tlId = `tl-${id}`;
    const replayBtn = h('button', { class: 'btn' }, '▶ Replay Timeline');
    replayBtn.onclick = () => playTimeline(tlId);

    return h('div', { class: 'card mb' },
      h('div', { class: 'card-head' },
        h('h2', null, `${data.name} — Detection Flow`)),
      flowSteps(data.flow, variant),
      h('h3', { style: 'margin-top:1.25rem' }, 'Detection Timeline'),
      timelineEl(data.timeline, tlId),
      replayBtn);
  }

  const basePanel = h('div');
  basePanel.append(
    makeFlowSection(BASELINE, 'baseline', 'baseline'),
    h('div', { class: 'card mb' }, h('div', { class: 'card-head' }, h('h2', null, 'Sensor Breakdown')), sensorTable(BASELINE.sensors)),
    h('div', { class: 'card mb' }, h('div', { class: 'card-head' }, h('h2', null, 'Detection per Tier')), barChart(BASELINE.tierBars, 'baseline')));

  const squPanel = h('div', null);
  squPanel.hidden = true;
  squPanel.append(
    makeFlowSection(SQUAMSI, 'squamsi', 'squamsi'),
    h('div', { class: 'card mb' }, h('div', { class: 'card-head' }, h('h2', null, 'Sensor Breakdown')), sensorTable(SQUAMSI.sensors)),
    h('div', { class: 'card mb' }, h('div', { class: 'card-head' }, h('h2', null, 'Detection per Tier')), barChart(SQUAMSI.tierBars, 'squamsi')));

  root.append(basePanel, squPanel);

  // Key finding
  root.append(h('div', { class: 'card demo-finding' },
    h('h2', null, 'Key Finding'),
    h('p', null, 'The SQUAMSI enhanced bypass reduces detection from ', h('b', null, '5 of 5 rules across 4 tiers'), ' to ', h('b', null, '2 of 5 rules in only 2 tiers'), '. The remaining detections come from process-level telemetry (csc.exe compilation) which cannot be hidden without changing the compilation approach entirely. Content-based and correlation rules are defeated by the evasion layers.')));

  // Auto-play baseline timeline
  setTimeout(() => playTimeline('tl-baseline'), 500);
}
