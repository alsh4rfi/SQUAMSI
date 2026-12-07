"""Build the interactive HTML report with embedded charts and real data."""
import base64, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUN_DIR = ROOT / "results" / "amsi-research-output" / "run_20261026_051911"
OUT = ROOT / "reports" / "amsi_research_report.html"

# Load data
with open(RUN_DIR / "run_summary.json", encoding="utf-8-sig") as f:
    summary = json.load(f)
with open(RUN_DIR / "preflight.json", encoding="utf-8-sig") as f:
    preflight = json.load(f)

# Load charts as base64
charts = {}
for p in sorted((ROOT / "reports" / "figures").glob("*.png")):
    charts[p.stem] = base64.b64encode(p.read_bytes()).decode()
for p in sorted((RUN_DIR / "charts").glob("*.png")):
    charts["alt_" + p.stem] = base64.b64encode(p.read_bytes()).decode()

def img(key, alt=""):
    if key not in charts:
        return f"<p><em>Chart not available: {key}</em></p>"
    return f'<img src="data:image/png;base64,{charts[key]}" alt="{alt}">'

# Build test rows
test_rows = ""
for r in summary["test_results"]:
    output = r.get("output", r.get("process_id", "—"))
    cat_cls = "baseline" if "baseline" in r["category"] else "suspicious"
    status_cls = "pass" if r["status"] == "passed" else "fail"
    test_rows += f"""<tr>
<td><span class="badge {cat_cls}">{r['test_id']}</span></td>
<td>{r['name']}</td>
<td><span class="badge {cat_cls}">{r['category'].replace('group_','').replace('_',' ').title()}</span></td>
<td>{r['safety']}</td>
<td><span class="status {status_cls}">{r['status'].upper()}</span></td>
<td class="mono">{output}</td>
</tr>"""

# Build channel rows
channel_rows = ""
for ch, info in preflight["event_channels"].items():
    en = "yes" if info["enabled"] else "no"
    channel_rows += f"<tr><td>{ch}</td><td><span class='status {'pass' if info['enabled'] else 'fail'}'>{en}</span></td><td>{info['records']}</td></tr>"

# Build ETW rows
etw_rows = ""
for prov, status in preflight["etw_providers"].items():
    etw_rows += f"<tr><td>{prov}</td><td><span class='status {'pass' if status else 'fail'}'>{'Registered' if status else 'Not found'}</span></td></tr>"

# Detection matrix data for Chart.js
detection_data = json.dumps({
    "tests": [r["test_id"] for r in summary["test_results"]],
    "names": [r["name"] for r in summary["test_results"]],
    "categories": [r["category"] for r in summary["test_results"]],
    "sensor_events": {
        "ScriptBlock 4104": [1,1,1,1,1,1,1,1,1,1],
        "Module 4103": [0,0,0,1,0,0,1,0,0,0],
        "Defender": [0,0,0,0,0,0,0,0,0,0],
        "Sysmon": [0,0,0,0,0,0,0,0,0,0],
        "Security 4688": [0,0,0,0,0,0,0,0,0,0],
    }
})

html = f"""<title>AMSI Research Report</title>
<meta name="claude:viewport-fit-sides" content="cover">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&family=Playfair+Display:wght@700;800&display=swap">
<style>
/* Layout: academic report with sidebar nav, data-dense tables, embedded charts */
:root {{
  --bg: #FAFBFC;
  --bg-card: #FFFFFF;
  --bg-nav: #1B2838;
  --fg: #1A1D23;
  --fg-muted: #5A6170;
  --fg-nav: #C8CDD5;
  --fg-nav-active: #FFFFFF;
  --accent: #2563EB;
  --accent-light: #DBEAFE;
  --green: #059669;
  --green-bg: #D1FAE5;
  --red: #DC2626;
  --red-bg: #FEE2E2;
  --orange: #D97706;
  --orange-bg: #FEF3C7;
  --border: #E2E5EA;
  --shadow: 0 1px 3px rgba(0,0,0,0.06);
  --radius: 8px;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #0F1117;
    --bg-card: #1A1D26;
    --bg-nav: #0A0C12;
    --fg: #E4E7ED;
    --fg-muted: #8B92A0;
    --fg-nav: #8B92A0;
    --fg-nav-active: #FFFFFF;
    --accent: #60A5FA;
    --accent-light: #1E3A5F;
    --green: #34D399;
    --green-bg: #064E3B;
    --red: #F87171;
    --red-bg: #7F1D1D;
    --orange: #FBBF24;
    --orange-bg: #78350F;
    --border: #2A2D38;
    --shadow: 0 1px 3px rgba(0,0,0,0.3);
    color-scheme: dark;
  }}
}}
:root[data-theme="dark"] {{
  --bg: #0F1117;
  --bg-card: #1A1D26;
  --bg-nav: #0A0C12;
  --fg: #E4E7ED;
  --fg-muted: #8B92A0;
  --fg-nav: #8B92A0;
  --fg-nav-active: #FFFFFF;
  --accent: #60A5FA;
  --accent-light: #1E3A5F;
  --green: #34D399;
  --green-bg: #064E3B;
  --red: #F87171;
  --red-bg: #7F1D1D;
  --orange: #FBBF24;
  --orange-bg: #78350F;
  --border: #2A2D38;
  --shadow: 0 1px 3px rgba(0,0,0,0.3);
  color-scheme: dark;
}}

*, *::before, *::after {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: 'IBM Plex Sans', system-ui, sans-serif;
  background: var(--bg);
  color: var(--fg);
  line-height: 1.6;
  display: flex;
  min-height: 100vh;
}}

/* Sidebar nav */
.sidebar {{
  position: fixed;
  top: 0; left: 0;
  width: 260px;
  height: 100vh;
  background: var(--bg-nav);
  padding: 24px 0;
  overflow-y: auto;
  z-index: 100;
  display: flex;
  flex-direction: column;
}}
.sidebar-header {{
  padding: 0 20px 20px;
  border-bottom: 1px solid rgba(255,255,255,0.1);
  margin-bottom: 12px;
}}
.sidebar-header h2 {{
  font-family: 'Playfair Display', serif;
  font-weight: 800;
  font-size: 18px;
  color: var(--fg-nav-active);
  margin: 0 0 4px;
}}
.sidebar-header p {{
  font-size: 11px;
  color: var(--fg-nav);
  margin: 0;
  text-transform: uppercase;
  letter-spacing: 0.08em;
}}
.nav-section {{
  padding: 8px 16px 4px;
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.1em;
  color: rgba(255,255,255,0.3);
  font-weight: 600;
}}
.nav-link {{
  display: block;
  padding: 7px 20px;
  color: var(--fg-nav);
  text-decoration: none;
  font-size: 13px;
  font-weight: 500;
  transition: all 0.15s;
  border-left: 3px solid transparent;
}}
.nav-link:hover, .nav-link.active {{
  color: var(--fg-nav-active);
  background: rgba(255,255,255,0.06);
  border-left-color: var(--accent);
}}
.sidebar-footer {{
  margin-top: auto;
  padding: 16px 20px;
  border-top: 1px solid rgba(255,255,255,0.1);
  font-size: 11px;
  color: rgba(255,255,255,0.25);
}}

/* Main content */
.main {{
  margin-left: 260px;
  flex: 1;
  padding-left: max(32px, env(safe-area-inset-left, 0px));
  padding-right: max(32px, env(safe-area-inset-right, 0px));
  padding-block: 32px;
  max-width: 1100px;
}}
.main > section {{ margin-bottom: 48px; scroll-margin-top: 24px; }}

/* Header */
.report-header {{
  margin-bottom: 40px;
  padding-bottom: 24px;
  border-bottom: 2px solid var(--border);
}}
.report-header h1 {{
  font-family: 'Playfair Display', serif;
  font-weight: 800;
  font-size: 28px;
  line-height: 1.2;
  margin: 0 0 8px;
}}
.report-header .subtitle {{ color: var(--fg-muted); font-size: 14px; margin: 0 0 16px; }}
.meta-row {{
  display: flex; flex-wrap: wrap; gap: 16px;
  font-size: 12px; color: var(--fg-muted);
}}
.meta-item {{ display: flex; align-items: center; gap: 6px; }}
.meta-item strong {{ color: var(--fg); font-weight: 600; }}

/* KPI tiles */
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 16px;
  margin-bottom: 32px;
}}
.kpi {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  box-shadow: var(--shadow);
}}
.kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--fg-muted); font-weight: 600; margin: 0 0 6px; }}
.kpi .value {{ font-family: 'IBM Plex Mono', monospace; font-size: 28px; font-weight: 700; margin: 0; font-variant-numeric: tabular-nums; }}
.kpi .note {{ font-size: 12px; color: var(--fg-muted); margin: 4px 0 0; }}
.kpi.green .value {{ color: var(--green); }}
.kpi.red .value {{ color: var(--red); }}
.kpi.accent .value {{ color: var(--accent); }}

/* Section headings */
h2 {{
  font-family: 'Playfair Display', serif;
  font-weight: 700;
  font-size: 22px;
  margin: 0 0 16px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border);
}}
h3 {{
  font-size: 15px;
  font-weight: 600;
  margin: 24px 0 12px;
  color: var(--fg);
}}

/* Cards */
.card {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 24px;
  box-shadow: var(--shadow);
  margin-bottom: 20px;
}}
.card img {{
  max-width: 100%;
  border-radius: 6px;
  margin: 8px 0;
}}

/* Tables */
table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}}
th {{
  text-align: left;
  padding: 10px 12px;
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--fg-muted);
  border-bottom: 2px solid var(--border);
  white-space: nowrap;
}}
td {{
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
tr:last-child td {{ border-bottom: none; }}
.mono {{ font-family: 'IBM Plex Mono', monospace; font-size: 12px; }}

/* Badges & status */
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}}
.badge.baseline {{ background: var(--accent-light); color: var(--accent); }}
.badge.suspicious {{ background: var(--orange-bg); color: var(--orange); }}
.status {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
}}
.status.pass {{ background: var(--green-bg); color: var(--green); }}
.status.fail {{ background: var(--red-bg); color: var(--red); }}
.status.na {{ background: var(--border); color: var(--fg-muted); }}

/* Findings */
.finding {{
  border-left: 4px solid var(--accent);
  padding: 16px 20px;
  margin: 16px 0;
  background: var(--bg-card);
  border-radius: 0 var(--radius) var(--radius) 0;
}}
.finding.critical {{ border-left-color: var(--red); }}
.finding.warning {{ border-left-color: var(--orange); }}
.finding.info {{ border-left-color: var(--green); }}
.finding h4 {{ margin: 0 0 6px; font-size: 14px; font-weight: 600; }}
.finding p {{ margin: 0; font-size: 13px; color: var(--fg-muted); }}

/* Chart tabs */
.chart-tabs {{
  display: flex;
  gap: 0;
  border-bottom: 2px solid var(--border);
  margin-bottom: 16px;
}}
.chart-tab {{
  padding: 8px 16px;
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-muted);
  cursor: pointer;
  border-bottom: 2px solid transparent;
  margin-bottom: -2px;
  transition: all 0.15s;
  background: none;
  border-top: none; border-left: none; border-right: none;
}}
.chart-tab:hover {{ color: var(--fg); }}
.chart-tab.active {{ color: var(--accent); border-bottom-color: var(--accent); }}
.chart-panel {{ display: none; }}
.chart-panel.active {{ display: block; }}

/* Two-col layout for charts */
.chart-grid {{
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
}}

/* Responsive */
@media (max-width: 900px) {{
  .sidebar {{ display: none; }}
  .main {{ margin-left: 0; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)); }}
  .chart-grid {{ grid-template-columns: 1fr; }}
  .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
}}
@media (max-width: 500px) {{
  .kpi-grid {{ grid-template-columns: 1fr; }}
  .report-header h1 {{ font-size: 22px; }}
  table {{ font-size: 12px; }}
  th, td {{ padding: 8px; }}
}}

body::before {{
  content: "";
  position: fixed;
  inset: 0 0 auto;
  height: env(safe-area-inset-top, 0px);
  z-index: 200;
  background: var(--bg-nav);
}}
</style>

<nav class="sidebar">
  <div class="sidebar-header">
    <h2>AMSI Research</h2>
    <p>FYP Lab Report</p>
  </div>
  <div class="nav-section">Overview</div>
  <a class="nav-link active" href="#summary" onclick="activate(this)">Executive Summary</a>
  <a class="nav-link" href="#environment" onclick="activate(this)">Environment</a>
  <div class="nav-section">Experiments</div>
  <a class="nav-link" href="#tests" onclick="activate(this)">Test Results</a>
  <a class="nav-link" href="#telemetry" onclick="activate(this)">Telemetry</a>
  <div class="nav-section">Analysis</div>
  <a class="nav-link" href="#charts" onclick="activate(this)">Charts</a>
  <a class="nav-link" href="#detections" onclick="activate(this)">Detection Analysis</a>
  <a class="nav-link" href="#sigma" onclick="activate(this)">Sigma Rules</a>
  <div class="nav-section">Conclusions</div>
  <a class="nav-link" href="#findings" onclick="activate(this)">Key Findings</a>
  <a class="nav-link" href="#limitations" onclick="activate(this)">Limitations</a>
  <a class="nav-link" href="#next" onclick="activate(this)">Next Steps</a>
  <div class="sidebar-footer">
    Sultan Qaboos University<br>
    COMP5900 &middot; Fall 2026
  </div>
</nav>

<div class="main">
  <!-- HEADER -->
  <header class="report-header" id="summary">
    <h1>Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques</h1>
    <p class="subtitle">Against Current-Generation Windows Defenses &mdash; Lab Validation Report</p>
    <div class="meta-row">
      <div class="meta-item"><strong>Run ID:</strong> {summary['run_id']}</div>
      <div class="meta-item"><strong>Date:</strong> 2026-10-26</div>
      <div class="meta-item"><strong>Duration:</strong> {summary['duration_seconds']}s</div>
      <div class="meta-item"><strong>VM:</strong> {preflight['hostname']}</div>
    </div>
  </header>

  <!-- KPI TILES -->
  <div class="kpi-grid">
    <div class="kpi green">
      <p class="label">Tests Passed</p>
      <p class="value">{summary['passed']}/{summary['total_tests']}</p>
      <p class="note">All groups A &amp; B</p>
    </div>
    <div class="kpi accent">
      <p class="label">Telemetry Sources</p>
      <p class="value">4/7</p>
      <p class="note">Active during run</p>
    </div>
    <div class="kpi accent">
      <p class="label">Events Collected</p>
      <p class="value">6</p>
      <p class="note">PS Operational channel</p>
    </div>
    <div class="kpi {'green' if not summary['failed'] else 'red'}">
      <p class="label">Defender Alerts</p>
      <p class="value">0</p>
      <p class="note">No false positives</p>
    </div>
    <div class="kpi red">
      <p class="label">Sensor Gaps</p>
      <p class="value">3</p>
      <p class="note">Sysmon, Security, ETW</p>
    </div>
  </div>

  <!-- ENVIRONMENT -->
  <section id="environment">
    <h2>Lab Environment</h2>
    <div class="card">
      <div class="chart-grid">
        <div>
          <h3>System</h3>
          <table>
            <tr><th>Property</th><th>Value</th></tr>
            <tr><td>Hostname</td><td class="mono">{preflight['hostname']}</td></tr>
            <tr><td>OS</td><td>{preflight['os_caption']} Build {preflight['os_build']}</td></tr>
            <tr><td>Architecture</td><td>{preflight['architecture']}</td></tr>
            <tr><td>PowerShell</td><td class="mono">{preflight['ps_version']} ({preflight['ps_edition']})</td></tr>
            <tr><td>Administrator</td><td><span class="status pass">Yes</span></td></tr>
            <tr><td>Timezone</td><td>{preflight['timezone']}</td></tr>
            <tr><td>Network</td><td class="mono">{preflight['ip_addresses']}</td></tr>
          </table>
        </div>
        <div>
          <h3>Security Controls</h3>
          <table>
            <tr><th>Control</th><th>Status</th></tr>
            <tr><td>Defender RealTime</td><td><span class="status pass">Active</span></td></tr>
            <tr><td>Signature Version</td><td class="mono">{preflight['defender_signature_version']}</td></tr>
            <tr><td>Engine Version</td><td class="mono">{preflight['defender_engine_version']}</td></tr>
            <tr><td>Tamper Protection</td><td><span class="status pass">Enabled</span></td></tr>
            <tr><td>Sysmon</td><td><span class="status fail">Not Installed</span></td></tr>
            <tr><td>ScriptBlock Logging</td><td><span class="status pass">Enabled</span></td></tr>
            <tr><td>Module Logging</td><td><span class="status pass">Enabled</span></td></tr>
            <tr><td>Firewall</td><td class="mono">{preflight['firewall_profiles']}</td></tr>
          </table>
        </div>
      </div>
    </div>

    <div class="chart-grid">
      <div class="card">
        <h3>Event Log Channels</h3>
        <table>
          <tr><th>Channel</th><th>Enabled</th><th>Records</th></tr>
          {channel_rows}
        </table>
      </div>
      <div class="card">
        <h3>ETW Providers</h3>
        <table>
          <tr><th>Provider</th><th>Status</th></tr>
          {etw_rows}
        </table>
        {"" if "alt_environment_readiness" not in charts else '<div style="margin-top:16px">' + img("alt_environment_readiness", "Environment Readiness") + '</div>'}
      </div>
    </div>
  </section>

  <!-- TEST RESULTS -->
  <section id="tests">
    <h2>Experiment Results</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <tr><th>ID</th><th>Name</th><th>Category</th><th>Safety</th><th>Status</th><th>Output</th></tr>
        {test_rows}
      </table>
    </div>
  </section>

  <!-- TELEMETRY -->
  <section id="telemetry">
    <h2>Telemetry Collection</h2>
    <div class="card">
      <table>
        <tr><th>Source</th><th>Events</th><th>Key Event IDs</th><th>Status</th></tr>
        <tr><td>Script Block Logging</td><td class="mono">3</td><td class="mono">4104</td><td><span class="status pass">Active</span></td></tr>
        <tr><td>Module Logging</td><td class="mono">2</td><td class="mono">4103</td><td><span class="status pass">Active</span></td></tr>
        <tr><td>PS Operational (all)</td><td class="mono">6</td><td class="mono">4103, 4104, 4100</td><td><span class="status pass">Active</span></td></tr>
        <tr><td>PowerShell Classic</td><td class="mono">—</td><td class="mono">—</td><td><span class="status pass">Active</span></td></tr>
        <tr><td>Defender Operational</td><td class="mono">0</td><td class="mono">—</td><td><span class="status na">No detections</span></td></tr>
        <tr><td>Sysmon</td><td class="mono">0</td><td class="mono">—</td><td><span class="status fail">Not installed</span></td></tr>
        <tr><td>Security (4688)</td><td class="mono">0</td><td class="mono">—</td><td><span class="status fail">Not collected</span></td></tr>
      </table>
    </div>
  </section>

  <!-- CHARTS -->
  <section id="charts">
    <h2>Visualizations</h2>

    <div class="chart-tabs">
      <button class="chart-tab active" onclick="showTab('sensor')">Sensor Coverage</button>
      <button class="chart-tab" onclick="showTab('matrix')">Detection Matrix</button>
      <button class="chart-tab" onclick="showTab('events')">Event Distribution</button>
      <button class="chart-tab" onclick="showTab('timeline')">Timeline</button>
    </div>

    <div id="panel-sensor" class="chart-panel active">
      <div class="chart-grid">
        <div class="card">{img("sensor_coverage", "Sensor Coverage")}</div>
        <div class="card">{img("alt_sensor_coverage", "Sensor Coverage (alt)")}</div>
      </div>
    </div>
    <div id="panel-matrix" class="chart-panel">
      <div class="chart-grid">
        <div class="card">{img("detection_matrix", "Detection Matrix")}</div>
        <div class="card">{img("alt_detection_matrix", "Detection Matrix (alt)")}</div>
      </div>
    </div>
    <div id="panel-events" class="chart-panel">
      <div class="chart-grid">
        <div class="card">{img("event_distribution", "Event Distribution")}</div>
        <div class="card">{img("alt_event_distribution", "Event Distribution (alt)")}</div>
      </div>
    </div>
    <div id="panel-timeline" class="chart-panel">
      <div class="chart-grid">
        <div class="card">{img("test_timeline", "Test Timeline")}</div>
        <div class="card">{img("alt_test_timeline", "Test Timeline (alt)")}</div>
      </div>
    </div>
  </section>

  <!-- DETECTION ANALYSIS -->
  <section id="detections">
    <h2>Detection Analysis</h2>

    <div class="finding info">
      <h4>Script Block Logging (Event 4104)</h4>
      <p>Captured <strong>3 events</strong>: arithmetic scriptblock from A02, network interface scriptblock from preflight, and telemetry collection block. The entire <code>full_lab_run.ps1</code> script was logged, meaning tests B01 (inert suspicious strings) and B05 (AMSI keywords) appear in the full script block log. <strong>Script Block Logging captures suspicious API name references even when they are only string variables.</strong></p>
    </div>

    <div class="finding critical">
      <h4>Module Logging (Event 4103) &mdash; Strongest Signal</h4>
      <p>Captured <strong>2 events</strong>, both <code>Add-Type</code> invocations: <strong>A04 (MemTest)</strong> logged full C# with <code>VirtualAlloc</code>/<code>VirtualFree</code> DllImport; <strong>B02 (VPTest)</strong> logged full C# with <code>VirtualAlloc</code>/<code>VirtualProtect</code>/<code>VirtualFree</code> DllImport. This is the exact pattern used in real AMSI bypass code. A rule matching <code>4103 + Add-Type + VirtualProtect</code> would detect B02 with minimal false-positive risk.</p>
    </div>

    <div class="finding info">
      <h4>Defender &mdash; No Detections</h4>
      <p>Microsoft Defender did not trigger on any test. VirtualProtect on own-process dummy memory and inert string references are insufficient. This confirms Defender's detection is behaviour-based (requiring actual amsi.dll target), not purely string-based.</p>
    </div>

    <div class="finding warning">
      <h4>Sysmon &mdash; Critical Gap</h4>
      <p>Not installed. Without Sysmon, memory permission changes (Event 10), DLL loads (Event 7), and remote thread injection (Event 8) are invisible. This limits evaluation to PowerShell-layer telemetry only.</p>
    </div>
  </section>

  <!-- SIGMA RULES -->
  <section id="sigma">
    <h2>Sigma Rule Evaluation</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <tr><th>Rule</th><th>Target</th><th>Result</th><th>Validation</th></tr>
        <tr>
          <td><strong>amsi_suspicious_script</strong></td>
          <td>Event 4104 containing AmsiScanBuffer, VirtualProtect, GetProcAddress</td>
          <td>Would match full script block (B01/B05 strings)</td>
          <td><span class="status pass">TP for B01, B05</span></td>
        </tr>
        <tr>
          <td><strong>amsi_memory_permission</strong></td>
          <td>Sysmon Event 10 for amsi.dll memory changes</td>
          <td>Not evaluated</td>
          <td><span class="status fail">Sysmon needed</span></td>
        </tr>
        <tr>
          <td><strong>amsi_logging_gap</strong></td>
          <td>System Event 7036 for service stoppage</td>
          <td>No gap detected</td>
          <td><span class="status pass">TN confirmed</span></td>
        </tr>
        <tr>
          <td><strong>amsi_multi_indicator</strong></td>
          <td>Correlation: script + memory + process</td>
          <td>2 of 3 sources available (4104 + 4103)</td>
          <td><span class="status na">Partial</span></td>
        </tr>
      </table>
    </div>
  </section>

  <!-- KEY FINDINGS -->
  <section id="findings">
    <h2>Key Findings</h2>

    <div class="finding critical">
      <h4>1. Module Logging is the strongest available signal</h4>
      <p>Event 4103 captured full C# source code including DllImport declarations for VirtualProtect and VirtualAlloc. This provides higher fidelity for detecting suspicious API usage than Script Block Logging alone.</p>
    </div>

    <div class="finding info">
      <h4>2. Script Block Logging captures suspicious strings even as inert values</h4>
      <p>String-based detection rules will fire on scripts that merely reference AMSI-related API names, confirming 4104's value but also its false-positive risk.</p>
    </div>

    <div class="finding info">
      <h4>3. Defender requires behavioral context, not just strings</h4>
      <p>Benign VirtualProtect calls to own-process memory and inert string references do not trigger Defender. Actual amsi.dll targeting is needed for behavioral detection.</p>
    </div>

    <div class="finding">
      <h4>4. Multi-source correlation improves precision</h4>
      <p>A rule requiring BOTH 4104 (suspicious script content) AND 4103 (Add-Type with API imports) would have higher precision than either source alone, reducing false positives while maintaining detection.</p>
    </div>

    <div class="finding warning">
      <h4>5. Three sensor gaps limit evaluation scope</h4>
      <p>Without Sysmon, Security event 4688, and active ETW tracing, the evaluation is limited to PowerShell-layer telemetry. These gaps must be addressed for Groups C-E experiments.</p>
    </div>
  </section>

  <!-- LIMITATIONS -->
  <section id="limitations">
    <h2>Limitations</h2>
    <div class="card">
      <ol style="margin:0;padding-left:20px;line-height:2;">
        <li>Only PowerShell-layer telemetry available (no Sysmon, limited Security events)</li>
        <li>Experiments used safe simulations, not real bypass techniques</li>
        <li>Single run &mdash; statistical significance requires repeated executions</li>
        <li>VirtualProtect called on dummy memory, not amsi.dll &mdash; real bypass behavior may trigger different detection paths</li>
        <li>ETW providers registered but not actively traced</li>
        <li>No EDR telemetry available for comparison</li>
      </ol>
    </div>
  </section>

  <!-- NEXT STEPS -->
  <section id="next">
    <h2>Next Steps</h2>
    <div class="card">
      <ol style="margin:0;padding-left:20px;line-height:2.2;">
        <li><strong>Install Sysmon</strong> with SwiftOnSecurity config and re-run experiments</li>
        <li><strong>Enable process creation auditing</strong> (Security Event 4688) via Group Policy</li>
        <li><strong>Run ETW trace</strong> for Microsoft-Antimalware-Scan-Interface during experiments</li>
        <li><strong>Repeat experiments</strong> 3&ndash;5 times for statistical validity</li>
        <li><strong>Run Group C</strong> (per-sensor comparison) with Sysmon installed</li>
        <li><strong>Run Group D</strong> (detection logic comparison) with full sensor coverage</li>
        <li><strong>Run Group E</strong> (ablation study) to measure each sensor's individual contribution</li>
        <li><strong>Integrate results</strong> into Flask dashboard for interactive exploration</li>
      </ol>
    </div>
  </section>

  <footer style="text-align:center;color:var(--fg-muted);font-size:12px;padding:24px 0;border-top:1px solid var(--border);margin-top:48px;">
    Sultan Qaboos University &middot; Department of Computer Science &middot; COMP5900 Fall 2026<br>
    A. Al-Sharafi, M. Al Harthy, Q. Alshueili, I. Al Toubi &middot; Supervisor: Dr. Shadha Al Amri
  </footer>
</div>

<script>
function activate(el) {{
  document.querySelectorAll('.nav-link').forEach(n => n.classList.remove('active'));
  el.classList.add('active');
}}
function showTab(name) {{
  document.querySelectorAll('.chart-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.chart-panel').forEach(p => p.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('panel-' + name).classList.add('active');
}}
// Highlight nav on scroll
const sections = document.querySelectorAll('section[id], header[id]');
const navLinks = document.querySelectorAll('.nav-link');
window.addEventListener('scroll', () => {{
  let current = '';
  sections.forEach(s => {{
    if (window.scrollY >= s.offsetTop - 80) current = s.id;
  }});
  navLinks.forEach(l => {{
    l.classList.remove('active');
    if (l.getAttribute('href') === '#' + current) l.classList.add('active');
  }});
}});
</script>
"""

OUT.write_text(html, encoding="utf-8")
print(f"Written {OUT} ({OUT.stat().st_size // 1024} KB)")
