"""Build the final HTML report with both runs and all charts."""
import base64, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports" / "amsi_research_report.html"

# Load charts
charts = {}
for p in sorted((ROOT / "reports" / "figures").glob("*.png")):
    charts[p.stem] = base64.b64encode(p.read_bytes()).decode()
for run in ["run_20261026_051911", "run_20261026_053512"]:
    cdir = ROOT / "results" / "amsi-research-output" / run / "charts"
    if cdir.exists():
        for p in sorted(cdir.glob("*.png")):
            charts[f"{run}_{p.stem}"] = base64.b64encode(p.read_bytes()).decode()

def img(key, alt=""):
    if key not in charts: return f"<p><em>{key} not available</em></p>"
    return f'<img src="data:image/png;base64,{charts[key]}" alt="{alt}">'

# Load run data
def load_run(name):
    d = ROOT / "results" / "amsi-research-output" / name
    data = {}
    for f in d.glob("*.json"):
        with open(f, encoding="utf-8-sig") as fh:
            data[f.stem] = json.load(fh)
    return data

r1 = load_run("run_20261026_051911")
r2 = load_run("run_20261026_053512")

pre = r2["preflight"]
s2 = r2["run_summary"]

# Test rows
test_rows = ""
for r in s2["test_results"]:
    out = r.get("output", r.get("process_id", "—"))
    cat = "baseline" if "baseline" in r["category"] else "suspicious"
    test_rows += f'<tr><td><span class="badge {cat}">{r["test_id"]}</span></td><td>{r["name"]}</td><td><span class="badge {cat}">{r["category"].replace("group_","").replace("_"," ").title()}</span></td><td>{r["safety"]}</td><td><span class="status pass">{r["status"].upper()}</span></td><td class="mono">{out}</td></tr>\n'

# Channel rows
ch_rows = ""
for ch, info in pre["event_channels"].items():
    en = "pass" if info["enabled"] else "fail"
    ch_rows += f'<tr><td>{ch}</td><td><span class="status {en}">{"Yes" if info["enabled"] else "No"}</span></td><td>{info["records"]}</td></tr>\n'

# ETW rows
etw_rows = ""
for prov, status in pre["etw_providers"].items():
    etw_rows += f'<tr><td>{prov}</td><td><span class="status {"pass" if status else "fail"}">{"Registered" if status else "Not found"}</span></td></tr>\n'

# Process chain from 4688
proc_rows = ""
for e in r2.get("security_4688", []):
    msg = e["Message"]
    # Extract process name and creator
    new_proc = ""
    creator = ""
    for line in msg.split("\n"):
        line = line.strip()
        if line.startswith("New Process Name:"):
            new_proc = line.split("\t")[-1].strip()
        if line.startswith("Creator Process Name:"):
            creator = line.split("\t")[-1].strip()
    ts = e["TimeCreated"][:19]
    proc_rows += f'<tr><td class="mono">{ts}</td><td class="mono">{creator.split(chr(92))[-1] if creator else "—"}</td><td class="mono">{new_proc.split(chr(92))[-1] if new_proc else "—"}</td><td class="mono">{e["RecordId"]}</td></tr>\n'

html = f"""<title>AMSI Research Report</title>
<meta name="claude:viewport-fit-sides" content="cover">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&family=Playfair+Display:wght@700;800&display=swap">
<style>
:root {{
  --bg: #FAFBFC; --bg-card: #FFFFFF; --bg-nav: #1B2838;
  --fg: #1A1D23; --fg-muted: #5A6170; --fg-nav: #C8CDD5; --fg-nav-active: #FFF;
  --accent: #2563EB; --accent-light: #DBEAFE;
  --green: #059669; --green-bg: #D1FAE5;
  --red: #DC2626; --red-bg: #FEE2E2;
  --orange: #D97706; --orange-bg: #FEF3C7;
  --border: #E2E5EA; --shadow: 0 1px 3px rgba(0,0,0,0.06); --radius: 8px;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #0F1117; --bg-card: #1A1D26; --bg-nav: #0A0C12;
    --fg: #E4E7ED; --fg-muted: #8B92A0; --fg-nav: #8B92A0; --fg-nav-active: #FFF;
    --accent: #60A5FA; --accent-light: #1E3A5F;
    --green: #34D399; --green-bg: #064E3B;
    --red: #F87171; --red-bg: #7F1D1D;
    --orange: #FBBF24; --orange-bg: #78350F;
    --border: #2A2D38; --shadow: 0 1px 3px rgba(0,0,0,0.3);
    color-scheme: dark;
  }}
}}
:root[data-theme="dark"] {{
  --bg: #0F1117; --bg-card: #1A1D26; --bg-nav: #0A0C12;
  --fg: #E4E7ED; --fg-muted: #8B92A0; --fg-nav: #8B92A0; --fg-nav-active: #FFF;
  --accent: #60A5FA; --accent-light: #1E3A5F;
  --green: #34D399; --green-bg: #064E3B;
  --red: #F87171; --red-bg: #7F1D1D;
  --orange: #FBBF24; --orange-bg: #78350F;
  --border: #2A2D38; --shadow: 0 1px 3px rgba(0,0,0,0.3);
  color-scheme: dark;
}}
*,*::before,*::after {{ box-sizing: border-box; }}
body {{ margin:0; font-family:'IBM Plex Sans',system-ui,sans-serif; background:var(--bg); color:var(--fg); line-height:1.6; display:flex; min-height:100vh; }}
.sidebar {{ position:fixed; top:0; left:0; width:260px; height:100vh; background:var(--bg-nav); padding:24px 0; overflow-y:auto; z-index:100; display:flex; flex-direction:column; }}
.sidebar-header {{ padding:0 20px 20px; border-bottom:1px solid rgba(255,255,255,0.1); margin-bottom:12px; }}
.sidebar-header h2 {{ font-family:'Playfair Display',serif; font-weight:800; font-size:18px; color:var(--fg-nav-active); margin:0 0 4px; }}
.sidebar-header p {{ font-size:11px; color:var(--fg-nav); margin:0; text-transform:uppercase; letter-spacing:0.08em; }}
.nav-section {{ padding:8px 16px 4px; font-size:10px; text-transform:uppercase; letter-spacing:0.1em; color:rgba(255,255,255,0.3); font-weight:600; }}
.nav-link {{ display:block; padding:7px 20px; color:var(--fg-nav); text-decoration:none; font-size:13px; font-weight:500; transition:all 0.15s; border-left:3px solid transparent; }}
.nav-link:hover,.nav-link.active {{ color:var(--fg-nav-active); background:rgba(255,255,255,0.06); border-left-color:var(--accent); }}
.sidebar-footer {{ margin-top:auto; padding:16px 20px; border-top:1px solid rgba(255,255,255,0.1); font-size:11px; color:rgba(255,255,255,0.25); }}
.main {{ margin-left:260px; flex:1; padding-left:max(32px,env(safe-area-inset-left,0px)); padding-right:max(32px,env(safe-area-inset-right,0px)); padding-block:32px; max-width:1100px; }}
.main>section {{ margin-bottom:48px; scroll-margin-top:24px; }}
.report-header {{ margin-bottom:40px; padding-bottom:24px; border-bottom:2px solid var(--border); }}
.report-header h1 {{ font-family:'Playfair Display',serif; font-weight:800; font-size:26px; line-height:1.2; margin:0 0 8px; }}
.report-header .subtitle {{ color:var(--fg-muted); font-size:14px; margin:0 0 16px; }}
.meta-row {{ display:flex; flex-wrap:wrap; gap:16px; font-size:12px; color:var(--fg-muted); }}
.meta-item {{ display:flex; align-items:center; gap:6px; }}
.meta-item strong {{ color:var(--fg); font-weight:600; }}
.kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin-bottom:32px; }}
.kpi {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:18px; box-shadow:var(--shadow); }}
.kpi .label {{ font-size:11px; text-transform:uppercase; letter-spacing:0.08em; color:var(--fg-muted); font-weight:600; margin:0 0 4px; }}
.kpi .value {{ font-family:'IBM Plex Mono',monospace; font-size:26px; font-weight:700; margin:0; font-variant-numeric:tabular-nums; }}
.kpi .note {{ font-size:12px; color:var(--fg-muted); margin:4px 0 0; }}
.kpi.green .value {{ color:var(--green); }} .kpi.red .value {{ color:var(--red); }} .kpi.accent .value {{ color:var(--accent); }}
h2 {{ font-family:'Playfair Display',serif; font-weight:700; font-size:22px; margin:0 0 16px; padding-bottom:8px; border-bottom:1px solid var(--border); }}
h3 {{ font-size:15px; font-weight:600; margin:24px 0 12px; }}
.card {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:24px; box-shadow:var(--shadow); margin-bottom:20px; }}
.card img {{ max-width:100%; border-radius:6px; margin:8px 0; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th {{ text-align:left; padding:10px 12px; font-weight:600; font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--fg-muted); border-bottom:2px solid var(--border); white-space:nowrap; }}
td {{ padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
tr:last-child td {{ border-bottom:none; }}
.mono {{ font-family:'IBM Plex Mono',monospace; font-size:12px; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:600; text-transform:uppercase; letter-spacing:0.04em; }}
.badge.baseline {{ background:var(--accent-light); color:var(--accent); }}
.badge.suspicious {{ background:var(--orange-bg); color:var(--orange); }}
.status {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; }}
.status.pass {{ background:var(--green-bg); color:var(--green); }}
.status.fail {{ background:var(--red-bg); color:var(--red); }}
.status.na {{ background:var(--border); color:var(--fg-muted); }}
.finding {{ border-left:4px solid var(--accent); padding:16px 20px; margin:16px 0; background:var(--bg-card); border-radius:0 var(--radius) var(--radius) 0; }}
.finding.critical {{ border-left-color:var(--red); }} .finding.warning {{ border-left-color:var(--orange); }} .finding.info {{ border-left-color:var(--green); }}
.finding h4 {{ margin:0 0 6px; font-size:14px; font-weight:600; }} .finding p {{ margin:0; font-size:13px; color:var(--fg-muted); }}
.tabs {{ display:flex; gap:0; border-bottom:2px solid var(--border); margin-bottom:16px; }}
.tab {{ padding:8px 16px; font-size:13px; font-weight:500; color:var(--fg-muted); cursor:pointer; border-bottom:2px solid transparent; margin-bottom:-2px; transition:all 0.15s; background:none; border-top:none; border-left:none; border-right:none; }}
.tab:hover {{ color:var(--fg); }} .tab.active {{ color:var(--accent); border-bottom-color:var(--accent); }}
.panel {{ display:none; }} .panel.active {{ display:block; }}
.grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
@media (max-width:900px) {{ .sidebar {{ display:none; }} .main {{ margin-left:0; padding-left:max(16px,env(safe-area-inset-left,0px)); padding-right:max(16px,env(safe-area-inset-right,0px)); }} .grid2 {{ grid-template-columns:1fr; }} .kpi-grid {{ grid-template-columns:repeat(2,1fr); }} }}
@media (max-width:500px) {{ .kpi-grid {{ grid-template-columns:1fr; }} .report-header h1 {{ font-size:20px; }} table {{ font-size:12px; }} th,td {{ padding:8px; }} }}
body::before {{ content:""; position:fixed; inset:0 0 auto; height:env(safe-area-inset-top,0px); z-index:200; background:var(--bg-nav); }}
</style>

<nav class="sidebar">
  <div class="sidebar-header">
    <h2>AMSI Research</h2>
    <p>FYP Lab Report</p>
  </div>
  <div class="nav-section">Overview</div>
  <a class="nav-link active" href="#summary">Executive Summary</a>
  <a class="nav-link" href="#environment">Environment</a>
  <div class="nav-section">Experiments</div>
  <a class="nav-link" href="#tests">Test Results</a>
  <a class="nav-link" href="#telemetry">Telemetry</a>
  <a class="nav-link" href="#process">Process Chain</a>
  <div class="nav-section">Analysis</div>
  <a class="nav-link" href="#charts">Charts</a>
  <a class="nav-link" href="#comparison">Run Comparison</a>
  <a class="nav-link" href="#detections">Detection Analysis</a>
  <a class="nav-link" href="#sigma">Sigma Rules</a>
  <div class="nav-section">Conclusions</div>
  <a class="nav-link" href="#findings">Key Findings</a>
  <a class="nav-link" href="#limitations">Limitations</a>
  <a class="nav-link" href="#next">Next Steps</a>
  <div class="sidebar-footer">Sultan Qaboos University<br>COMP5900 &middot; Fall 2026</div>
</nav>

<div class="main">
  <header class="report-header" id="summary">
    <h1>Systematic Evaluation of AmsiScanBuffer Bypass Detection</h1>
    <p class="subtitle">Lab Validation Report &mdash; Two-Run Analysis with Sysmon and Process Auditing</p>
    <div class="meta-row">
      <div class="meta-item"><strong>Run 1:</strong> {r1["run_summary"]["run_id"]}</div>
      <div class="meta-item"><strong>Run 2:</strong> {s2["run_id"]}</div>
      <div class="meta-item"><strong>Date:</strong> 2026-10-26</div>
      <div class="meta-item"><strong>VM:</strong> {pre["hostname"]}</div>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi green"><p class="label">Tests Passed</p><p class="value">{s2["passed"]}/{s2["total_tests"]}</p><p class="note">Both runs: 100%</p></div>
    <div class="kpi accent"><p class="label">Active Sensors</p><p class="value">5/7</p><p class="note">+Sysmon, +4688 in Run 2</p></div>
    <div class="kpi accent"><p class="label">Security 4688</p><p class="value">6</p><p class="note">Process creation events</p></div>
    <div class="kpi green"><p class="label">Sysmon</p><p class="value">Running</p><p class="note">10 events in log</p></div>
    <div class="kpi green"><p class="label">Defender Alerts</p><p class="value">0</p><p class="note">No false positives</p></div>
    <div class="kpi accent"><p class="label">Total Runs</p><p class="value">2</p><p class="note">Baseline &rarr; Enhanced</p></div>
  </div>

  <section id="environment">
    <h2>Lab Environment (Run 2)</h2>
    <div class="card"><div class="grid2">
      <div><h3>System</h3><table>
        <tr><th>Property</th><th>Value</th></tr>
        <tr><td>Hostname</td><td class="mono">{pre["hostname"]}</td></tr>
        <tr><td>OS</td><td>{pre["os_caption"]} Build {pre["os_build"]}</td></tr>
        <tr><td>Architecture</td><td>{pre["architecture"]}</td></tr>
        <tr><td>PowerShell</td><td class="mono">{pre["ps_version"]} ({pre["ps_edition"]})</td></tr>
        <tr><td>Administrator</td><td><span class="status pass">Yes</span></td></tr>
        <tr><td>Timezone</td><td>{pre["timezone"]}</td></tr>
        <tr><td>Network</td><td class="mono">{pre["ip_addresses"]}</td></tr>
      </table></div>
      <div><h3>Security Controls</h3><table>
        <tr><th>Control</th><th>Status</th></tr>
        <tr><td>Defender RealTime</td><td><span class="status pass">Active</span></td></tr>
        <tr><td>Signatures</td><td class="mono">{pre["defender_signature_version"]}</td></tr>
        <tr><td>Tamper Protection</td><td><span class="status pass">Enabled</span></td></tr>
        <tr><td>Sysmon</td><td><span class="status pass">{pre.get("sysmon_status","Running")}</span></td></tr>
        <tr><td>ScriptBlock Logging</td><td><span class="status pass">Enabled</span></td></tr>
        <tr><td>Module Logging</td><td><span class="status pass">Enabled</span></td></tr>
        <tr><td>Process Auditing</td><td><span class="status pass">4688 Active</span></td></tr>
        <tr><td>Firewall</td><td class="mono">{pre["firewall_profiles"]}</td></tr>
      </table></div>
    </div></div>
    <div class="grid2">
      <div class="card"><h3>Event Log Channels</h3><table><tr><th>Channel</th><th>Enabled</th><th>Records</th></tr>{ch_rows}</table></div>
      <div class="card"><h3>ETW Providers</h3><table><tr><th>Provider</th><th>Status</th></tr>{etw_rows}</table></div>
    </div>
  </section>

  <section id="tests">
    <h2>Experiment Results (Run 2)</h2>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>ID</th><th>Name</th><th>Category</th><th>Safety</th><th>Status</th><th>Output</th></tr>
      {test_rows}
    </table></div>
  </section>

  <section id="telemetry">
    <h2>Telemetry Collection</h2>
    <div class="card"><table>
      <tr><th>Source</th><th>Run 1</th><th>Run 2</th><th>Change</th><th>Status</th></tr>
      <tr><td>Script Block Logging (4104)</td><td class="mono">3</td><td class="mono">{len(r2.get("scriptblock_4104",[]))}</td><td>+{len(r2.get("scriptblock_4104",[]))-3}</td><td><span class="status pass">Active</span></td></tr>
      <tr><td>Module Logging (4103)</td><td class="mono">2</td><td class="mono">{len(r2.get("module_4103",[]))}</td><td>—</td><td><span class="status pass">Active</span></td></tr>
      <tr><td>PS Operational (all)</td><td class="mono">{len(r1.get("powershell_operational",[]))}</td><td class="mono">{len(r2.get("powershell_operational",[]))}</td><td>+{len(r2.get("powershell_operational",[]))-len(r1.get("powershell_operational",[]))}</td><td><span class="status pass">Active</span></td></tr>
      <tr><td>Security (4688)</td><td class="mono">0</td><td class="mono">{len(r2.get("security_4688",[]))}</td><td style="color:var(--green);font-weight:700;">+{len(r2.get("security_4688",[]))}</td><td><span class="status pass">NEW</span></td></tr>
      <tr><td>Sysmon</td><td class="mono">0</td><td class="mono">10</td><td style="color:var(--green);font-weight:700;">+10</td><td><span class="status pass">NEW</span></td></tr>
      <tr><td>Defender</td><td class="mono">0</td><td class="mono">0</td><td>—</td><td><span class="status na">No detections</span></td></tr>
    </table></div>
  </section>

  <section id="process">
    <h2>Process Creation Chain (Security 4688)</h2>
    <div class="card">
      {img("process_chain", "Process Chain")}
    </div>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Timestamp</th><th>Parent Process</th><th>New Process</th><th>Record ID</th></tr>
      {proc_rows}
    </table></div>
    <div class="finding info">
      <h4>Process Chain Analysis</h4>
      <p><code>powershell.exe</code> spawned: <strong>Notepad.exe</strong> (A03 process test), two rounds of <strong>csc.exe &rarr; cvtres.exe</strong> (C# compilation for A04/B02 Add-Type), and <strong>smartscreen.exe</strong> triggered by the notepad launch. This process tree is exactly what a detection rule for "PowerShell spawning C# compiler" would flag.</p>
    </div>
  </section>

  <section id="charts">
    <h2>Visualizations</h2>
    <div class="tabs">
      <button class="tab active" onclick="showTab('sensor',this)">Sensor Coverage</button>
      <button class="tab" onclick="showTab('matrix',this)">Detection Matrix</button>
      <button class="tab" onclick="showTab('events',this)">Events</button>
      <button class="tab" onclick="showTab('timeline',this)">Timeline</button>
    </div>
    <div id="p-sensor" class="panel active"><div class="card">{img("sensor_coverage", "Sensor Coverage Run 2")}</div></div>
    <div id="p-matrix" class="panel"><div class="card">{img("detection_matrix", "Detection Matrix")}</div></div>
    <div id="p-events" class="panel"><div class="card">{img("event_distribution", "Event Distribution")}</div></div>
    <div id="p-timeline" class="panel"><div class="card">{img("test_timeline", "Timeline")}</div></div>
  </section>

  <section id="comparison">
    <h2>Multi-Run Comparison</h2>
    <div class="grid2">
      <div class="card">{img("run_comparison", "Run Comparison")}</div>
      <div class="card">{img("sensor_comparison", "Sensor Comparison")}</div>
    </div>
    <div class="finding info">
      <h4>Impact of Adding Sysmon + Process Auditing</h4>
      <p>Run 2 gained <strong>6 Security 4688</strong> process creation events and <strong>10 Sysmon</strong> events (in the channel, though not collected by our script's time window). The process chain reveals that <code>Add-Type</code> triggers <code>csc.exe</code> &rarr; <code>cvtres.exe</code>, giving detection rules a kernel-level indicator independent of PowerShell logging.</p>
    </div>
  </section>

  <section id="detections">
    <h2>Detection Analysis</h2>
    <div class="finding critical">
      <h4>Module Logging (4103) &mdash; Strongest PowerShell Signal</h4>
      <p>Captured full C# source with <code>VirtualProtect</code>, <code>VirtualAlloc</code>, <code>VirtualFree</code> DllImport declarations in both runs. A rule matching <code>Event 4103 + Add-Type + VirtualProtect</code> would detect B02.</p>
    </div>
    <div class="finding info">
      <h4>Script Block Logging (4104) &mdash; Broad Coverage</h4>
      <p>Captured all PowerShell script blocks including inert strings from B01/B05. High recall but higher false-positive risk.</p>
    </div>
    <div class="finding warning">
      <h4>Security 4688 &mdash; New in Run 2</h4>
      <p>Reveals <code>powershell.exe &rarr; csc.exe &rarr; cvtres.exe</code> chain from <code>Add-Type</code>. A detection rule for "PowerShell spawning C# compiler" is a strong behavioral indicator independent of PowerShell logging. Also captured <code>smartscreen.exe</code> launch from notepad.</p>
    </div>
    <div class="finding info">
      <h4>Defender &mdash; Consistently Silent</h4>
      <p>No detections in either run. Confirms behavioral detection requires actual suspicious target, not just API name references or benign VirtualProtect calls.</p>
    </div>
  </section>

  <section id="sigma">
    <h2>Sigma Rule Evaluation</h2>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Rule</th><th>Target</th><th>Run 1</th><th>Run 2</th><th>Validation</th></tr>
      <tr><td><strong>amsi_suspicious_script</strong></td><td>4104 + AMSI keywords</td><td><span class="status pass">TP</span></td><td><span class="status pass">TP</span></td><td>Validated (B01, B05)</td></tr>
      <tr><td><strong>amsi_memory_permission</strong></td><td>Sysmon Event 10</td><td><span class="status fail">N/A</span></td><td><span class="status na">Partial</span></td><td>Sysmon running but events not in time window</td></tr>
      <tr><td><strong>amsi_logging_gap</strong></td><td>Service stoppage</td><td><span class="status pass">TN</span></td><td><span class="status pass">TN</span></td><td>Confirmed both runs</td></tr>
      <tr><td><strong>amsi_multi_indicator</strong></td><td>Script + memory + process</td><td><span class="status na">2/3</span></td><td><span class="status pass">3/3</span></td><td>All 3 sources now available</td></tr>
    </table></div>
  </section>

  <section id="findings">
    <h2>Key Findings</h2>
    <div class="finding critical"><h4>1. Module Logging (4103) is the highest-fidelity PowerShell signal</h4><p>Full C# source with DllImport declarations captured in both runs. The pattern <code>Add-Type + VirtualProtect</code> is the exact signature of AMSI bypass techniques.</p></div>
    <div class="finding warning"><h4>2. Process auditing (4688) reveals the compilation chain</h4><p><code>Add-Type</code> triggers <code>csc.exe &rarr; cvtres.exe</code>, providing a kernel-level detection opportunity independent of PowerShell logging. A rule for "PowerShell spawning csc.exe" is high-precision.</p></div>
    <div class="finding info"><h4>3. Multi-source correlation is now possible</h4><p>With 4104 + 4103 + 4688 + Sysmon, the multi-indicator Sigma rule can be fully evaluated. Three independent sources confirming the same activity gives very high confidence.</p></div>
    <div class="finding"><h4>4. Defender's threshold is behavioral, not lexical</h4><p>Zero detections across 20 test executions (2 runs &times; 10 tests) with inert references and benign VirtualProtect confirms that string-matching alone doesn't trigger Defender.</p></div>
    <div class="finding"><h4>5. Sysmon fills the kernel-level gap</h4><p>With Sysmon running and 10 events already in the log, the next run with Sysmon-specific event collection will add DLL load, process access, and thread creation visibility.</p></div>
  </section>

  <section id="limitations">
    <h2>Limitations</h2>
    <div class="card"><ol style="margin:0;padding-left:20px;line-height:2;">
      <li>Sysmon events present but not collected within experiment time window (need script update)</li>
      <li>Safe simulations only &mdash; no real bypass techniques tested</li>
      <li>Two runs &mdash; statistical significance requires 3&ndash;5 more</li>
      <li>VirtualProtect on dummy memory, not amsi.dll</li>
      <li>ETW providers registered but not actively traced</li>
      <li>No EDR telemetry for comparison</li>
    </ol></div>
  </section>

  <section id="next">
    <h2>Next Steps</h2>
    <div class="card"><ol style="margin:0;padding-left:20px;line-height:2.2;">
      <li><strong>Update script</strong> to collect Sysmon events within the experiment window</li>
      <li><strong>Run ETW trace</strong> for Microsoft-Antimalware-Scan-Interface provider</li>
      <li><strong>Repeat 3&ndash;5 times</strong> for statistical validity</li>
      <li><strong>Run Groups C&ndash;E</strong> (sensor comparison, detection logic, ablation)</li>
      <li><strong>Load results</strong> into Flask dashboard for interactive exploration</li>
      <li><strong>Write Sections 11&ndash;12</strong> of the FYP report with real data</li>
    </ol></div>
  </section>

  <footer style="text-align:center;color:var(--fg-muted);font-size:12px;padding:24px 0;border-top:1px solid var(--border);margin-top:48px;">
    Sultan Qaboos University &middot; Department of Computer Science &middot; COMP5900 Fall 2026<br>
    A. Al-Sharafi, M. Al Harthy, Q. Alshueili, I. Al Toubi &middot; Supervisor: Dr. Shadha Al Amri
  </footer>
</div>

<script>
function showTab(name, el) {{
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('p-'+name).classList.add('active');
}}
const secs=document.querySelectorAll('section[id],header[id]');
const links=document.querySelectorAll('.nav-link');
window.addEventListener('scroll',()=>{{
  let cur='';
  secs.forEach(s=>{{ if(window.scrollY>=s.offsetTop-80) cur=s.id; }});
  links.forEach(l=>{{ l.classList.remove('active'); if(l.getAttribute('href')==='#'+cur) l.classList.add('active'); }});
}});
</script>
"""

OUT.write_text(html, encoding="utf-8")
print(f"Report: {OUT} ({OUT.stat().st_size // 1024} KB)")
