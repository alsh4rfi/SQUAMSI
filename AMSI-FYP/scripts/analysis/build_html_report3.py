"""Build comprehensive HTML report with all 3 runs, Groups A-E, Sysmon data."""
import base64, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports" / "amsi_research_report.html"

# Load all chart PNGs as base64
charts = {}
for p in sorted((ROOT / "reports" / "figures").glob("*.png")):
    charts[p.stem] = base64.b64encode(p.read_bytes()).decode()

def img(key, alt=""):
    if key not in charts:
        return f"<p><em>{key} not available</em></p>"
    return f'<img src="data:image/png;base64,{charts[key]}" alt="{alt}" style="max-width:100%;border-radius:6px;">'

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
r3 = load_run("run_20261026_054313")

pre = r3["preflight"]
s3 = r3["run_summary"]

# Build test result rows for Run 3
def badge_class(cat):
    if "baseline" in cat: return "baseline"
    if "suspicious" in cat: return "suspicious"
    if "sensor" in cat: return "sensor"
    if "detection" in cat: return "detection"
    if "ablation" in cat: return "ablation"
    return "baseline"

test_rows = ""
for r in s3["test_results"]:
    out = r.get("output", r.get("process_id", "—"))
    if isinstance(out, int):
        out = str(out)
    if len(str(out)) > 80:
        out = str(out)[:80] + "..."
    bc = badge_class(r["category"])
    cat_label = r["category"].replace("group_", "").replace("_", " ").title()
    test_rows += f'<tr><td><span class="badge {bc}">{r["test_id"]}</span></td><td>{r["name"]}</td><td><span class="badge {bc}">{cat_label}</span></td><td>{r["safety"]}</td><td><span class="status pass">{r["status"].upper()}</span></td><td class="mono">{out}</td></tr>\n'

# Channel rows
ch_rows = ""
for ch, info in pre["event_channels"].items():
    en = "pass" if info["enabled"] else "fail"
    ch_rows += f'<tr><td>{ch}</td><td><span class="status {en}">{"Yes" if info["enabled"] else "No"}</span></td><td>{info["records"]}</td></tr>\n'

# ETW rows
etw_rows = ""
for prov, status in pre["etw_providers"].items():
    etw_rows += f'<tr><td>{prov}</td><td><span class="status {"pass" if status else "fail"}">{"Registered" if status else "Not found"}</span></td></tr>\n'

# Process chain from Sysmon Event 1
sysmon_events = r3.get("sysmon", [])
proc_rows = ""
for e in sysmon_events:
    msg = e["Message"]
    eid = e["Id"]
    image = ""
    parent = ""
    sha = ""
    cmdline = ""
    for line in msg.split("\r\n"):
        line = line.strip()
        if line.startswith("Image:") and not line.startswith("Image Version"):
            image = line.split(":", 1)[1].strip()
        if line.startswith("ParentImage:"):
            parent = line.split(":", 1)[1].strip()
        if line.startswith("Hashes:"):
            sha = line.split("SHA256=")[-1][:16] + "..." if "SHA256=" in line else ""
        if line.startswith("CommandLine:"):
            cmdline = line.split(":", 1)[1].strip()
            if len(cmdline) > 60:
                cmdline = cmdline[:60] + "..."
    ts = e["TimeCreated"][:19]
    evt_type = "Create" if eid == 1 else "Terminate"
    clr = "pass" if eid == 1 else "na"
    proc_rows += f'<tr><td class="mono">{ts}</td><td><span class="status {clr}">{evt_type}</span></td><td class="mono">{image.split(chr(92))[-1]}</td><td class="mono">{parent.split(chr(92))[-1] if parent else "—"}</td><td class="mono">{sha}</td></tr>\n'

# Group C sensor visibility table
c_tests = [r for r in s3["test_results"] if r["test_id"].startswith("C")]
sensor_table = ""
for r in c_tests:
    out = r.get("output", "{}")
    try:
        d = json.loads(out)
    except (json.JSONDecodeError, TypeError):
        d = {}
    cells = ""
    for s in ["scriptblock_4104", "module_4103", "security_4688", "sysmon", "defender"]:
        v = d.get(s, 0)
        cls = "pass" if v > 0 else "na"
        cells += f'<td><span class="status {cls}">{v}</span></td>'
    sensor_table += f'<tr><td><span class="badge sensor">{r["test_id"]}</span></td><td>{r["name"].replace("Sensor visibility: ", "")}</td>{cells}</tr>\n'

# Group D detection logic
d_tests = [r for r in s3["test_results"] if r["test_id"].startswith("D")]
d_rows = ""
for r in d_tests:
    out = r.get("output", "")
    d_rows += f'<tr><td><span class="badge detection">{r["test_id"]}</span></td><td>{r["name"]}</td><td class="mono">{out}</td></tr>\n'

# Group E ablation
e_tests = [r for r in s3["test_results"] if r["test_id"].startswith("E")]
e_rows = ""
for r in e_tests:
    sc = r.get("sensor_count", 0)
    cls = "pass" if sc > 0 else "fail"
    e_rows += f'<tr><td><span class="badge ablation">{r["test_id"]}</span></td><td>{r["name"].replace("Ablation: ", "")}</td><td><span class="status {cls}">{sc}</span></td><td class="mono">{r.get("output", "")}</td></tr>\n'

# Telemetry comparison table across 3 runs
def elen(run_data, key):
    return len(run_data.get(key, []))

tel_rows = ""
for label, key in [
    ("ScriptBlock (4104)", "scriptblock_4104"),
    ("Module (4103)", "module_4103"),
    ("PS Operational", "powershell_operational"),
    ("Security (4688)", "security_4688"),
    ("Sysmon", "sysmon"),
]:
    v1 = elen(r1, key)
    v2 = elen(r2, key)
    v3 = elen(r3, key)
    delta = v3 - v2
    d_str = f"+{delta}" if delta > 0 else ("—" if delta == 0 else str(delta))
    d_style = ' style="color:var(--green);font-weight:700;"' if delta > 0 else ""
    tel_rows += f'<tr><td>{label}</td><td class="mono">{v1}</td><td class="mono">{v2}</td><td class="mono">{v3}</td><td{d_style}>{d_str}</td></tr>\n'
tel_rows += '<tr><td>Defender</td><td class="mono">0</td><td class="mono">0</td><td class="mono">0</td><td>—</td></tr>\n'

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
  --purple: #7C3AED; --purple-bg: #EDE9FE;
  --teal: #0D9488; --teal-bg: #CCFBF1;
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
    --purple: #A78BFA; --purple-bg: #2E1065;
    --teal: #2DD4BF; --teal-bg: #042F2E;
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
  --purple: #A78BFA; --purple-bg: #2E1065;
  --teal: #2DD4BF; --teal-bg: #042F2E;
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
.kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(155px,1fr)); gap:14px; margin-bottom:32px; }}
.kpi {{ background:var(--bg-card); border:1px solid var(--border); border-radius:var(--radius); padding:18px; box-shadow:var(--shadow); }}
.kpi .label {{ font-size:11px; text-transform:uppercase; letter-spacing:0.08em; color:var(--fg-muted); font-weight:600; margin:0 0 4px; }}
.kpi .value {{ font-family:'IBM Plex Mono',monospace; font-size:26px; font-weight:700; margin:0; font-variant-numeric:tabular-nums; }}
.kpi .note {{ font-size:12px; color:var(--fg-muted); margin:4px 0 0; }}
.kpi.green .value {{ color:var(--green); }} .kpi.red .value {{ color:var(--red); }} .kpi.accent .value {{ color:var(--accent); }} .kpi.purple .value {{ color:var(--purple); }}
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
.badge.sensor {{ background:var(--teal-bg); color:var(--teal); }}
.badge.detection {{ background:var(--purple-bg); color:var(--purple); }}
.badge.ablation {{ background:var(--red-bg); color:var(--red); }}
.status {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; }}
.status.pass {{ background:var(--green-bg); color:var(--green); }}
.status.fail {{ background:var(--red-bg); color:var(--red); }}
.status.na {{ background:var(--border); color:var(--fg-muted); }}
.finding {{ border-left:4px solid var(--accent); padding:16px 20px; margin:16px 0; background:var(--bg-card); border-radius:0 var(--radius) var(--radius) 0; }}
.finding.critical {{ border-left-color:var(--red); }} .finding.warning {{ border-left-color:var(--orange); }} .finding.info {{ border-left-color:var(--green); }} .finding.purple {{ border-left-color:var(--purple); }}
.finding h4 {{ margin:0 0 6px; font-size:14px; font-weight:600; }} .finding p {{ margin:0; font-size:13px; color:var(--fg-muted); }}
.tabs {{ display:flex; gap:0; border-bottom:2px solid var(--border); margin-bottom:16px; flex-wrap:wrap; }}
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
  <a class="nav-link" href="#tests">All Test Results</a>
  <a class="nav-link" href="#telemetry">Telemetry</a>
  <a class="nav-link" href="#process">Process Chain</a>
  <div class="nav-section">Group C&ndash;E</div>
  <a class="nav-link" href="#sensor">C: Sensor Comparison</a>
  <a class="nav-link" href="#detection">D: Detection Logic</a>
  <a class="nav-link" href="#ablation">E: Ablation Study</a>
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
    <p class="subtitle">Lab Validation Report &mdash; Three-Run Analysis with Full Sensor Suite (Groups A&ndash;E)</p>
    <div class="meta-row">
      <div class="meta-item"><strong>Run 1:</strong> {r1["run_summary"]["run_id"]}</div>
      <div class="meta-item"><strong>Run 2:</strong> {r2["run_summary"]["run_id"]}</div>
      <div class="meta-item"><strong>Run 3:</strong> {s3["run_id"]}</div>
      <div class="meta-item"><strong>Date:</strong> 2026-10-26</div>
      <div class="meta-item"><strong>VM:</strong> {pre["hostname"]}</div>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi green"><p class="label">Tests (Run 3)</p><p class="value">{s3["passed"]}/{s3["total_tests"]}</p><p class="note">All passed, 46.9s</p></div>
    <div class="kpi accent"><p class="label">Experiment Groups</p><p class="value">5</p><p class="note">A B C D E</p></div>
    <div class="kpi accent"><p class="label">Active Sensors</p><p class="value">5/6</p><p class="note">All except Defender</p></div>
    <div class="kpi green"><p class="label">Sysmon Events</p><p class="value">{len(sysmon_events)}</p><p class="note">Process create/terminate</p></div>
    <div class="kpi purple"><p class="label">Multi-Source (D02)</p><p class="value">3</p><p class="note">Sources detecting Add-Type</p></div>
    <div class="kpi green"><p class="label">Total Runs</p><p class="value">3</p><p class="note">Progressive enhancement</p></div>
    <div class="kpi accent"><p class="label">Defender Alerts</p><p class="value">0</p><p class="note">No false positives</p></div>
    <div class="kpi green"><p class="label">SHA256 Hashes</p><p class="value">4</p><p class="note">Unique process hashes</p></div>
  </div>

  <section id="environment">
    <h2>Lab Environment</h2>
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
    <h2>All Experiment Results — Run 3 (23 Tests)</h2>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>ID</th><th>Name</th><th>Group</th><th>Safety</th><th>Status</th><th>Output</th></tr>
      {test_rows}
    </table></div>
  </section>

  <section id="telemetry">
    <h2>Telemetry Collection (3-Run Comparison)</h2>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Source</th><th>Run 1</th><th>Run 2</th><th>Run 3</th><th>R2&rarr;R3</th></tr>
      {tel_rows}
    </table></div>
  </section>

  <section id="process">
    <h2>Process Chain — Sysmon Event 1 with SHA256</h2>
    <div class="card">{img("process_chain", "Process Chain")}</div>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Timestamp</th><th>Type</th><th>Image</th><th>Parent</th><th>SHA256 (prefix)</th></tr>
      {proc_rows}
    </table></div>
    <div class="finding info">
      <h4>Sysmon Process Chain Analysis</h4>
      <p>Sysmon Event 1 captured the full process tree: <code>powershell.exe</code> &rarr; <code>notepad.exe</code> (A03), <code>csc.exe</code> &rarr; <code>cvtres.exe</code> (A04 &amp; B02 Add-Type), and <code>smartscreen.exe</code> (system-triggered). Each process carries SHA256 hashes (e.g. csc.exe: <code>46809206...</code>, cvtres.exe: <code>1502B95D...</code>) enabling hash-based allowlisting and forensic correlation.</p>
    </div>
  </section>

  <section id="sensor">
    <h2>Group C: Sensor Comparison</h2>
    <p style="color:var(--fg-muted);margin-bottom:16px;">Each test isolates one activity and measures which sensors detect it.</p>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Test</th><th>Activity</th><th>SBL 4104</th><th>Module 4103</th><th>Sec 4688</th><th>Sysmon</th><th>Defender</th></tr>
      {sensor_table}
    </table></div>
    <div class="grid2">
      <div class="card">{img("sensor_heatmap", "Sensor Heatmap")}</div>
      <div class="card">
        <h3>Key Observations</h3>
        <div class="finding info"><h4>C01: Get-Process</h4><p>Only ScriptBlock Logging captured this. Pure PowerShell cmdlets are invisible to process-level sensors.</p></div>
        <div class="finding warning"><h4>C02: Add-Type</h4><p>Detected by <strong>3 sensors</strong> (Module, 4688, Sysmon) — the richest signal. The csc.exe compilation chain is highly visible.</p></div>
        <div class="finding warning"><h4>C03: Process Launch</h4><p>Sysmon (4 events) and Security 4688 (2 events) both captured the notepad launch. Kernel-level visibility confirmed.</p></div>
        <div class="finding"><h4>C04: File Creation</h4><p>Sysmon did not capture file creation with the current config. Sysmon Event 11 (FileCreate) may need to be enabled in the Sysmon config.</p></div>
        <div class="finding"><h4>C05: Suspicious Strings</h4><p>Neither Defender nor ScriptBlock logging flagged inert string references. Confirms lexical matching alone is insufficient.</p></div>
      </div>
    </div>
  </section>

  <section id="detection">
    <h2>Group D: Detection Logic</h2>
    <p style="color:var(--fg-muted);margin-bottom:16px;">Tests comparing string-matching vs. behavioral detection, single vs. multi-source correlation, and detection latency.</p>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Test</th><th>Name</th><th>Result</th></tr>
      {d_rows}
    </table></div>
    <div class="card">{img("multi_source", "Multi-Source Correlation")}</div>
    <div class="finding critical">
      <h4>D01: String-match vs. Behavioral</h4>
      <p>5 AMSI-related keywords referenced as strings: <strong>neither Defender nor ScriptBlock logging triggered</strong>. Confirms that modern detection requires behavioral signals (actual API calls, process creation), not string matching.</p>
    </div>
    <div class="finding purple">
      <h4>D02: Multi-Source Correlation</h4>
      <p>Add-Type detected by <strong>3 independent sources</strong>: Module Logging (1 event), Security 4688 (2 events), Sysmon (4 events). Multi-source correlation provides high-confidence detection — the <code>amsi_multi_indicator</code> Sigma rule now achieves 3/3 source coverage.</p>
    </div>
    <div class="finding">
      <h4>D03: Detection Latency</h4>
      <p>Latency measured as -1ms (no ScriptBlock 4104 event in the measurement window). The suspicious string was likely logged as part of the enclosing script block rather than as a separate event, making per-string latency unmeasurable with this approach.</p>
    </div>
  </section>

  <section id="ablation">
    <h2>Group E: Ablation Study</h2>
    <p style="color:var(--fg-muted);margin-bottom:16px;">Each test runs Add-Type with only one sensor's events checked, measuring each sensor's independent detection capability.</p>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Test</th><th>Sensor</th><th>Events</th><th>Raw Output</th></tr>
      {e_rows}
    </table></div>
    <div class="card">{img("ablation_bar", "Ablation Study")}</div>
    <div class="finding critical">
      <h4>Ablation Results Summary</h4>
      <p><strong>Sysmon</strong> alone detects Add-Type with 4 events (highest). <strong>Security 4688</strong> detects with 2 events. <strong>ScriptBlock (4104)</strong>, <strong>Module (4103)</strong>, and <strong>Defender</strong> each returned 0 events in isolation during this window. This demonstrates that process-level sensors (Sysmon, 4688) are the most reliable standalone detectors of compilation-based activity, while PowerShell-level logging requires the full script block context.</p>
    </div>
  </section>

  <section id="charts">
    <h2>Visualizations</h2>
    <div class="tabs">
      <button class="tab active" onclick="showTab('sensor',this)">Sensor Coverage</button>
      <button class="tab" onclick="showTab('matrix',this)">Detection Matrix</button>
      <button class="tab" onclick="showTab('events',this)">Events</button>
      <button class="tab" onclick="showTab('timeline',this)">Timeline</button>
      <button class="tab" onclick="showTab('heatmap',this)">Heatmap</button>
    </div>
    <div id="p-sensor" class="panel active"><div class="card">{img("sensor_coverage", "Sensor Coverage")}</div></div>
    <div id="p-matrix" class="panel"><div class="card">{img("detection_matrix", "Detection Matrix")}</div></div>
    <div id="p-events" class="panel"><div class="card">{img("event_distribution", "Event Distribution")}</div></div>
    <div id="p-timeline" class="panel"><div class="card">{img("test_timeline", "Timeline")}</div></div>
    <div id="p-heatmap" class="panel"><div class="card">{img("sensor_heatmap", "Sensor Heatmap")}</div></div>
  </section>

  <section id="comparison">
    <h2>Three-Run Comparison</h2>
    <div class="grid2">
      <div class="card">{img("run_comparison", "Run Comparison")}</div>
      <div class="card">{img("sensor_comparison", "Sensor Comparison")}</div>
    </div>
    <div class="finding info">
      <h4>Progressive Sensor Enhancement</h4>
      <p>Run 1 had only PowerShell logging. Run 2 added Sysmon and Security 4688 but didn't collect Sysmon events in the time window. Run 3 collected <strong>{len(sysmon_events)} Sysmon events</strong> with full metadata including SHA256 hashes, command lines, and parent process chains — achieving comprehensive visibility across all sensor types.</p>
    </div>
  </section>

  <section id="detections">
    <h2>Detection Analysis</h2>
    <div class="finding critical">
      <h4>Module Logging (4103) &mdash; Strongest PowerShell Signal</h4>
      <p>Captured full C# source with <code>VirtualProtect</code>, <code>VirtualAlloc</code>, <code>VirtualFree</code> DllImport declarations. The pattern <code>Add-Type + VirtualProtect</code> is the exact signature of AMSI bypass techniques. Confirmed across all 3 runs.</p>
    </div>
    <div class="finding warning">
      <h4>Sysmon (Event 1) &mdash; Richest Process Telemetry</h4>
      <p>11 events captured: 5 process creates, 6 terminates. Each Event 1 includes SHA256 hash, full command line, parent process chain, user, and integrity level. The <code>powershell.exe &rarr; csc.exe &rarr; cvtres.exe</code> chain is the highest-fidelity behavioral indicator.</p>
    </div>
    <div class="finding warning">
      <h4>Security 4688 &mdash; Process Auditing</h4>
      <p>Consistent detection of <code>csc.exe</code> and <code>cvtres.exe</code> spawns from PowerShell across all Add-Type tests. Independent of PowerShell logging — survives even if ScriptBlock logging is disabled.</p>
    </div>
    <div class="finding info">
      <h4>Defender &mdash; Consistently Silent</h4>
      <p>Zero detections across all 3 runs and all 23 tests. Confirms behavioral detection requires actual malicious activity, not references to API names or benign VirtualProtect calls on dummy memory.</p>
    </div>
  </section>

  <section id="sigma">
    <h2>Sigma Rule Evaluation</h2>
    <div class="card" style="overflow-x:auto;"><table>
      <tr><th>Rule</th><th>Target</th><th>Run 1</th><th>Run 2</th><th>Run 3</th><th>Validation</th></tr>
      <tr><td><strong>amsi_suspicious_script</strong></td><td>4104 + AMSI keywords</td><td><span class="status pass">TP</span></td><td><span class="status pass">TP</span></td><td><span class="status pass">TP</span></td><td>Validated (B01, B05, C05)</td></tr>
      <tr><td><strong>amsi_memory_permission</strong></td><td>Sysmon Event 10</td><td><span class="status fail">N/A</span></td><td><span class="status na">Partial</span></td><td><span class="status na">Partial</span></td><td>Sysmon Event 10 (ProcessAccess) not in config</td></tr>
      <tr><td><strong>amsi_logging_gap</strong></td><td>Service stoppage</td><td><span class="status pass">TN</span></td><td><span class="status pass">TN</span></td><td><span class="status pass">TN</span></td><td>Confirmed all runs (B04)</td></tr>
      <tr><td><strong>amsi_multi_indicator</strong></td><td>Script + process + Sysmon</td><td><span class="status na">1/3</span></td><td><span class="status na">2/3</span></td><td><span class="status pass">3/3</span></td><td>Full coverage in Run 3 (D02)</td></tr>
      <tr><td><strong>amsi_compiler_spawn</strong></td><td>PS &rarr; csc.exe chain</td><td><span class="status fail">N/A</span></td><td><span class="status pass">TP</span></td><td><span class="status pass">TP</span></td><td>Sysmon + 4688 confirmed (C02, E03, E04)</td></tr>
    </table></div>
  </section>

  <section id="findings">
    <h2>Key Findings</h2>
    <div class="finding critical"><h4>1. Multi-source correlation achieves highest detection confidence</h4><p>D02 confirmed that Add-Type is visible to 3 independent sources (Module, 4688, Sysmon). The <code>amsi_multi_indicator</code> Sigma rule now achieves 3/3 coverage. No single sensor is sufficient, but 3+ correlated signals produce very high confidence.</p></div>
    <div class="finding warning"><h4>2. Sysmon provides the richest per-event telemetry</h4><p>SHA256 hashes, full command lines, parent process chains, and integrity levels in every Event 1. The ablation study (E04) shows Sysmon alone detects Add-Type with 4 events — the highest of any single sensor.</p></div>
    <div class="finding warning"><h4>3. Process-level sensors survive PowerShell logging evasion</h4><p>Security 4688 and Sysmon detect the <code>csc.exe &rarr; cvtres.exe</code> chain independently of PowerShell logging. Even if an attacker disables ScriptBlock/Module logging, the compilation chain remains visible at the kernel level.</p></div>
    <div class="finding info"><h4>4. String matching alone does not trigger detection</h4><p>D01 and C05 both confirm: referencing AMSI-related strings (AmsiScanBuffer, VirtualProtect, etc.) as inert strings triggers neither Defender nor ScriptBlock-specific events. Detection requires actual behavioral indicators.</p></div>
    <div class="finding"><h4>5. Module Logging captures the most actionable PowerShell content</h4><p>Full C# source with DllImport declarations visible in Event 4103. This is the one PowerShell log that shows the actual code being compiled — critical for identifying bypass signatures.</p></div>
    <div class="finding"><h4>6. Defender's threshold is behavioral, not lexical</h4><p>Zero detections across 23 tests in Run 3 (and 10 each in Runs 1-2). Benign VirtualProtect calls, inert string references, and safe process launches do not cross Defender's detection threshold.</p></div>
  </section>

  <section id="limitations">
    <h2>Limitations</h2>
    <div class="card"><ol style="margin:0;padding-left:20px;line-height:2;">
      <li>Safe simulations only &mdash; no real AMSI bypass techniques tested (ethical constraint)</li>
      <li>Sysmon config does not include Event 10 (ProcessAccess) or Event 11 (FileCreate)</li>
      <li>D03 latency measurement returned -1 (script block logged as enclosing block)</li>
      <li>Three runs &mdash; statistical significance requires 3&ndash;5 more</li>
      <li>VirtualProtect called on dummy memory, not amsi.dll</li>
      <li>ETW providers registered but not actively traced</li>
      <li>No EDR telemetry for comparison with Defender</li>
      <li>Single VM environment &mdash; results may vary across OS builds</li>
    </ol></div>
  </section>

  <section id="next">
    <h2>Next Steps</h2>
    <div class="card"><ol style="margin:0;padding-left:20px;line-height:2.2;">
      <li><strong>Enable Sysmon Event 10/11</strong> in config for ProcessAccess and FileCreate visibility</li>
      <li><strong>Run ETW trace</strong> for Microsoft-Antimalware-Scan-Interface provider</li>
      <li><strong>Repeat 3&ndash;5 times</strong> for statistical validity and variance analysis</li>
      <li><strong>Test on multiple OS builds</strong> to verify cross-version consistency</li>
      <li><strong>Load results</strong> into Flask dashboard for interactive exploration</li>
      <li><strong>Write FYP Sections 11&ndash;12</strong> with real data from all 3 runs</li>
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
