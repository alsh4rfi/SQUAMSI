"""Additional figures for the extended report. Live-campaign charts are computed
from results/live/*.json; platform charts quote values stored in data/platform.sqlite."""
import glob
import json
import os
import sqlite3

import matplotlib.pyplot as plt

from figures import (AQUA, AXIS, BLUE, FILL_A, FILL_B, FILL_N, FILL_O, GRID, HERE, INK, INK2, LIVE, MUTED,
                     ORANGE, YELLOW, arrow, box, canvas, save)

REPO = HERE.parent.parent / "AMSI-FYP"
GREY = "#d9d8d2"
LBLUE = "#b7d3f6"


def live_runs():
    out = []
    for f in glob.glob(str(LIVE / "*.json")):
        d = json.load(open(f, encoding="utf-8-sig"))
        det = d["detections"]
        alerts = det.get("defenderAlerts") or []
        out.append({
            "tag": os.path.basename(f).rsplit("_run", 1)[0], "ts": d["metadata"]["timestamp"],
            "ms": d["bypassResult"]["durationMs"],
            "sysmon": len(det.get("sysmonEvents") or []), "sbl": len(det.get("scriptBlockLogs") or []),
            "etw": len(det.get("etwEvents") or []),
            "new": sum(1 for a in alerts if str(a.get("eventId")) in ("1116", "1117")),
            "hist": sum(1 for a in alerts if a.get("source") == "MpThreatDetection"),
            "steps": len(d["bypassResult"].get("steps") or []),
        })
    return sorted(out, key=lambda r: r["ts"])


# ------------------------------------------------------------- diagrams
def d_gantt():
    fig, ax = plt.subplots(figsize=(7.6, 3.6))
    rows = [("Literature review, lab setup, ethics planning", 1, 2, BLUE),
            ("Baseline, telemetry capture, measurement pipeline", 3, 4, BLUE),
            ("Modified variant: design and first iteration", 5, 6, ORANGE),
            ("Iteration: modify, re-test, measure", 7, 8, ORANGE),
            ("Final iteration and full measurement", 9, 10, ORANGE),
            ("Comparative evaluation and detection rules", 11, 12, AQUA),
            ("Report, poster and demonstration", 13, 14, GREY)]
    for i, (name, a, b, c) in enumerate(rows[::-1]):
        ax.barh(i, b - a + 1, left=a - 0.5, color=c, height=0.55)
        ax.text(0.3, i, name, ha="right", va="center", fontsize=8.6, color=INK)
    ax.set_yticks([])
    ax.set_xticks(range(1, 15))
    ax.set_xlim(0.5, 14.5)
    ax.set_xlabel("Semester week")
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    save(fig, "fig_gantt")


def d_amsi_sequence():
    fig, ax = canvas(8.6, 4.4)
    xs = {"host": 1.3, "amsi": 4.3, "prov": 7.3}
    for k, t, fc, ec in (("host", "Script host\n(PowerShell)", FILL_B, BLUE), ("amsi", "amsi.dll", FILL_N, AXIS),
                         ("prov", "Provider\n(Defender)", FILL_A, AQUA)):
        box(ax, xs[k] - 0.9, 3.7, 1.8, 0.6, t, fc=fc, ec=ec, fs=8.8)
        ax.plot([xs[k], xs[k]], [0.2, 3.7], color=AXIS, lw=1, ls="--")
    msgs = [("host", "amsi", "AmsiInitialize(application name)", 3.3), ("amsi", "host", "context handle", 2.95),
            ("host", "amsi", "AmsiOpenSession(context)", 2.5), ("host", "amsi", "AmsiScanBuffer(context, buffer, session)", 2.05),
            ("amsi", "prov", "IAntimalwareProvider::Scan(stream)", 1.7), ("prov", "amsi", "AMSI_RESULT", 1.35),
            ("amsi", "host", "HRESULT and result value", 1.0), ("host", "amsi", "AmsiCloseSession", 0.55)]
    for a, b, t, y in msgs:
        arrow(ax, (xs[a], y), (xs[b], y), t, off=(0, 0.14), fs=8)
    ax.text(4.55, 0.12, "The host blocks the content\nonly if the result value\nreaches the malware threshold.", fontsize=7.8, color=INK2, va="bottom")
    save(fig, "fig_amsi_sequence")


def d_attack_flow():
    fig, ax = canvas(8.8, 3.2)
    steps = [("Compile helper\ncode (Add-Type)", "4103, Sysmon 1,\nDefender"), ("Locate amsi.dll\nand the function", "4104 text,\nAPI monitoring"),
             ("Change page\nprotection", "API or kernel\nmonitoring"), ("Overwrite function\nprologue", "Memory integrity\nchecks"),
             ("Later scans return\nan error", "AMSI ETW\nprovider")]
    for i, (s, o) in enumerate(steps):
        x = 0.15 + i * 1.74
        box(ax, x, 1.75, 1.5, 0.95, s, fc=FILL_O, ec=ORANGE, fs=8.4)
        box(ax, x, 0.35, 1.5, 0.85, o, fc=FILL_A, ec=AQUA, fs=8)
        ax.plot([x + 0.75, x + 0.75], [1.2, 1.75], color=MUTED, lw=0.9, ls=":")
        if i < 4:
            arrow(ax, (x + 1.5, 2.22), (x + 1.74, 2.22))
    ax.text(0.15, 2.95, "Step of the published technique", fontsize=8.6, color=INK2)
    ax.text(0.15, 0.05, "Where a defender can observe it", fontsize=8.6, color=INK2)
    save(fig, "fig_attack_flow")


def d_taxonomy():
    fig, ax = canvas(8.8, 3.7)
    box(ax, 3.3, 2.95, 2.2, 0.6, "AMSI bypass families", fc=FILL_N, bold=True)
    fams = [("Patch amsi.dll\nfunctions", "AmsiScanBuffer,\nAmsiOpenSession\n(this project)", FILL_O, ORANGE),
            ("Patch the\nprovider", "Provider scan\nroutine [5], [6]", FILL_N, AXIS),
            ("Patchless", "Hardware breakpoint\nwith VEH [7], [8]", FILL_N, AXIS),
            ("Engine state", "Reflection on the\nhost's AMSI fields", FILL_N, AXIS),
            ("Avoid the\nscan", "Downgrade or\nunsupported host", FILL_N, AXIS)]
    for i, (h, t, fc, ec) in enumerate(fams):
        x = 0.1 + i * 1.75
        box(ax, x, 1.65, 1.55, 0.7, h, fc=fc, ec=ec, fs=8.6, bold=True)
        box(ax, x, 0.35, 1.55, 0.95, t, fc="#ffffff", ec=ec, fs=8)
        arrow(ax, (4.4, 2.95), (x + 0.78, 2.35))
        ax.plot([x + 0.78, x + 0.78], [1.3, 1.65], color=AXIS, lw=1)
    save(fig, "fig_taxonomy")


def d_lab_setup():
    fig, ax = canvas(8.8, 3.6)
    box(ax, 0.2, 1.3, 2.2, 1.2, "Analysis workstation\n\nplatform, dashboard,\nrule files", fc=FILL_B, ec=BLUE)
    ax.add_patch(plt.Rectangle((3.6, 0.3), 5.0, 3.0, fc="#fbfbfa", ec=AXIS, ls="--", lw=1))
    ax.text(3.75, 3.05, "Lab VM: amsi-lab-vm, Windows 11 build 10.0.26300", fontsize=8.8, fontweight="bold", color=INK2)
    box(ax, 3.8, 1.75, 1.9, 0.95, "PowerShell 5.1\nrunner + harness", fc=FILL_O, ec=ORANGE)
    box(ax, 6.3, 2.15, 2.1, 0.6, "Microsoft Defender", fc=FILL_A, ec=AQUA)
    box(ax, 6.3, 1.4, 2.1, 0.6, "PowerShell logs\n4103, 4104", fc=FILL_A, ec=AQUA, fs=8.4)
    box(ax, 6.3, 0.65, 2.1, 0.6, "Sysmon service", fc=FILL_A, ec=AQUA)
    box(ax, 3.8, 0.55, 1.9, 0.7, "Result JSON\nfiles", fc=FILL_N)
    for y in (2.45, 1.7, 0.95):
        arrow(ax, (6.3, y), (5.7, 2.1 if y > 1 else 1.9))
    arrow(ax, (4.75, 1.75), (4.75, 1.25))
    arrow(ax, (2.4, 2.1), (3.8, 2.3))
    ax.text(2.95, 2.75, "remote\ndesktop", ha="center", fontsize=8, color=INK2)
    arrow(ax, (3.8, 0.9), (2.4, 1.6))
    ax.text(2.95, 0.55, "results\ncopied out", ha="center", fontsize=8, color=INK2)
    save(fig, "fig_lab_setup")


def d_er():
    fig, ax = canvas(8.8, 4.6)
    T = {"runs": (0.2, 3.4, "runs\nkind, provenance,\ndataset SHA-256"), "executions": (3.1, 3.4, "executions\nexperiment x run,\nUTC window"),
         "experiments": (6.3, 3.4, "experiments\nhypothesis,\nground truth"), "events": (0.2, 1.75, "events\nsensor, code, PID,\nprovenance, raw pointer"),
         "observations": (3.1, 1.75, "observations\nexecution x sensor,\nfive states"), "sensors": (6.3, 1.75, "sensors\nchannel, event IDs"),
         "detections": (0.2, 0.15, "detections\nrule match, supporting\nevent IDs"), "outcomes": (3.1, 0.15, "outcomes\nanalysis x execution\nx scope"),
         "analyses": (6.3, 0.15, "analyses\nimmutable, versioned,\ninput hash")}
    for k, (x, y, t) in T.items():
        box(ax, x, y, 2.3, 0.95, t, fc=FILL_B if k in ("events", "detections", "outcomes", "observations") else FILL_N,
            ec=BLUE if k in ("events", "detections", "outcomes", "observations") else AXIS, fs=8.3)
    def link(a, b, lab=""):
        xa, ya, _ = T[a]
        xb, yb, _ = T[b]
        if abs(ya - yb) < 0.1:
            p, q = (xa + 2.3, ya + 0.47), (xb, yb + 0.47)
            if xa > xb:
                p, q = (xa, ya + 0.47), (xb + 2.3, yb + 0.47)
        else:
            p, q = (xa + 1.15, ya), (xb + 1.15, yb + 0.95)
            if ya < yb:
                p, q = (xa + 1.15, ya + 0.95), (xb + 1.15, yb)
        arrow(ax, p, q, lab, fs=7.5)
    link("runs", "executions", "1..n")
    link("experiments", "executions", "1..n")
    link("runs", "events", "1..n")
    link("executions", "observations", "1..n")
    link("sensors", "observations", "1..n")
    link("events", "detections", "n..m")
    link("analyses", "outcomes", "1..n")
    link("detections", "outcomes")
    link("observations", "outcomes")
    save(fig, "fig_er")


def d_outcome_states():
    fig, ax = canvas(8.8, 3.5)
    ax.text(1.2, 3.25, "Observation state\n(execution x sensor)", ha="center", fontsize=8.6, color=INK2)
    for i, (t, fc, ec) in enumerate([("observed", FILL_B, BLUE), ("not observed", FILL_B, BLUE), ("missing", FILL_N, AXIS),
                                     ("unverified", FILL_N, AXIS), ("not applicable", FILL_N, AXIS)]):
        box(ax, 0.2, 2.35 - i * 0.55, 2.0, 0.42, t, fc=fc, ec=ec, fs=8.6)
    box(ax, 3.3, 1.85, 2.0, 0.9, "Rules evaluable?\nall required sensors\nhave data", fc="#ffffff", ec=INK2, fs=8.3)
    box(ax, 3.3, 0.35, 2.0, 0.8, "Excluded and listed\nwith the reason", fc=FILL_N, fs=8.4)
    arrow(ax, (2.2, 2.56), (3.3, 2.45))
    arrow(ax, (2.2, 2.01), (3.3, 2.2))
    for y in (1.46, 0.91, 0.36):
        arrow(ax, (2.2, y), (3.3, 0.75))
    arrow(ax, (4.3, 1.85), (4.3, 1.15), "no", off=(0.2, 0))
    ax.text(7.4, 3.25, "Classification against\nground truth", ha="center", fontsize=8.6, color=INK2)
    for i, (t, fc, ec) in enumerate([("TP: positive, rule matched", FILL_A, AQUA), ("FN: positive, no match", FILL_O, ORANGE),
                                     ("FP: negative, rule matched", FILL_O, ORANGE), ("TN: negative, no match", FILL_A, AQUA)]):
        box(ax, 6.2, 2.35 - i * 0.6, 2.4, 0.45, t, fc=fc, ec=ec, fs=8.3)
        arrow(ax, (5.3, 2.3), (6.2, 2.57 - i * 0.6))
    ax.text(5.72, 2.75, "yes", fontsize=8, color=INK2)
    save(fig, "fig_outcome_states")


def d_pipeline():
    fig, ax = canvas(8.8, 2.6)
    st = ["Preflight\nchecks", "Environment\nverification", "Experiment\npreparation", "Execution\n(replay)", "Telemetry\ncollection",
          "Event\nnormalisation", "Correlation", "Detection\nanalysis", "Statistical\nprocessing", "Evidence\ngeneration"]
    for i, t in enumerate(st):
        r, c = divmod(i, 5)
        x = 0.15 + c * 1.74
        y = 1.45 - r * 1.15
        box(ax, x, y, 1.5, 0.8, f"{i + 1}. {t}", fc=FILL_B if i >= 5 else FILL_N, ec=BLUE if i >= 5 else AXIS, fs=8.3)
        if c < 4:
            arrow(ax, (x + 1.5, y + 0.4), (x + 1.74, y + 0.4))
    arrow(ax, (7.86, 1.45), (0.9, 1.1), rad=0.0)
    save(fig, "fig_pipeline")


def d_provenance():
    fig, ax = canvas(8.8, 2.7)
    cls = [("Observed", "Read from a Windows\nevent channel on\nthe lab VM", FILL_A, AQUA), ("Synthetic", "Fabricated by a harness\nor the platform and\nlabelled", FILL_O, ORANGE),
           ("Derived", "Observed event after\na profile transformation", FILL_B, BLUE), ("Live", "Read from the local\nmachine by the opt-in\ncollector", FILL_N, AXIS),
           ("Computed", "Calculated by code\nfrom the classes\nto the left", FILL_N, AXIS)]
    for i, (h, t, fc, ec) in enumerate(cls):
        x = 0.15 + i * 1.74
        box(ax, x, 0.85, 1.6, 1.1, t, fc=fc, ec=ec, fs=7.2)
        ax.text(x + 0.8, 2.2, h, ha="center", fontsize=9.3, fontweight="bold")
    ax.text(4.4, 0.35, "Only observed data enters a measured rate. Every event, run and detection carries its class.", ha="center", fontsize=8.5, color=INK2)
    save(fig, "fig_provenance")


def d_api_layers():
    fig, ax = canvas(8.8, 3.3)
    layers = [("Browser client", "ES modules, ECharts, 15 pages", FILL_A, AQUA, 2.55),
              ("JSON API  /api/v1", "43 routes: read, paginate, export, jobs", FILL_B, BLUE, 1.75),
              ("arp package", "ingest, detection, correlation, analysis, stats, evidence, reports", FILL_B, BLUE, 0.95),
              ("Storage", "SQLite database, raw run folders (read-only), rule files", FILL_N, AXIS, 0.15)]
    for h, t, fc, ec, y in layers:
        box(ax, 1.2, y, 6.4, 0.62, f"{h}:  {t}", fc=fc, ec=ec, fs=8.8)
    for y in (2.55, 1.75, 0.95):
        arrow(ax, (4.4, y), (4.4, y - 0.18))
    save(fig, "fig_api_layers")


# --------------------------------------------------------------- charts
def c_events_per_run(runs):
    fig, ax = plt.subplots(figsize=(7.4, 3.6))
    x = range(1, len(runs) + 1)
    ax.bar([i - 0.2 for i in x], [r["sysmon"] for r in runs], width=0.4, color=BLUE, label="Sysmon events")
    ax.bar([i + 0.2 for i in x], [min(r["sbl"], 10) for r in runs], width=0.4, color=ORANGE, label="Script blocks logged (capped at 10)")
    ax.text(1.2, 10.2, "37", ha="center", fontsize=8, color=INK2)
    ax.set_xlabel("Run, in the order executed")
    ax.set_ylabel("New events collected")
    ax.set_ylim(0, 11.5)
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.14), fontsize=8.5)
    save(fig, "fig_events_per_run")


def c_defender_history(runs):
    fig, ax = plt.subplots(figsize=(7.4, 3.5))
    x = list(range(1, len(runs) + 1))
    ax.bar(x, [r["hist"] for r in runs], color=GREY, width=0.7, label="Entries returned by the threat history query")
    ax.bar(x, [r["new"] for r in runs], color=BLUE, width=0.7, label="New 1116/1117 events in this run")
    ax.set_xlabel("Run, in the order executed")
    ax.set_ylabel("Count per result file")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper left", fontsize=8.5)
    save(fig, "fig_defender_history")


def c_platform_outcomes():
    fig, ax = plt.subplots(figsize=(7.0, 1.6))
    parts = [("True positive", 1, BLUE), ("False negative", 3, LBLUE), ("False positive", 1, ORANGE), ("True negative", 4, AQUA),
             ("Unverified", 12, GREY), ("Synthetic only", 1, YELLOW), ("Not applicable", 1, "#efeee9")]
    left = 0
    for lab, v, c in parts:
        ax.barh(0, v, left=left, color=c, edgecolor="#ffffff", linewidth=2, label=f"{lab} ({v})")
        ax.text(left + v / 2, 0, str(v), ha="center", va="center", fontsize=9, color="#ffffff" if c in (BLUE, ORANGE, AQUA) else INK)
        left += v
    ax.set_xlim(0, 23)
    ax.set_yticks([])
    ax.set_xlabel("Executions in platform Run 3 (n = 23)")
    ax.spines["left"].set_visible(False)
    ax.legend(frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.5), fontsize=8.2)
    save(fig, "fig_platform_outcomes")


def c_observations():
    c = sqlite3.connect(str(REPO / "data" / "platform.sqlite"))
    rows = c.execute("select sensor_id,state,count(*) from observations where run_id='run_20261026_054313' group by 1,2").fetchall()
    sensors = [("ps_4104", "PowerShell 4104"), ("ps_4103", "PowerShell 4103"), ("sec_4688", "Security 4688"), ("sysmon", "Sysmon"),
               ("defender", "Defender"), ("etw_amsi", "AMSI ETW"), ("etw_kernel", "Kernel-Audit ETW")]
    states = [("observed", "Observed", BLUE), ("not_observed", "Not observed", LBLUE), ("unverified", "Unverified", YELLOW),
              ("missing", "Missing", GREY), ("not_applicable", "Not applicable", "#efeee9")]
    d = {(s, st): n for s, st, n in rows}
    fig, ax = plt.subplots(figsize=(7.2, 3.5))
    left = [0] * len(sensors)
    for key, lab, col in states:
        vals = [d.get((s, key), 0) for s, _ in sensors]
        ax.barh([n for _, n in sensors], vals, left=left, color=col, edgecolor="#ffffff", linewidth=1.5, label=lab, height=0.6)
        left = [a + b for a, b in zip(left, vals)]
    ax.invert_yaxis()
    ax.set_xlim(0, 23)
    ax.set_xlabel("Executions (n = 23)")
    ax.tick_params(axis="y", length=0)
    ax.legend(frameon=False, ncol=5, loc="upper center", bbox_to_anchor=(0.45, 1.16), fontsize=8)
    save(fig, "fig_observations")


def c_profiles():
    fig, ax = plt.subplots(figsize=(7.0, 3.4))
    names = ["Baseline", "VAR-A\nidentity", "VAR-B\nno script text", "VAR-C\nno Sysmon", "VAR-D\nshift + relabel", "VAR-E\nno Sysmon,\nenhanced corr."]
    det, ev = [9, 9, 4, 5, 3, 7], [23, 23, 23, 12, 23, 12]
    x = range(6)
    ax.bar([i - 0.2 for i in x], ev, width=0.4, color=GREY, label="Events available to the detector")
    ax.bar([i + 0.2 for i in x], det, width=0.4, color=BLUE, label="Rule detections")
    for i in x:
        ax.text(i - 0.2, ev[i] + 0.4, str(ev[i]), ha="center", fontsize=8.5)
        ax.text(i + 0.2, det[i] + 0.4, str(det[i]), ha="center", fontsize=8.5)
    ax.set_xticks(list(x), names, fontsize=8)
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 27)
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.14), fontsize=8.5)
    save(fig, "fig_profiles")


def c_rule_hits():
    fig, ax = plt.subplots(figsize=(7.0, 3.3))
    rules = ["001 keyword", "002 process access", "003 log service", "004 correlated", "005 protection change", "006 reflection",
             "007 compiler", "009 sequence", "010 variant text"]
    tp = [1, 0, 0, 1, 1, 0, 1, 1, 0]
    fp = [1, 0, 0, 0, 0, 0, 1, 0, 0]
    ax.barh(rules, tp, color=BLUE, height=0.55, label="Matched the simulated scenario (B02)")
    ax.barh(rules, fp, left=tp, color=ORANGE, height=0.55, label="Matched a benign control (A04)")
    ax.invert_yaxis()
    ax.set_xlim(0, 3)
    ax.set_xticks([0, 1, 2])
    ax.set_xlabel("Executions matched, platform Run 3")
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(frameon=False, loc="lower right", fontsize=8.3)
    save(fig, "fig_rule_hits")


def c_conversion():
    j = json.load(open(REPO / "detection-rules" / "converted" / "index.json", encoding="utf-8"))
    rules = sorted(j["rules"])
    targets = [("splunk", "Splunk"), ("elastic", "Elastic"), ("kql", "KQL")]
    fig, ax = plt.subplots(figsize=(6.6, 2.5))
    for i, r in enumerate(rules):
        for k, (t, _) in enumerate(targets):
            ok = j["rules"][r]["conversions"][t]["ok"]
            ax.add_patch(plt.Rectangle((i + 0.06, 2 - k + 0.08), 0.88, 0.84, fc=BLUE if ok else "#ffffff", ec=AXIS, lw=1))
            ax.text(i + 0.5, 2 - k + 0.5, "ok" if ok else "fail", ha="center", va="center", fontsize=8, color="#ffffff" if ok else INK2)
    ax.set_xlim(0, len(rules))
    ax.set_ylim(0, 3)
    ax.set_xticks([i + 0.5 for i in range(len(rules))], [r[-3:] for r in rules])
    ax.set_yticks([2.5, 1.5, 0.5], [n for _, n in targets])
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xlabel("Sigma rule (squ-amsi-...)")
    save(fig, "fig_conversion")
    print("conversion totals", {t: sum(j["rules"][r]["conversions"][t]["ok"] for r in rules) for t, _ in targets})


def c_module_loc():
    files = {os.path.basename(f)[:-3]: sum(1 for _ in open(f, encoding="utf-8")) for f in glob.glob(str(REPO / "arp" / "*.py"))}
    files["dashboard/api"] = sum(1 for _ in open(REPO / "dashboard" / "api.py", encoding="utf-8"))
    items = sorted(((k, v) for k, v in files.items() if not k.startswith("__") and k != "paths"), key=lambda t: t[1])
    fig, ax = plt.subplots(figsize=(6.8, 4.0))
    ax.barh([k for k, _ in items], [v for _, v in items], color=BLUE, height=0.6)
    for i, (_, v) in enumerate(items):
        ax.text(v + 12, i, str(v), va="center", fontsize=8.3)
    ax.set_xlabel("Lines of Python")
    ax.set_xlim(0, 1450)
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    save(fig, "fig_module_loc")
    print("arp total lines", sum(v for k, v in files.items() if k != "dashboard/api"))


def c_tests():
    fig, ax = plt.subplots(figsize=(6.8, 2.9))
    suites = ["Library layer", "API and safety", "Engines", "Research pipeline", "Browser", "Ingestion and parsing"]
    total = [241, 74, 55, 32, 26, 21]
    ax.barh(suites, total, color=BLUE, height=0.55)
    for i, v in enumerate(total):
        ax.text(v + 3, i, str(v), va="center", fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 270)
    ax.set_xlabel("Automated tests (450 in total, 7 December 2026)")
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    save(fig, "fig_tests")


if __name__ == "__main__":
    R = live_runs()
    assert len(R) == 39
    for f in (d_gantt, d_amsi_sequence, d_attack_flow, d_taxonomy, d_lab_setup, d_er, d_outcome_states, d_pipeline,
              d_provenance, d_api_layers, c_platform_outcomes, c_observations, c_profiles, c_rule_hits, c_conversion,
              c_module_loc, c_tests):
        f()
    c_events_per_run(R)
    c_defender_history(R)
    json.dump(R, open(HERE / "live_runs.json", "w"), indent=1)
    print([(r["tag"][:14], r["new"], r["hist"], r["sysmon"], r["sbl"], r["steps"]) for r in R])
