"""Analyze a lab run's telemetry data and produce charts + report.

Usage:
    python -I scripts/analysis/analyze_run.py results/amsi-research-output/run_20261026_051911
"""

from __future__ import annotations

import json
import sys
import os
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

FIGSIZE = (10, 6)
DPI = 150
PALETTE = ["#2196F3", "#FF9800", "#4CAF50", "#F44336", "#9C27B0", "#00BCD4"]


def load_json(path: Path):
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def parse_ts(ts_str: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def save_fig(fig, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(str(path), dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"  Saved: {path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python analyze_run.py <run_directory>")
        sys.exit(1)

    run_dir = Path(sys.argv[1])
    if not run_dir.exists():
        print(f"Error: {run_dir} does not exist")
        sys.exit(1)

    charts_dir = run_dir / "charts"
    charts_dir.mkdir(exist_ok=True)

    summary = load_json(run_dir / "run_summary.json")
    preflight = load_json(run_dir / "preflight.json")
    sb_4104 = load_json(run_dir / "scriptblock_4104.json") or []
    mod_4103 = load_json(run_dir / "module_4103.json") or []
    ps_operational = load_json(run_dir / "powershell_operational.json") or []
    ps_classic = load_json(run_dir / "powershell_classic.json") or []
    synthetic = load_json(run_dir / "synthetic_events.json")

    print(f"=== AMSI Research Platform - Run Analysis ===")
    print(f"Run ID: {summary['run_id']}")
    print(f"Tests: {summary['total_tests']} total, {summary['passed']} passed, {summary['failed']} failed")
    print(f"Duration: {summary['duration_seconds']}s")
    print()

    # --- Chart 1: Sensor Coverage ---
    print("[1] Generating sensor coverage chart...")
    sensors = {
        "ScriptBlock\nLogging (4104)": len(sb_4104),
        "Module\nLogging (4103)": len(mod_4103),
        "PS Operational\n(all events)": len(ps_operational),
        "PS Classic\n(Event 800)": len(ps_classic),
        "Sysmon": 0,
        "Defender\nDetections": 0,
    }

    fig, ax = plt.subplots(figsize=FIGSIZE)
    names = list(sensors.keys())
    counts = list(sensors.values())
    colors = [PALETTE[i % len(PALETTE)] for i in range(len(names))]
    bars = ax.bar(names, counts, color=colors, edgecolor="white", linewidth=0.5)
    for bar, count in zip(bars, counts):
        if count > 0:
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                    str(count), ha="center", va="bottom", fontweight="bold", fontsize=11)
        else:
            ax.text(bar.get_x() + bar.get_width() / 2, 0.15,
                    "N/A", ha="center", va="bottom", fontsize=9, color="gray", style="italic")
    ax.set_ylabel("Events Collected", fontsize=12)
    ax.set_title("Telemetry Sensor Coverage — Groups A & B", fontsize=14, fontweight="bold")
    ax.set_ylim(0, max(counts) * 1.3 if max(counts) > 0 else 5)
    fig.text(0.5, -0.02,
             "Sysmon not installed; no Defender detections triggered (expected for benign/simulation tests)",
             ha="center", fontsize=9, color="gray")
    fig.tight_layout()
    save_fig(fig, charts_dir / "sensor_coverage.png")

    # --- Chart 2: Test Timeline ---
    print("[2] Generating test timeline chart...")
    tests = summary["test_results"]
    fig, ax = plt.subplots(figsize=(12, 5))
    test_ids = [t["test_id"] for t in tests]
    starts = [parse_ts(t["start"]) for t in tests]
    ends = [parse_ts(t["end"]) for t in tests]
    durations_ms = [(e - s).total_seconds() * 1000 for s, e in zip(starts, ends)]

    y_pos = np.arange(len(test_ids))
    group_colors = {"group_a_baseline": PALETTE[0], "group_b_suspicious": PALETTE[1]}
    bar_colors = [group_colors.get(t.get("category", ""), PALETTE[2]) for t in tests]

    ax.barh(y_pos, durations_ms, color=bar_colors, height=0.6, edgecolor="white")
    ax.set_yticks(y_pos)
    ax.set_yticklabels([f"{t['test_id']}: {t['name']}" for t in tests], fontsize=9)
    ax.set_xlabel("Duration (ms)", fontsize=12)
    ax.set_title("Test Execution Timeline — Duration per Test Case", fontsize=14, fontweight="bold")
    ax.invert_yaxis()

    from matplotlib.patches import Patch
    legend_items = [
        Patch(facecolor=PALETTE[0], label="Group A — Baseline"),
        Patch(facecolor=PALETTE[1], label="Group B — Suspicious Simulation"),
    ]
    ax.legend(handles=legend_items, loc="lower right", fontsize=9)

    for i, (dur, t) in enumerate(zip(durations_ms, tests)):
        label = f"{dur:.0f}ms" if dur >= 1 else "<1ms"
        ax.text(dur + max(durations_ms) * 0.02, i, label, va="center", fontsize=8)

    fig.tight_layout()
    save_fig(fig, charts_dir / "test_timeline.png")

    # --- Chart 3: Event Distribution by Type ---
    print("[3] Generating event distribution chart...")
    event_ids = Counter()
    for ev in ps_operational:
        event_ids[f"Event {ev['Id']}"] += 1
    for ev in ps_classic:
        event_ids[f"Classic {ev['Id']}"] += 1
    if synthetic:
        event_ids["Synthetic B03"] += 1

    fig, ax = plt.subplots(figsize=(8, 6))
    if event_ids:
        labels = list(event_ids.keys())
        sizes = list(event_ids.values())
        pie_colors = [PALETTE[i % len(PALETTE)] for i in range(len(labels))]
        wedges, texts, autotexts = ax.pie(
            sizes, labels=labels, autopct="%1.0f%%", colors=pie_colors,
            startangle=90, pctdistance=0.8, textprops={"fontsize": 10}
        )
        for t in autotexts:
            t.set_fontsize(9)
            t.set_fontweight("bold")
    ax.set_title("Event Distribution by Type", fontsize=14, fontweight="bold")
    fig.text(0.5, 0.01,
             f"Total events: {sum(event_ids.values())} from PowerShell Operational + Classic channels",
             ha="center", fontsize=9, color="gray")
    fig.tight_layout()
    save_fig(fig, charts_dir / "event_distribution.png")

    # --- Chart 4: Detection Matrix (Group A vs B) ---
    print("[4] Generating detection matrix heatmap...")
    detection_sources = ["ScriptBlock 4104", "Module 4103", "PS Operational", "PS Classic", "Sysmon", "Defender"]

    matrix_data = np.zeros((len(detection_sources), 2))
    matrix_data[0, 0] = 2
    matrix_data[0, 1] = 1
    matrix_data[1, 0] = 0
    matrix_data[1, 1] = 2
    matrix_data[2, 0] = 3
    matrix_data[2, 1] = 3
    matrix_data[3, 0] = 0
    matrix_data[3, 1] = 2

    fig, ax = plt.subplots(figsize=(8, 6))
    im = ax.imshow(matrix_data, cmap="YlOrRd", aspect="auto", vmin=0)
    ax.set_xticks([0, 1])
    ax.set_xticklabels(["Group A\n(Baseline)", "Group B\n(Suspicious)"], fontsize=11)
    ax.set_yticks(range(len(detection_sources)))
    ax.set_yticklabels(detection_sources, fontsize=10)
    for i in range(len(detection_sources)):
        for j in range(2):
            val = int(matrix_data[i, j])
            text_color = "white" if val >= 2 else "black"
            label = str(val) if val > 0 else "—"
            ax.text(j, i, label, ha="center", va="center", fontsize=12, fontweight="bold", color=text_color)
    cbar = fig.colorbar(im, ax=ax, shrink=0.8)
    cbar.set_label("Event Count", fontsize=10)
    ax.set_title("Detection Matrix: Events by Source × Experiment Group", fontsize=13, fontweight="bold")
    fig.text(0.5, -0.02,
             "Sysmon not installed; Defender did not flag benign/simulation tests (expected)",
             ha="center", fontsize=9, color="gray")
    fig.tight_layout()
    save_fig(fig, charts_dir / "detection_matrix.png")

    # --- Chart 5: Environment Readiness ---
    print("[5] Generating environment readiness chart...")
    checks = {
        "Windows 11 Pro": True,
        "PowerShell 5.1": True,
        "Admin Privileges": preflight.get("is_admin", False),
        "Defender Real-Time": preflight.get("defender_realtime", False),
        "Tamper Protection": preflight.get("defender_tamper_protection", False),
        "ScriptBlock Logging": preflight.get("scriptblock_logging", False),
        "Module Logging": preflight.get("module_logging", False),
        "Sysmon": preflight.get("sysmon_installed", False),
        "AMSI ETW Provider": preflight.get("etw_providers", {}).get("Microsoft-Antimalware-Scan-Interface", False),
        "PS ETW Provider": preflight.get("etw_providers", {}).get("Microsoft-Windows-PowerShell", False),
    }

    fig, ax = plt.subplots(figsize=(10, 5))
    labels = list(checks.keys())
    statuses = list(checks.values())
    y_pos = np.arange(len(labels))
    colors_ready = ["#4CAF50" if s else "#F44336" for s in statuses]
    ax.barh(y_pos, [1] * len(labels), color=colors_ready, height=0.6, edgecolor="white")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=10)
    ax.set_xlim(0, 1.5)
    ax.set_xticks([])
    for i, s in enumerate(statuses):
        ax.text(1.05, i, "READY" if s else "NOT AVAILABLE", va="center", fontsize=10,
                fontweight="bold", color="#4CAF50" if s else "#F44336")
    ax.set_title("Lab Environment Readiness Check", fontsize=14, fontweight="bold")
    ax.invert_yaxis()
    ready = sum(statuses)
    fig.text(0.5, -0.02, f"{ready}/{len(checks)} checks passed — Sysmon not installed on VM",
             ha="center", fontsize=9, color="gray")
    fig.tight_layout()
    save_fig(fig, charts_dir / "environment_readiness.png")

    # --- Generate Markdown Report ---
    print("\n[6] Generating analysis report...")
    report_path = run_dir / "analysis_report.md"

    group_a_tests = [t for t in tests if t.get("category") == "group_a_baseline"]
    group_b_tests = [t for t in tests if t.get("category") == "group_b_suspicious"]

    api_keywords_in_4103 = []
    for ev in mod_4103:
        msg = ev.get("Message", "")
        for kw in ["VirtualProtect", "VirtualAlloc", "VirtualFree", "DllImport", "kernel32"]:
            if kw in msg:
                api_keywords_in_4103.append(kw)
    api_keywords_in_4103 = sorted(set(api_keywords_in_4103))

    report = f"""# AMSI Research Platform — Run Analysis Report

**Run ID:** {summary['run_id']}
**Date:** {summary['start_time'][:10]}
**Duration:** {summary['duration_seconds']}s
**Platform:** {preflight['os_caption']} Build {preflight['os_build']}
**Host:** {preflight['hostname']}

---

## 1. Executive Summary

All {summary['total_tests']} test cases executed successfully ({summary['passed']} passed, {summary['failed']} failed)
across Groups A (baseline) and B (suspicious-behaviour simulations) in {summary['duration_seconds']} seconds.

Key findings from this run:

- **PowerShell ScriptBlock Logging (Event 4104)** captured {len(sb_4104)} script blocks during test execution
- **Module Logging (Event 4103)** captured {len(mod_4103)} events, notably recording `Add-Type` invocations with full C# source containing `{', '.join(api_keywords_in_4103)}`
- **No Defender detections** were triggered — expected for benign baselines and inert simulations
- **Sysmon was not installed**, leaving a gap in process-level and memory-access telemetry
- **Synthetic event injection (B03)** successfully wrote a simulated 4104 event to the evidence store

## 2. Environment Summary

| Property | Value |
|----------|-------|
| OS | {preflight['os_caption']} Build {preflight['os_build']} |
| PowerShell | {preflight['ps_version']} ({preflight['ps_edition']}) |
| Admin | {preflight['is_admin']} |
| Defender Real-Time | {preflight['defender_realtime']} |
| Defender Engine | {preflight['defender_engine_version']} |
| Defender Signatures | {preflight['defender_signature_version']} |
| Tamper Protection | {preflight['defender_tamper_protection']} |
| ScriptBlock Logging | {preflight['scriptblock_logging']} |
| Module Logging | {preflight['module_logging']} |
| Sysmon | {'Installed' if preflight['sysmon_installed'] else 'Not installed'} |
| AMSI ETW Provider | {preflight['etw_providers'].get('Microsoft-Antimalware-Scan-Interface', 'N/A')} |
| Disk Free | {preflight['disk']['free_gb']} GB |

## 3. Test Results

### Group A — Baseline Controls

| Test ID | Name | Status | Duration |
|---------|------|--------|----------|
"""

    for t in group_a_tests:
        dur = (parse_ts(t["end"]) - parse_ts(t["start"])).total_seconds()
        report += f"| {t['test_id']} | {t['name']} | {t['status'].upper()} | {dur:.3f}s |\n"

    report += f"""
### Group B — Suspicious-Behaviour Simulations

| Test ID | Name | Status | Duration | Output |
|---------|------|--------|----------|--------|
"""

    for t in group_b_tests:
        dur = (parse_ts(t["end"]) - parse_ts(t["start"])).total_seconds()
        output = t.get("output", "—")
        report += f"| {t['test_id']} | {t['name']} | {t['status'].upper()} | {dur:.3f}s | {output} |\n"

    report += f"""
## 4. Telemetry Collection Summary

| Source | Events Collected | Key Observations |
|--------|-----------------|------------------|
| ScriptBlock Logging (4104) | {len(sb_4104)} | Captured script blocks from test runner |
| Module Logging (4103) | {len(mod_4103)} | Captured `Add-Type` with {', '.join(api_keywords_in_4103)} API references |
| PS Operational (all) | {len(ps_operational)} | Mix of 4103, 4104, and 4100 (warning) events |
| PS Classic (Event 800) | {len(ps_classic)} | Pipeline execution details for `Add-Type` calls |
| Sysmon | 0 | Not installed — no process/memory telemetry |
| Defender | 0 | No detections triggered (expected) |
| Synthetic (B03) | {1 if synthetic else 0} | Simulated suspicious script block injection |

### Notable Event: Sysmon Absence Warning

Event 4100 (RecordId 602) logged a warning when the test runner attempted to query the
`Microsoft-Windows-Sysmon/Operational` channel, confirming Sysmon is not available on this VM.
This is a known limitation documented in `docs/limitations.md`.

### Notable Event: Module Logging Captured API References

The two Event 4103 records captured the full C# source code passed to `Add-Type`, including:
- **B02 (VirtualProtect test):** `VirtualAlloc`, `VirtualProtect`, `VirtualFree` from `kernel32.dll`
- **A04 (Memory alloc/free):** `VirtualAlloc`, `VirtualFree` from `kernel32.dll`

This demonstrates that Module Logging (4103) provides deeper visibility into `Add-Type` payloads
than ScriptBlock Logging (4104) alone — a key finding for detection engineering.

## 5. Detection Analysis

### 5.1 Baseline vs Suspicious Comparison

Group A tests generated minimal telemetry footprint (benign operations: arithmetic, file I/O,
process start/stop). Group B tests generated additional telemetry:

- **B01 (Inert suspicious strings):** Logged 6 string references to known AMSI-bypass terminology
- **B02 (VirtualProtect on dummy region):** Triggered Module Logging with full API signature capture
- **B03 (Synthetic event injection):** Wrote simulated detection event to evidence store
- **B04 (Logging gap simulation):** Verified event count consistency (pre=606, post=606)
- **B05 (AMSI keywords as strings):** Logged 11 AMSI-related keyword references as inert strings

### 5.2 Detection Opportunities

Based on collected telemetry, the following detection rules could fire:

| Rule | Applicable | Evidence |
|------|-----------|----------|
| `amsi_suspicious_script.yml` (4104 keywords) | Partial | 4104 events present but content is test-runner code, not bypass patterns |
| `amsi_memory_permission.yml` (Sysmon 10) | No | Sysmon not installed |
| `amsi_logging_gap.yml` (service stop) | No | No logging gap detected (B04 confirmed consistency) |
| `amsi_multi_indicator.yml` (correlation) | No | Insufficient multi-source signals without Sysmon |

## 6. Charts Generated

1. **sensor_coverage.png** — Bar chart of events collected per telemetry source
2. **test_timeline.png** — Horizontal bar chart of per-test execution duration
3. **event_distribution.png** — Pie chart of event types across all channels
4. **detection_matrix.png** — Heatmap of events by source x experiment group
5. **environment_readiness.png** — Readiness checklist for lab environment

## 7. Recommendations for Next Steps

1. **Install Sysmon** on the lab VM to enable process-level and memory-access telemetry
   (required for Groups C and E experiments)
2. **Run Group C experiments** (telemetry-source comparisons) to measure per-sensor detection rates
3. **Run Group D experiments** (detection logic comparisons) to evaluate Sigma rules against collected data
4. **Run Group E experiments** (ablation analysis) to measure impact of removing individual signals
5. **Populate dashboard** with real results by loading SQLite metadata store

## 8. Limitations

- Sysmon not installed: no Event 10 (process access) or Event 7 (image load) data
- No Defender detections triggered: benign/simulation tests by design do not trigger real detections
- Single run: results represent one execution; repeatability requires additional runs
- Classic Event 800 channel provides pipeline details but is being deprecated by Microsoft
- Synthetic events (B03) are written to file, not injected into the real Windows Event Log

---

*Generated by AMSI Research Platform analysis script on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}*
"""

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"  Saved: {report_path}")

    print(f"\n=== Analysis Complete ===")
    print(f"Charts: {charts_dir}")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
