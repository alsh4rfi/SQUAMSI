"""
AMSI Bypass Detection Dashboard - SQU FYP (COMP5900)
FastAPI backend serving the interactive detection analysis dashboard.
"""

import json
import os
import csv
import io
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, StreamingResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="AMSI Detection Dashboard", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

PROJECT_ROOT = Path(__file__).parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
SAMPLE_DIR = RESULTS_DIR / "sample"
LIVE_DIR = RESULTS_DIR / "live"

VARIANT_ORDER = [
    # Evasion layer ablation (AmsiScanBuffer)
    "baseline",
    "sultan-EncryptedStrings",
    "sultan-ArithmeticPatch",
    "sultan-ManualResolve",
    "sultan-DirectSyscall",
    "sultan-EncryptedStrings+ArithmeticPatch",
    "sultan-EncryptedStrings+ManualResolve",
    "sultan-DirectSyscall+ManualResolve",
    "sultan-full",
    # Target function variation (Phase 1 independent variable)
    "baseline-OpenSession",
    "baseline-Initialize",
    "sultan-full-OpenSession",
    "sultan-full-Initialize",
]

VARIANT_LABELS = {
    "baseline": "Baseline (Rasta Mouse)",
    "sultan-EncryptedStrings": "Sultan: Encrypted Strings",
    "sultan-ArithmeticPatch": "Sultan: Arithmetic Patch",
    "sultan-ManualResolve": "Sultan: Manual PE Resolve",
    "sultan-DirectSyscall": "Sultan: Direct Syscall",
    "sultan-EncryptedStrings+ArithmeticPatch": "Sultan: Encrypted + Arithmetic",
    "sultan-EncryptedStrings+ManualResolve": "Sultan: Encrypted + Manual",
    "sultan-DirectSyscall+ManualResolve": "Sultan: Syscall + Manual",
    "sultan-full": "SultanAMSI (Full)",
    "baseline-OpenSession": "Baseline → AmsiOpenSession",
    "baseline-Initialize": "Baseline → AmsiInitialize",
    "sultan-full-OpenSession": "SultanAMSI → AmsiOpenSession",
    "sultan-full-Initialize": "SultanAMSI → AmsiInitialize",
}


def load_results():
    """Load all result JSON files, preferring live data over sample data."""
    results = []

    for directory in [LIVE_DIR, SAMPLE_DIR]:
        if not directory.exists():
            continue
        for filepath in sorted(directory.glob("*.json")):
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                data["_source_file"] = str(filepath)
                results.append(data)
            except (json.JSONDecodeError, KeyError):
                continue

    return results


def build_matrix(results):
    """Build the detection matrix: variant x telemetry source."""
    matrix = {}
    for r in results:
        variant = r.get("metadata", {}).get("variant", "unknown")
        summary = r.get("detections", {}).get("summary", {})

        if variant not in matrix:
            matrix[variant] = {
                "runs": 0,
                "defender": {"detected": 0, "total": 0},
                "scriptBlock": {"detected": 0, "total": 0},
                "etw": {"detected": 0, "total": 0},
                "sysmon": {"detected": 0, "total": 0},
                "bypassSuccess": {"succeeded": 0, "total": 0},
                "isSample": r.get("metadata", {}).get("isSampleData", True),
            }

        m = matrix[variant]
        m["runs"] += 1
        m["defender"]["total"] += 1
        m["scriptBlock"]["total"] += 1
        m["etw"]["total"] += 1
        m["sysmon"]["total"] += 1
        m["bypassSuccess"]["total"] += 1

        if summary.get("defenderDetected"):
            m["defender"]["detected"] += 1
        if summary.get("scriptBlockDetected"):
            m["scriptBlock"]["detected"] += 1
        if summary.get("etwDetected"):
            m["etw"]["detected"] += 1
        if summary.get("sysmonDetected"):
            m["sysmon"]["detected"] += 1
        if r.get("bypassResult", {}).get("success"):
            m["bypassSuccess"]["succeeded"] += 1

    return matrix


@app.get("/api/results")
def get_results():
    """Return all test results."""
    return load_results()


@app.get("/api/matrix")
def get_matrix():
    """Return the detection matrix."""
    results = load_results()
    matrix = build_matrix(results)

    ordered = []
    for variant in VARIANT_ORDER:
        if variant in matrix:
            ordered.append({
                "variant": variant,
                "label": VARIANT_LABELS.get(variant, variant),
                **matrix[variant]
            })

    for variant, data in matrix.items():
        if variant not in VARIANT_ORDER:
            ordered.append({
                "variant": variant,
                "label": variant,
                **data
            })

    return {"matrix": ordered, "totalResults": len(results)}


@app.get("/api/timeline/{variant}")
def get_timeline(variant: str):
    """Return execution steps for a specific variant (latest run)."""
    results = load_results()
    matching = [r for r in results if r.get("metadata", {}).get("variant") == variant]
    if not matching:
        raise HTTPException(404, f"No results for variant: {variant}")

    latest = matching[-1]
    return {
        "variant": variant,
        "label": VARIANT_LABELS.get(variant, variant),
        "steps": latest.get("bypassResult", {}).get("steps", []),
        "detections": latest.get("detections", {}),
        "metadata": latest.get("metadata", {}),
    }


@app.get("/api/comparison")
def get_comparison():
    """Return data for comparison charts."""
    results = load_results()
    matrix = build_matrix(results)

    variants = []
    detection_counts = []
    bypass_rates = []

    for v in VARIANT_ORDER:
        if v not in matrix:
            continue
        m = matrix[v]
        variants.append(VARIANT_LABELS.get(v, v))

        total_det = (
            m["defender"]["detected"] +
            m["scriptBlock"]["detected"] +
            m["etw"]["detected"] +
            m["sysmon"]["detected"]
        )
        detection_counts.append({
            "variant": VARIANT_LABELS.get(v, v),
            "defender": m["defender"]["detected"],
            "scriptBlock": m["scriptBlock"]["detected"],
            "etw": m["etw"]["detected"],
            "sysmon": m["sysmon"]["detected"],
            "total": total_det,
        })

        rate = (m["bypassSuccess"]["succeeded"] / m["bypassSuccess"]["total"] * 100) if m["bypassSuccess"]["total"] > 0 else 0
        bypass_rates.append({
            "variant": VARIANT_LABELS.get(v, v),
            "rate": round(rate, 1),
        })

    return {
        "detectionCounts": detection_counts,
        "bypassRates": bypass_rates,
    }


@app.get("/api/guidance")
def get_guidance():
    """Return detection guidance: hunting queries and SIEM rules."""
    return {
        "huntingQueries": [
            {
                "title": "AMSI Bypass via VirtualProtect on amsi.dll",
                "language": "KQL (Microsoft Sentinel / Defender for Endpoint)",
                "query": """DeviceEvents
| where ActionType == "ScriptContent"
| where ScriptContent has_any ("AmsiScanBuffer", "AmsiOpenSession", "AmsiInitialize")
    and ScriptContent has_any ("VirtualProtect", "NtProtectVirtualMemory")
| project Timestamp, DeviceName, InitiatingProcessFileName, ScriptContent
| sort by Timestamp desc""",
                "description": "Detects PowerShell scripts that reference AMSI functions alongside memory protection changes."
            },
            {
                "title": "Script Block Logging - AMSI Patch Bytes",
                "language": "KQL (Microsoft Sentinel)",
                "query": """Event
| where EventLog == "Microsoft-Windows-PowerShell/Operational"
| where EventID == 4104
| where RenderedDescription has_any ("0xB8", "0x80070057", "Marshal.Copy", "patch")
    and RenderedDescription has_any ("amsi", "AmsiScan", "AmsiOpen", "AmsiInit")
| project TimeGenerated, Computer, RenderedDescription""",
                "description": "Catches baseline bypass attempts via known patch byte patterns in Script Block Logging."
            },
            {
                "title": "ETW - Direct Syscall Detection via NtProtectVirtualMemory",
                "language": "KQL (Microsoft Sentinel)",
                "query": """DeviceEvents
| where ActionType == "NtProtectVirtualMemory"
| where InitiatingProcessFileName =~ "powershell.exe"
| where AdditionalFields has "amsi.dll"
| project Timestamp, DeviceName, InitiatingProcessCommandLine""",
                "description": "Detects direct syscall usage for memory protection changes targeting AMSI modules."
            },
            {
                "title": "Sysmon - Suspicious amsi.dll Access Pattern",
                "language": "XPath (Sysmon Event Log)",
                "query": """<QueryList>
  <Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
    <Select Path="Microsoft-Windows-Sysmon/Operational">
      *[System[(EventID=7 or EventID=10)]]
      and *[EventData[Data[@Name='TargetImage'] and (Data='*amsi.dll*')]]
      and *[EventData[Data[@Name='SourceImage'] and (Data='*powershell*')]]
    </Select>
  </Query>
</QueryList>""",
                "description": "Monitors Sysmon for PowerShell processes loading or accessing amsi.dll memory."
            },
            {
                "title": "YARA Rule - AMSI Bypass Indicators",
                "language": "YARA",
                "query": """rule AMSI_Bypass_Indicators {
    meta:
        description = "Detects common AMSI bypass patterns"
        author = "SQU FYP Team"
        reference = "COMP5900 - AMSI Bypass Research"
    strings:
        $patch1 = { B8 57 00 07 80 C3 }
        $str1 = "AmsiScanBuffer" ascii wide
        $str2 = "AmsiOpenSession" ascii wide
        $str3 = "AmsiInitialize" ascii wide
        $api1 = "VirtualProtect" ascii wide
        $api2 = "NtProtectVirtualMemory" ascii wide
    condition:
        any of ($patch*) or (any of ($str*) and any of ($api*))
}""",
                "description": "YARA rule for file/memory scanning to detect AMSI bypass artifacts."
            },
            {
                "title": "Sigma Rule - AMSI Bypass Attempt",
                "language": "Sigma",
                "query": """title: AMSI Bypass Attempt via Memory Patching
id: a5f8d2e0-1234-5678-9abc-def012345678
status: experimental
description: Detects attempts to patch AMSI functions in memory
references:
    - https://rastamouse.me/memory-patching-amsi-bypass/
logsource:
    product: windows
    category: script_block
    definition: Script Block Logging must be enabled
detection:
    selection_target:
        ScriptBlockText|contains:
            - 'AmsiScanBuffer'
            - 'AmsiOpenSession'
            - 'AmsiInitialize'
    selection_technique:
        ScriptBlockText|contains:
            - 'VirtualProtect'
            - 'NtProtectVirtualMemory'
            - 'Marshal.Copy'
    condition: selection_target and selection_technique
falsepositives:
    - Legitimate security testing tools
    - AMSI provider development
level: high""",
                "description": "Sigma detection rule for SIEM platforms detecting AMSI memory patching."
            }
        ],
        "correlationRules": [
            {
                "title": "Multi-Signal AMSI Bypass Correlation",
                "description": "Correlates Script Block Logging events with Sysmon amsi.dll access and Defender alerts within a 30-second window to confirm bypass attempts with high confidence.",
                "signals": ["Script Block Logging (4104) with AMSI keywords", "Sysmon Event 7/10 targeting amsi.dll", "Defender Event 1116/1117"],
                "timeWindow": "30 seconds",
                "confidence": "High"
            },
            {
                "title": "Enhanced Bypass Detection (Anti-Sultan)",
                "description": "Detects enhanced bypass variants that avoid traditional signatures by looking for indirect indicators: XOR decryption patterns, PE export walking, NtProtectVirtualMemory direct calls, and arithmetic byte construction in PowerShell.",
                "signals": ["Add-Type with XorDecrypt or similar decryption functions", "PE header parsing patterns (e_lfanew, export directory)", "NtProtectVirtualMemory in PowerShell context", "Arithmetic byte construction patterns"],
                "timeWindow": "60 seconds",
                "confidence": "Medium-High"
            }
        ]
    }


@app.get("/api/export/csv")
def export_csv():
    """Export detection matrix as CSV."""
    results = load_results()
    matrix = build_matrix(results)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Variant", "Runs", "Defender", "Script Block Logging", "ETW", "Sysmon", "Bypass Success Rate", "Data Source"])

    for v in VARIANT_ORDER:
        if v not in matrix:
            continue
        m = matrix[v]
        bypass_rate = f"{m['bypassSuccess']['succeeded']}/{m['bypassSuccess']['total']}"
        source = "Sample" if m.get("isSample") else "Live (VM)"

        writer.writerow([
            VARIANT_LABELS.get(v, v),
            m["runs"],
            f"{m['defender']['detected']}/{m['defender']['total']}",
            f"{m['scriptBlock']['detected']}/{m['scriptBlock']['total']}",
            f"{m['etw']['detected']}/{m['etw']['total']}",
            f"{m['sysmon']['detected']}/{m['sysmon']['total']}",
            bypass_rate,
            source,
        ])

    output.seek(0)
    return StreamingResponse(
        output,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=amsi_detection_matrix.csv"}
    )


@app.get("/api/export/markdown")
def export_markdown():
    """Export detection matrix as Markdown table."""
    results = load_results()
    matrix = build_matrix(results)

    lines = [
        "# AMSI Bypass Detection Matrix",
        "",
        "| Variant | Runs | Defender | SBL (4104) | ETW | Sysmon | Bypass Rate | Source |",
        "|---------|------|----------|------------|-----|--------|-------------|--------|",
    ]

    for v in VARIANT_ORDER:
        if v not in matrix:
            continue
        m = matrix[v]
        bypass_rate = f"{m['bypassSuccess']['succeeded']}/{m['bypassSuccess']['total']}"
        source = "Sample" if m.get("isSample") else "Live"

        def cell(d):
            return f"{d['detected']}/{d['total']}"

        lines.append(
            f"| {VARIANT_LABELS.get(v, v)} | {m['runs']} | {cell(m['defender'])} | {cell(m['scriptBlock'])} | {cell(m['etw'])} | {cell(m['sysmon'])} | {bypass_rate} | {source} |"
        )

    lines.extend(["", f"*Generated: {__import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M')}*"])

    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


# Serve static files (the frontend)
STATIC_DIR = Path(__file__).parent / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_path = Path(__file__).parent / "static" / "index.html"
    if index_path.exists():
        return index_path.read_text(encoding="utf-8")
    return "<h1>Dashboard static files not found. Run from project root.</h1>"


if __name__ == "__main__":
    import uvicorn
    print("=" * 60)
    print("  AMSI Bypass Detection Dashboard")
    print("  SQU FYP - COMP5900")
    print("=" * 60)
    print(f"  Results directory: {RESULTS_DIR}")
    print(f"  Sample results: {len(list(SAMPLE_DIR.glob('*.json')))} files")
    live_count = len(list(LIVE_DIR.glob("*.json"))) if LIVE_DIR.exists() else 0
    print(f"  Live results:   {live_count} files")
    print("=" * 60)
    uvicorn.run(app, host="127.0.0.1", port=8080)
