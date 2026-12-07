# AMSI Bypass Research Lab

**Sultan Qaboos University — COMP5900 Final Year Project**
Supervised by Dr. Shadha Al Amri

## Overview

This project implements a comparative analysis of AMSI (Antimalware Scan Interface) bypass techniques, measuring their detection footprint across four Windows telemetry sources. The primary contribution is **defensive**: producing detection signatures and hunting queries so security teams can catch these bypasses.

### Deliverables

| # | Deliverable | Location |
|---|------------|----------|
| D1 | Enhanced Bypass Engine (baseline + SultanAMSI) | `amsi-bypass/` |
| D2 | Detection Measurement Framework | `framework/` |
| D3 | Interactive Web Dashboard | `dashboard/` |
| D4 | Reporting Artifacts & Documentation | `results/`, `docs/` |

## Quick Start

### Prerequisites

- **Windows 11** with Windows Defender enabled (default settings)
- **Python 3.10+** with pip
- **PowerShell 5.1** (included with Windows)
- For live testing: a Windows 11 VM with Sysmon installed

### Setup

```powershell
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Generate sample data (for dashboard demo without live testing)
python framework/generate_samples.py

# 3. Start the dashboard
python dashboard/app.py
# → Open http://127.0.0.1:8080 in your browser
```

### Running Live Tests (on Lab VM)

The bypass scripts and measurement framework must run on the designated lab VM, not the development machine. AMSI on the dev machine will (correctly) block the scripts.

```powershell
# On the lab VM, run individual tests:
powershell -ExecutionPolicy Bypass -File framework\Invoke-TestHarness.ps1 -Mode baseline
powershell -ExecutionPolicy Bypass -File framework\Invoke-TestHarness.ps1 -Mode sultan

# Run the full test campaign (all variants, 3 runs each):
powershell -ExecutionPolicy Bypass -File framework\Run-AllTests.ps1

# Results are saved to results/live/ as JSON files.
# Copy them back to the dev machine to populate the dashboard.
```

### Bypass Variants

| Variant | Description |
|---------|-------------|
| `baseline` | Canonical Rasta Mouse technique (2021) — LoadLibrary, GetProcAddress, VirtualProtect, static patch bytes |
| `sultan -UseEncryptedStrings` | XOR-encrypted sensitive strings, decoded at runtime |
| `sultan -UseArithmeticPatch` | Patch bytes constructed arithmetically (no static signature) |
| `sultan -UseManualResolve` | PE export table walking instead of GetProcAddress |
| `sultan -UseDirectSyscall` | NtProtectVirtualMemory via direct syscall |
| `sultan` (no flags = all layers) | Full SultanAMSI — all evasion layers combined |

### Dashboard Panels

1. **Detection Matrix Heatmap** — variants × telemetry sources, colour-coded
2. **Execution Timeline** — animated step-by-step bypass visualization
3. **Comparison Charts** — interactive Plotly bar charts and heatmaps
4. **Detection Guidance** — KQL, YARA, Sigma hunting queries with copy buttons
5. **Export & Reports** — CSV, Markdown table, PNG chart exports

## Repository Structure

```
AMSI-FINAL/
├── amsi-bypass/
│   └── Invoke-AMSIBypass.ps1      # D1: Bypass engine (baseline + sultan modes)
├── framework/
│   ├── Invoke-TestHarness.ps1     # D2: Detection measurement framework
│   ├── Run-AllTests.ps1           # Batch runner for all variants
│   ├── generate_samples.py        # Sample data generator (Python)
│   └── collectors/
│       └── Generate-SampleData.ps1 # Sample data models (PS, used by harness)
├── dashboard/
│   ├── app.py                     # D3: FastAPI backend
│   └── static/
│       └── index.html             # Dashboard frontend (single-page app)
├── results/
│   ├── sample/                    # Generated sample results (27 JSON files)
│   └── live/                      # Real VM test results (populated after testing)
├── docs/                          # Additional documentation
├── requirements.txt               # Python dependencies
├── PROPOSAL.md                    # Full project proposal
└── README.md                      # This file
```

## Telemetry Sources Measured

| Source | Event IDs | What It Catches |
|--------|----------|-----------------|
| Windows Defender | 1116, 1117 | Known malware signatures, behavior-based detection |
| Script Block Logging | 4104 | PowerShell script content (AMSI function names, patch bytes) |
| ETW (PowerShell Operational) | 4103, 4105, 4106 | Command invocation, engine lifecycle, P/Invoke usage |
| Sysmon | 7, 10 | Image loads (amsi.dll), process memory access patterns |

## Expected Results

The detection matrix demonstrates progressive evasion:

- **Baseline**: Detected by all 4 sources (12/12 detections across 3 runs)
- **Individual layers**: Each layer eliminates 1–2 detection sources
- **SultanAMSI (Full)**: Undetected by all 4 sources (0/12 detections)

This validates the layered evasion hypothesis and provides the detection gap analysis that informs the hunting queries in D4.

### Target Function Variation

The matrix also includes target function as an independent variable (Phase 1 ablation):

- **Baseline → AmsiScanBuffer**: Detected by all 4 sources (baseline)
- **Baseline → AmsiOpenSession**: Similar detection profile to AmsiScanBuffer
- **Baseline → AmsiInitialize**: Defender detection drops to 0 (called before providers register)
- **SultanAMSI → AmsiInitialize**: Undetected across all sources

This demonstrates that target function selection is an independent evasion factor orthogonal to the memory protection and string encoding layers.

## Reproducible Evaluation Methodology

This project provides a reproducible, extensible evaluation framework that can be adapted to other AMSI bypass categories beyond AmsiScanBuffer patching:

1. **New bypass technique**: Add a new mode to `Invoke-AMSIBypass.ps1` (e.g., VEH-based, provider-space patching)
2. **Same measurement framework**: `Invoke-TestHarness.ps1` captures all telemetry regardless of bypass technique
3. **Same detection matrix**: The dashboard renders any variant that produces the standard JSON result format
4. **Ablation pattern**: Toggle individual components to isolate detection triggers

To evaluate a different bypass category (e.g., CrowdStrike's VEH patchless bypass):
- Implement the technique as a new mode in the bypass engine
- Run it through the same harness — the telemetry collection is technique-agnostic
- Results automatically appear in the detection matrix for comparison

## Additional EDR Testing

The measurement framework is designed to work with the built-in Windows security stack (Defender, Sysmon, ETW, Script Block Logging). If an additional EDR product is available in the lab environment (e.g., CrowdStrike Falcon, Microsoft Defender for Endpoint, Elastic Endpoint Security), the evaluation can be extended:

1. Install the EDR agent on the lab VM alongside existing telemetry
2. Add a new collector in `framework/collectors/` for that EDR's alert format
3. The harness and dashboard will incorporate the new telemetry source automatically

This is noted as optional in the proposal and depends on lab resource availability.

## Responsible Disclosure

If the enhanced SultanAMSI variant represents a genuinely novel bypass that is not covered by existing detection rules, responsible disclosure to Microsoft Security Response Center (MSRC) will be initiated before any public presentation of the findings, per the project proposal (Phase 4). The detection signatures and hunting queries produced by this project are intended to aid defenders in detecting such bypasses.

## VM Testing Checklist

1. Take a VM snapshot before testing
2. Verify Defender signatures are up to date (`Update-MpSignature`)
3. Verify Script Block Logging is enabled
4. Verify Sysmon is running (`Get-Service Sysmon`)
5. Run `framework\Run-AllTests.ps1` (not `-SampleMode`)
6. Copy `results\live\*.json` back to dev machine
7. Revert VM to snapshot between test campaigns

## License

Academic research use only. Part of COMP5900 coursework at Sultan Qaboos University.
