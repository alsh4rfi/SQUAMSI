# AMSI Research Platform — Run Analysis Report

**Run ID:** run_20261026_051911
**Date:** 2026-10-26
**Duration:** 27.4s
**Platform:** Microsoft Windows 11 Pro Build 26200
**Host:** amsi-lab-vm

---

## 1. Executive Summary

All 10 test cases executed successfully (10 passed, 0 failed)
across Groups A (baseline) and B (suspicious-behaviour simulations) in 27.4 seconds.

Key findings from this run:

- **PowerShell ScriptBlock Logging (Event 4104)** captured 3 script blocks during test execution
- **Module Logging (Event 4103)** captured 2 events, notably recording `Add-Type` invocations with full C# source containing `DllImport, VirtualAlloc, VirtualFree, VirtualProtect, kernel32`
- **No Defender detections** were triggered — expected for benign baselines and inert simulations
- **Sysmon was not installed**, leaving a gap in process-level and memory-access telemetry
- **Synthetic event injection (B03)** successfully wrote a simulated 4104 event to the evidence store

## 2. Environment Summary

| Property | Value |
|----------|-------|
| OS | Microsoft Windows 11 Pro Build 26200 |
| PowerShell | 5.1.26100.9711 (Desktop) |
| Admin | True |
| Defender Real-Time | True |
| Defender Engine | 1.1.26100.4 |
| Defender Signatures | 1.461.211.0 |
| Tamper Protection | True |
| ScriptBlock Logging | True |
| Module Logging | True |
| Sysmon | Not installed |
| AMSI ETW Provider | True |
| Disk Free | 92.1 GB |

## 3. Test Results

### Group A — Baseline Controls

| Test ID | Name | Status | Duration |
|---------|------|--------|----------|
| A01 | Benign PowerShell | PASSED | 0.000s |
| A02 | Arithmetic script | PASSED | 0.000s |
| A03 | Process launch/close | PASSED | 0.000s |
| A04 | Benign memory alloc/free | PASSED | 0.000s |
| A05 | File I/O | PASSED | 0.000s |

### Group B — Suspicious-Behaviour Simulations

| Test ID | Name | Status | Duration | Output |
|---------|------|--------|----------|--------|
| B01 | Inert suspicious strings | PASSED | -0.001s | 6 inert string references logged |
| B02 | VirtualProtect on dummy region | PASSED | 0.000s | vp_called=True,old_protect=4 |
| B03 | Synthetic event injection | PASSED | 0.000s | Written to C:\amsi-research-output\run_20261026_051911\synthetic_events.json |
| B04 | Logging gap simulation | PASSED | 0.000s | pre=606,post=606 |
| B05 | AMSI keywords as strings | PASSED | 0.000s | 11 keywords referenced as inert strings |

## 4. Telemetry Collection Summary

| Source | Events Collected | Key Observations |
|--------|-----------------|------------------|
| ScriptBlock Logging (4104) | 3 | Captured script blocks from test runner |
| Module Logging (4103) | 2 | Captured `Add-Type` with DllImport, VirtualAlloc, VirtualFree, VirtualProtect, kernel32 API references |
| PS Operational (all) | 6 | Mix of 4103, 4104, and 4100 (warning) events |
| PS Classic (Event 800) | 2 | Pipeline execution details for `Add-Type` calls |
| Sysmon | 0 | Not installed — no process/memory telemetry |
| Defender | 0 | No detections triggered (expected) |
| Synthetic (B03) | 1 | Simulated suspicious script block injection |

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

*Generated by AMSI Research Platform analysis script on 2026-10-26 12:29:01 UTC*
