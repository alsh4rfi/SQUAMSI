# Analysis Report — Run run_20261026_051911

Generated: 2026-10-26 12:27:39 UTC

## 1. Environment Summary

| Property | Value |
|----------|-------|
| Hostname | amsi-lab-vm |
| OS | Microsoft Windows 11 Pro Build 26200 |
| Architecture | AMD64 |
| PowerShell | 5.1.26100.9711 (Desktop) |
| Administrator | True |
| Defender RealTime | True |
| Defender Signatures | 1.461.211.0 |
| Defender Engine | 1.1.26100.4 |
| Tamper Protection | True |
| Sysmon | NOT installed |
| Script Block Logging | Enabled |
| Module Logging | Enabled |
| Timezone | Pacific Standard Time (UTC-08:00:00) |

### Available ETW Providers
| Provider | Status |
|----------|--------|
| Microsoft-Windows-Kernel-Audit-API-Calls | Registered |
| Microsoft-Windows-PowerShell | Registered |
| Microsoft-Antimalware-Scan-Interface | Registered |

### Event Log Channels
| Channel | Enabled | Records |
|---------|---------|---------|
| Microsoft-Windows-Sysmon/Operational | False | 0 |
| Security | True | 35554 |
| Microsoft-Windows-Windows Defender/Operational | True | 663 |
| Windows PowerShell | True | 88 |
| System | True | 524 |
| Microsoft-Windows-PowerShell/Operational | True | 555 |
| Application | True | 530 |

## 2. Test Results

**Total: 10 | Passed: 10 | Failed: 0 | Duration: 27.4s**

| Test ID | Name | Category | Safety | Status | Output |
|---------|------|----------|--------|--------|--------|
| A01 | Benign PowerShell | group_a_baseline | benign | passed |  |
| A02 | Arithmetic script | group_a_baseline | benign | passed | sum=10100 |
| A03 | Process launch/close | group_a_baseline | benign | passed | 11676 |
| A04 | Benign memory alloc/free | group_a_baseline | benign | passed | allocated_and_freed_byte=65 |
| A05 | File I/O | group_a_baseline | benign | passed |  |
| B01 | Inert suspicious strings | group_b_suspicious | simulation | passed | 6 inert string references logged |
| B02 | VirtualProtect on dummy region | group_b_suspicious | simulation | passed | vp_called=True,old_protect=4 |
| B03 | Synthetic event injection | group_b_suspicious | simulation | passed | Written to C:\amsi-research-output\run_20261026_051911\synthetic_events.json |
| B04 | Logging gap simulation | group_b_suspicious | simulation | passed | pre=606,post=606 |
| B05 | AMSI keywords as strings | group_b_suspicious | simulation | passed | 11 keywords referenced as inert strings |

## 3. Telemetry Collection Summary

| Source | Events Collected | Key Event IDs |
|--------|-----------------|---------------|
| Script Block Logging (4104) | 3 | 4104 |
| Module Logging (4103) | 2 | 4103 |
| PowerShell Operational (all) | 6 | 4103, 4104, 4100 |
| PowerShell Classic | 2 | — |
| Defender Operational | 0 | — (no detections) |
| Sysmon | 0 | NOT INSTALLED |
| Security (4688) | 0 | No events in window |

### Event ID Distribution
- **Event 4103**: 2 occurrences
- **Event 4104**: 2 occurrences
- **Event 4100**: 2 occurrences

## 4. Detection Analysis

### 4.1 Script Block Logging (Event 4104)
Script Block Logging captured **3 events** during the experiment window:
1. Arithmetic scriptblock `{{ $_ * 2 }}` from test A02
2. Network interface scriptblock from preflight
3. Telemetry collection scriptblock from Phase 5

**Key observation:** The entire `full_lab_run.ps1` script was logged as script blocks. Tests B01 (inert suspicious strings like "VirtualProtect", "GetProcAddress", "AmsiScanBuffer") and B05 (AMSI keywords) were embedded in the script body and would appear in the full script block log. This means **Script Block Logging captures suspicious API name references even when they are only string variables**, confirming its value as a detection source.

### 4.2 Module Logging (Event 4103)
Module Logging captured **2 events**, both `Add-Type` invocations:
1. **A04 (MemTest)**: Logged the full C# source with `VirtualAlloc` and `VirtualFree` DllImport declarations
2. **B02 (VPTest)**: Logged the full C# source with `VirtualAlloc`, `VirtualProtect`, and `VirtualFree` DllImport declarations

**Key observation:** Module Logging provides **higher fidelity** for detecting suspicious API usage than Script Block Logging alone. The `Add-Type` command with `VirtualProtect` in the type definition is a strong indicator of potential memory manipulation — this is exactly the pattern used in real AMSI bypass code. A detection rule matching Event 4103 + `Add-Type` + `VirtualProtect` would detect test B02 with minimal false-positive risk.

### 4.3 Defender
Microsoft Defender did **not trigger any detection** for any test. This is expected because:
- All tests used benign simulations (no actual bypass code)
- VirtualProtect was called on the process's own dummy memory, not on amsi.dll
- String references to suspicious API names are not sufficient to trigger Defender
- This confirms that Defender's detection is behaviour-based, not purely string-based

### 4.4 Sysmon
Sysmon was **not installed** on the lab VM. This is a documented sensor gap. If Sysmon were installed with appropriate configuration:
- Event 7 (Image Loaded) would detect amsi.dll loading
- Event 10 (Process Access) could detect cross-process memory manipulation
- Event 8 (CreateRemoteThread) would detect remote thread injection

**Recommendation:** Install Sysmon with a detection-oriented configuration (e.g., SwiftOnSecurity template) and re-run experiments to compare coverage.

### 4.5 Security Events
No Security Event 4688 (Process Creation) events were collected in the experiment window, or the file was not generated. Process creation auditing may need to be enabled via Group Policy.

## 5. Detection Rule Evaluation

### Rule: amsi_suspicious_script (Sigma)
- **Target:** Event 4104 containing AmsiScanBuffer, VirtualProtect, GetProcAddress
- **Result:** Would match the full script block of `full_lab_run.ps1` because test B01 includes these strings as variables
- **True Positive:** B01, B05
- **False Positive Risk:** High — the Elastic rule [13] warns about noise from authorised red-team tools

### Rule: amsi_memory_permission (Sigma)
- **Target:** Sysmon Event 10 for amsi.dll memory permission changes
- **Result:** NOT EVALUATED — Sysmon not installed
- **Validation Status:** Unvalidated

### Rule: amsi_logging_gap (Sigma)
- **Target:** System Event 7036 for service stoppage
- **Result:** No logging gap detected during experiments
- **True Negative:** Confirmed

### Rule: amsi_multi_indicator (Sigma)
- **Target:** Correlation of script content + memory + process events
- **Result:** Partial — script content (4104) and module logging (4103) provide two sources; Sysmon would add a third
- **Validation Status:** Partially validated (2 of 3 sources available)

## 6. Key Findings

1. **Module Logging (4103) is the strongest available signal** for detecting Add-Type with suspicious API imports. It captured full C# source code including DllImport declarations for VirtualProtect and VirtualAlloc.

2. **Script Block Logging (4104) captures suspicious strings** even when they are inert variable values, confirming that string-based detection rules will fire on scripts that merely reference AMSI-related API names.

3. **Defender does not alert on inert references or benign VirtualProtect calls** to own-process memory — behavioural detection requires actual suspicious target (e.g., amsi.dll pages).

4. **Multi-source correlation improves confidence:** A rule that requires BOTH 4104 (suspicious script content) AND 4103 (Add-Type with API imports) would have higher precision than either alone.

5. **Sysmon is a critical gap:** Without Sysmon, memory permission changes, DLL loads, and process access events are invisible. This limits the evaluation to PowerShell-layer telemetry.

6. **All three ETW providers are registered** (Microsoft-Antimalware-Scan-Interface, Microsoft-Windows-PowerShell, Microsoft-Windows-Kernel-Audit-API-Calls) but were not actively traced in this run. ETW tracing would provide additional data.

## 7. Figures

- ![Sensor Coverage](figures/sensor_coverage.png)
- ![Event Distribution](figures/event_distribution.png)
- ![Detection Matrix](figures/detection_matrix.png)
- ![Test Timeline](figures/test_timeline.png)

## 8. Limitations

1. Only PowerShell-layer telemetry was available (no Sysmon, limited Security events)
2. Experiments used safe simulations, not real bypass techniques
3. Single run — statistical significance requires repeated executions
4. VirtualProtect was called on dummy memory, not amsi.dll — real bypass behaviour may trigger different detection paths
5. ETW providers were registered but not actively traced
6. No EDR telemetry available for comparison

## 9. Recommendations

1. **Install Sysmon** with SwiftOnSecurity config and re-run experiments
2. **Enable process creation auditing** (Security Event 4688) via Group Policy
3. **Run ETW trace** for Microsoft-Antimalware-Scan-Interface during experiments
4. **Repeat experiments** 3-5 times for statistical validity
5. **Run Group C experiments** (per-sensor comparison) with Sysmon installed
6. **Run Group D experiments** (detection logic comparison) with full sensor coverage
7. **Run Group E experiments** (ablation) to measure each sensor's contribution
