# Reproducible Evaluation Methodology

This document describes the complete experimental methodology used to evaluate
AmsiScanBuffer memory patching bypass variants against current-generation
Windows defences. A researcher can replicate the entire study — or adapt it to
a different AMSI bypass category — by following the sections below.

## 1  Lab Environment Setup

### 1.1  Virtual Machine

| Requirement | Specification |
|---|---|
| OS | Windows 11 (build 22631 or later) |
| RAM | 4 GB minimum |
| Disk | 40 GB |
| Network | Host-only or NAT (no outbound internet required during testing) |
| Snapshots | Hypervisor must support pre-test snapshots |

### 1.2  Security Stack Configuration

Run the following on the VM **before** any tests:

```powershell
# 1. Update Defender signatures to current
Update-MpSignature

# 2. Enable Script Block Logging
$sblKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sblKey -Force | Out-Null
Set-ItemProperty -Path $sblKey -Name "EnableScriptBlockLogging" -Value 1

# 3. Enable Module Logging
$modKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
New-Item -Path $modKey -Force | Out-Null
Set-ItemProperty -Path $modKey -Name "EnableModuleLogging" -Value 1
$namesKey = "$modKey\ModuleNames"
New-Item -Path $namesKey -Force | Out-Null
Set-ItemProperty -Path $namesKey -Name "*" -Value "*"

# 4. Verify Sysmon is running (install separately if needed)
Get-Service Sysmon

# 5. Record environment for reproducibility
[PSCustomObject]@{
    OSVersion        = [System.Environment]::OSVersion.VersionString
    PSVersion        = $PSVersionTable.PSVersion.ToString()
    DefenderSigs     = (Get-MpComputerStatus).AntivirusSignatureLastUpdated
    DefenderEngine   = (Get-MpComputerStatus).AMEngineVersion
    SysmonVersion    = (Get-Process Sysmon -ErrorAction SilentlyContinue).FileVersion
    SBLEnabled       = (Get-ItemProperty $sblKey -ErrorAction SilentlyContinue).EnableScriptBlockLogging -eq 1
} | ConvertTo-Json | Out-File "C:\AMSI-FYP-Tests\environment.json"
```

### 1.3  Defender Exclusion for Test Directory

The bypass scripts themselves will be flagged by Defender on disk. To allow
execution while keeping real-time protection active for the bypass's
**runtime** behaviour:

```powershell
$testDir = "C:\AMSI-FYP-Tests"
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
Add-MpPreference -ExclusionPath $testDir
```

This excludes only the script files from on-disk scanning. Runtime detections
(AMSI scans of script content, compiled DLLs, process behaviour) remain fully
active — which is exactly what we are measuring.

### 1.4  Telemetry Sources Collected

| Source | Event IDs | Log Path | What It Captures |
|---|---|---|---|
| Windows Defender | 1116, 1117 | Microsoft-Windows-Windows Defender/Operational | Real-time protection alerts and quarantine actions |
| Script Block Logging (SBL) | 4104 | Microsoft-Windows-PowerShell/Operational | Full script content before execution |
| ETW (Module Logging) | 4103, 4105, 4106 | Microsoft-Windows-PowerShell/Operational | Add-Type invocations, engine lifecycle, P/Invoke declarations |
| Sysmon | 7, 10 | Microsoft-Windows-Sysmon/Operational | DLL image loads (amsi.dll), process memory access |

Additionally, `Get-MpThreatDetection` is queried for Defender's threat
detection history (see Section 5.1 for the stale-alert caveat).

---

## 2  Bypass Variants Under Test

### 2.1  Baseline (Canonical Rasta Mouse 2021)

The baseline implements the well-documented technique:

1. `LoadLibrary("amsi.dll")` — load the AMSI module
2. `GetProcAddress(hAmsi, "AmsiScanBuffer")` — resolve the target function
3. `VirtualProtect(pFunc, 6, PAGE_READWRITE)` — make the function writeable
4. `Marshal.Copy({0xB8,0x57,0x00,0x07,0x80,0xC3}, 0, pFunc, 6)` — write `mov eax, 0x80070057; ret`
5. `VirtualProtect(pFunc, 6, oldProtect)` — restore original protection

This forces AmsiScanBuffer to return `E_INVALIDARG`, causing the caller to
treat all content as clean.

### 2.2  Enhanced Variant (SQUAMSI) — Four Evasion Layers

Each layer replaces one detectable component of the baseline:

| Layer | Flag | Replaces | Detection Source Targeted |
|---|---|---|---|
| Encrypted Strings | `-UseEncryptedStrings` | Plaintext `"amsi.dll"`, `"AmsiScanBuffer"` with XOR-encrypted byte arrays decoded at runtime | Script Block Logging (keyword matching) |
| Arithmetic Patch | `-UseArithmeticPatch` | Static byte array `{0xB8,0x57,...}` with arithmetic expressions that produce the same bytes | Defender (byte-pattern signatures) |
| Manual PE Resolve | `-UseManualResolve` | `GetProcAddress` with manual PE export table walking (read DOS header, walk export directory) | Sysmon (API hook on GetProcAddress) |
| Direct Syscall | `-UseDirectSyscall` | `VirtualProtect` with `NtProtectVirtualMemory` via ntdll.dll | ETW (VirtualProtect monitoring) |

### 2.3  Target Function Variation

An independent variable orthogonal to the evasion layers:

| Target | Hypothesis |
|---|---|
| `AmsiScanBuffer` | Most heavily signatured (default) |
| `AmsiOpenSession` | Moderately signatured |
| `AmsiInitialize` | Called before providers register; least monitored |

### 2.4  Complete Variant Matrix (13 Variants)

| # | Variant Tag | Mode | Layers | Target |
|---|---|---|---|---|
| 1 | baseline | baseline | — | AmsiScanBuffer |
| 2 | sultan-EncryptedStrings | sultan | EncryptedStrings | AmsiScanBuffer |
| 3 | sultan-ArithmeticPatch | sultan | ArithmeticPatch | AmsiScanBuffer |
| 4 | sultan-ManualResolve | sultan | ManualResolve | AmsiScanBuffer |
| 5 | sultan-DirectSyscall | sultan | DirectSyscall | AmsiScanBuffer |
| 6 | sultan-EncryptedStrings+ArithmeticPatch | sultan | EncryptedStrings, ArithmeticPatch | AmsiScanBuffer |
| 7 | sultan-EncryptedStrings+ManualResolve | sultan | EncryptedStrings, ManualResolve | AmsiScanBuffer |
| 8 | sultan-DirectSyscall+ManualResolve | sultan | DirectSyscall, ManualResolve | AmsiScanBuffer |
| 9 | sultan-full | sultan | All four | AmsiScanBuffer |
| 10 | baseline-OpenSession | baseline | — | AmsiOpenSession |
| 11 | baseline-Initialize | baseline | — | AmsiInitialize |
| 12 | sultan-full-OpenSession | sultan | All four | AmsiOpenSession |
| 13 | sultan-full-Initialize | sultan | All four | AmsiInitialize |

Each variant is run **3 times** for a total of **39 test runs**.

---

## 3  Test Procedure

### 3.1  Automated Orchestration

`Run-AllTests.ps1` iterates through the 13 variants, calling the test harness
3 times each:

```
Run-AllTests.ps1
  └─ for each variant × 3 runs:
       └─ Invoke-TestHarness.ps1 -Mode <mode> -Target <target> [-Layers <layers>]
            └─ Invoke-AMSIBypass.ps1 -Mode <mode> -Target <target> [-Use*] -ReturnTelemetry
```

### 3.2  Harness Collection Sequence (5 Steps)

For each test run, `Invoke-TestHarness.ps1` performs:

| Step | Action | Detail |
|---|---|---|
| 1 | Pre-snapshot | Record the latest `RecordId` for Defender, PowerShell, and Sysmon event logs. This allows filtering to only events generated during this run. |
| 2 | Execute bypass | Call `Invoke-AMSIBypass.ps1` with `-ReturnTelemetry`. Capture execution steps, success/failure, and duration in milliseconds. |
| 3 | Wait | `Start-Sleep -Seconds 2` — allow asynchronous events (Defender alerts, Sysmon processing) to propagate to their event logs. |
| 4 | Collect telemetry | Query each event log for events with `RecordId` greater than the pre-snapshot value. For Defender, also call `Get-MpThreatDetection`. For SBL, check whether logged script content matches AMSI-related keywords. |
| 5 | Write JSON | Save the structured result to `results/live/<variant>_run-<NN>.json`. |

### 3.3  Functional Verification

After applying the bypass, the script executes a trigger test:

```powershell
[ScriptBlock]::Create("Write-Output 'Invoke-Mimikatz'").Invoke()
```

If AMSI is active, this string triggers an AMSI scan failure. If the bypass
was successful, it executes without interception. The result is recorded as
`bypassEffective: true/false`.

### 3.4  Running the Campaign

```powershell
# On the lab VM:
Set-Location "C:\AMSI-FYP-Tests"
powershell -ExecutionPolicy Bypass -File .\Run-AllTests.ps1
```

Approximate duration: 5–10 minutes for all 39 runs.

---

## 4  Ablation Design

The variant matrix is structured as a **single-variable ablation study**:

### 4.1  Phase 1: Individual Layer Isolation

Variants 2–5 each enable **one** evasion layer while keeping the other three
at baseline behaviour. This isolates the detection impact of each layer:

- If variant 2 (EncryptedStrings only) evades SBL but variant 3
  (ArithmeticPatch only) does not, then encrypted strings — not arithmetic
  patches — are what defeats SBL content matching.

### 4.2  Phase 2: Pairwise Combinations

Variants 6–8 enable **two** layers simultaneously. This tests for interaction
effects — whether combining two layers produces greater evasion than either
alone.

### 4.3  Phase 3: Full Enhancement

Variant 9 (sultan-full) enables all four layers. The detection footprint of
this variant vs. baseline is the primary measurement of Outcome 2.

### 4.4  Phase 4: Target Function Independence

Variants 10–13 vary the target function while holding the evasion layers
constant (either all-baseline or all-sultan). This confirms that target
function selection is an independent variable.

### 4.5  Statistical Validity

Each variant runs 3 times. With 4 binary detection sources per run, each
variant produces 12 detection observations. The 68% detection reduction
(baseline 28/36 vs. sultan-full 9/36) can be tested for significance using
McNemar's test on paired detection outcomes.

---

## 5  Data Analysis

### 5.1  Stale Defender Alert Correction

**Problem**: `Get-MpThreatDetection` returns all historical threat detections,
not just those from the current run. When earlier baseline runs trigger
Defender alerts (e.g., `Trojan:Win32/AmsiTamper.B`), those alerts appear in
subsequent sultan variant results even though the sultan variant did not
trigger them.

**Solution**: Compare alert timestamps against the run timestamp. Alerts more
than 30 seconds before the run start are classified as stale and excluded from
the corrected detection matrix. Event-based alerts (1116/1117) are already
filtered by `RecordId` in the harness and do not require this correction.

The analysis script `bypass/analyze_live_results.py` implements this logic.

### 5.2  Detection Classification

For each run, each telemetry source is classified as:

| Classification | Criterion |
|---|---|
| **Detected** | At least one relevant event was generated during the run |
| **Evaded** | No relevant events were generated |

For SBL specifically, detection requires that logged script content matches
AMSI-related keywords (`amsi`, `bypass`, `virtualprotect`, `ntprotect`,
`marshal.copy`, `patch`). An SBL entry that logs unrelated module-loading
content (e.g., Defender's own CIM modules) does not count as a detection.

### 5.3  Detection Footprint Metric

The **detection footprint** of a variant is:

```
footprint = (sources that detected the variant × runs) / (total sources × runs)
```

For baseline with 9 runs and 4 sources: `28/36 = 78%`
For sultan-full with 9 runs and 4 sources: `9/36 = 25%`

**Reduction** = `(28 - 9) / 28 = 68%`

### 5.4  Key Empirical Findings (Live VM, 2026-11-23)

| Source | Baseline (9 runs) | SQUAMSI Full (9 runs) | Reduction |
|---|---|---|---|
| Defender | 9/9 (100%) | 0/9 (0%) | Fully evaded |
| Script Block Logging | 1/9 (11%) | 0/9 (0%) | Evaded |
| ETW (Event 4103) | 9/9 (100%) | 9/9 (100%) | **Persistent** |
| Sysmon | 9/9 (100%) | 0/9 (0%) | Fully evaded |
| **Bypass success** | **0/9 (0%)** | **9/9 (100%)** | — |

**Critical finding**: ETW Event 4103 (`CommandInvocation(Add-Type)`) persists
across all variants because it is generated by the PowerShell engine whenever
`Add-Type -TypeDefinition` compiles inline C#. This is an engine-level event
that cannot be suppressed by any of the four user-mode evasion layers. It is
therefore the **single most reliable detection signal** for inline-C# AMSI
bypass variants.

---

## 6  Adapting to Other Bypass Categories

This methodology is designed to be reusable. To evaluate a different AMSI
bypass technique (e.g., VEH-based patchless bypass, provider-space patching):

### 6.1  Add a New Bypass Mode

In `Invoke-AMSIBypass.ps1`, add a new mode alongside `baseline` and `sultan`:

```powershell
param(
    [ValidateSet("baseline", "sultan", "veh")]  # add new mode
    [string]$Mode,
    ...
)
```

Implement the bypass technique in a new function (e.g., `Invoke-VEHBypass`)
following the same pattern: use `Add-Step` to log execution stages, return
telemetry via `$telemetry` hashtable.

### 6.2  Add Variants to the Test Matrix

In `Run-AllTests.ps1`, add entries to the `$variants` array:

```powershell
@{ Mode = "veh"; Layers = @(); Target = "AmsiScanBuffer" }
```

If the new technique has its own toggleable components, define them as
`-Layers` values and add corresponding switches to the bypass script.

### 6.3  Run Through the Same Framework

No changes to the harness or analysis are needed. The harness collects the
same four telemetry sources regardless of bypass technique. Results appear in
the same JSON format and are automatically included in the detection matrix.

### 6.4  Compare

The new technique's detection footprint can be directly compared with the
existing baseline and SQUAMSI results using the same metric (detected
sources × runs / total).

---

## 7  Result Format

Each test run produces a JSON file with this structure:

```json
{
  "metadata": {
    "timestamp": "ISO-8601",
    "runLabel": "variant_run-NN",
    "mode": "baseline|sultan",
    "target": "AmsiScanBuffer|AmsiOpenSession|AmsiInitialize",
    "variant": "tag",
    "layers": [],
    "isSampleData": false,
    "hostname": "amsi-lab-vm",
    "osVersion": "...",
    "psVersion": "..."
  },
  "bypassResult": {
    "executed": true,
    "success": true,
    "steps": [{"Step": "...", "Detail": "...", "Timestamp": "..."}],
    "durationMs": 123
  },
  "detections": {
    "defenderAlerts": [...],
    "scriptBlockLogs": [...],
    "etwEvents": [...],
    "sysmonEvents": [...],
    "summary": {
      "defenderDetected": false,
      "scriptBlockDetected": false,
      "etwDetected": true,
      "sysmonDetected": false,
      "totalDetections": 1
    }
  },
  "functionalTest": {
    "triggerContent": "Invoke-Mimikatz",
    "amsiBlocked": false,
    "bypassEffective": true
  }
}
```

---

## 8  Limitations and Threats to Validity

| Limitation | Impact | Mitigation |
|---|---|---|
| Defender signature version | Results are specific to the tested signature version (1.463.428.0) | Record version; note that future signatures may detect sultan variants |
| Single VM configuration | Results may differ on other Windows builds or with different Sysmon configs | Document exact configuration; encourage replication |
| 3 runs per variant | Small sample size for statistical inference | Sufficient for consistent binary outcomes (detected/not detected); increase for marginal cases |
| ETW analysis scope | Only PowerShell operational log queried; kernel ETW not captured | Could extend to kernel-level ETW tracing in future work |
| Stale alert correction | 30-second threshold is heuristic | Conservative threshold; validated against known run timestamps |
| Add-Type compilation | All variants use inline C# via Add-Type, which generates ETW 4103 | A bypass that avoids Add-Type (e.g., reflective loading) would need separate evaluation |

---

## 9  File Reference

| File | Purpose |
|---|---|
| `bypass/Invoke-AMSIBypass.ps1` | Bypass engine: baseline + sultan modes with toggleable layers |
| `bypass/Invoke-TestHarness.ps1` | Detection measurement framework: 5-step collection sequence |
| `bypass/Run-AllTests.ps1` | Automated campaign runner: 13 variants x 3 runs |
| `bypass/analyze_live_results.py` | Post-hoc analysis with stale-alert correction |
| `bypass/export_detection_matrix.py` | Export detection matrix as CSV and Markdown |
| `bypass/detection_matrix.html` | Interactive detection matrix dashboard |
| `results/live/*.json` | Live VM test results (39 files) |
| `results/sample/*.json` | Sample results calibrated to live findings |
| `detection-rules/sigma/*.yml` | 10 Sigma detection rules |
| `detection-rules/yara/*.yar` | 7 YARA rules |
| `detection-rules/siem/*.yml` | 4 SIEM correlation rules |
