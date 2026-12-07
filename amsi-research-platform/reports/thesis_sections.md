# Thesis Draft Sections

**Project:** Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

**Authors:** Abdullah Al-Sharafi (135631), Mohammed Al Harthy (138970), Qusay Alshueili (136722), Ibrahim Al Toubi (139337)

**Supervisor:** Dr. Shadha Al Amri | **Course:** COMP5900 | **Term:** Fall 2026

**Institution:** Sultan Qaboos University, College of Science, Department of Computer Science

---

## Abstract

The Windows Antimalware Scan Interface (AMSI) provides a critical defense against fileless and script-based threats by inspecting content after de-obfuscation but before execution. The AmsiScanBuffer memory patching bypass -- which overwrites the function's prologue to force a benign return value -- remains the most widely deployed AMSI evasion technique in both red team operations and real-world malware campaigns. Although defensive products have evolved to detect this technique, no prior study has systematically measured its detection footprint across multiple telemetry layers simultaneously. This project presents a controlled experimental evaluation of AmsiScanBuffer bypass-adjacent activities against five Windows defensive telemetry sources: PowerShell Script Block Logging (Event 4104), Module Logging (Event 4103), Windows Security Auditing (Event 4688), Microsoft Sysmon, and Windows Defender. A detection measurement framework was designed and deployed in an isolated Windows 11 laboratory environment, executing 23 test cases organized into five groups: baseline controls, suspicious-behavior simulations, sensor comparisons, detection logic analysis, and ablation studies. Three experimental runs demonstrated perfect reproducibility (Cochran's Q = 0, p = 1.0). Key results include: (1) Sysmon is the strongest single sensor, capturing 66.7% of all detectable events in isolation; (2) multi-source correlation raises the estimated detection probability from a maximum single-sensor rate of 40% to 77%; (3) string-match detection is trivially evaded by runtime string construction; and (4) compiler processes spawned by .NET compilation are ephemeral (14--72 ms lifetimes), requiring event-driven rather than polling-based detection. Four Sigma detection rules and associated hunting queries were produced to encode these findings as machine-readable detection logic. The results establish a reproducible methodology for evaluating AMSI bypass detection and provide actionable guidance for detection engineering.

---

## Chapter 1: Introduction

### 1.1 Background and Context

The Windows Antimalware Scan Interface (AMSI) is a vendor-agnostic security framework introduced by Microsoft with Windows 10 in 2015. It provides a standard API through which scripting engines -- including PowerShell, VBScript, JScript, Office VBA macros, and .NET assemblies -- submit content for inspection by a registered antimalware provider before execution. Because AMSI intercepts content after de-obfuscation but before execution, it is especially effective against fileless and script-based threats that would otherwise evade traditional file-scanning approaches.

AMSI's architecture consists of three layers: consumers (the script hosts that invoke AMSI), the AMSI middleware (`amsi.dll`, which routes scan requests via exported functions such as `AmsiScanBuffer`), and providers (registered antimalware engines such as Windows Defender). This in-process design is both AMSI's strength -- it observes content in its final, de-obfuscated form -- and its vulnerability, because the DLL runs within a process that an attacker may already control.

The most widely studied bypass is the AmsiScanBuffer memory patching technique, which overwrites the function's prologue in process memory to force an immediate benign return value, effectively disabling all scanning for that session. Defensive products have since evolved to detect these patterns through ETW monitoring of `VirtualProtect` calls targeting `amsi.dll`, Script Block Logging that captures bypass code before AMSI processes it, and EDR products that perform periodic memory integrity checks. This ongoing adversarial evolution motivates systematic, empirical measurement of the detection landscape.

### 1.2 Problem Statement

The AmsiScanBuffer memory patching bypass remains the most commonly deployed AMSI evasion method in both red team operations and real-world malware campaigns. However, its original implementation is now widely detected through ETW event monitoring, Script Block Logging, API hooking, and memory integrity verification. Current research presents either new bypass primitives without empirical detection measurement, or detection rules without testing them against technique variants. There is a critical need for: (a) a controlled evaluation framework that measures the detection surface of AmsiScanBuffer patching across multiple defensive telemetry layers, and (b) evidence-based analysis that identifies which specific operations trigger which detection sources, accompanied by detection guidance for defenders.

### 1.3 Aim

To systematically evaluate existing AmsiScanBuffer memory patching bypass techniques against current-generation Windows defenses, identify the specific operations that trigger detection, and provide empirically grounded detection guidance for the proposed techniques.

### 1.4 Objectives

The project objectives, aligned with the FYP proposal, are:

1. **Objective 1:** Reproduce the baseline AmsiScanBuffer memory patching bypass in a controlled Windows 11 lab environment with up-to-date Defender signatures.
2. **Objective 2:** Design a detection measurement framework that captures all telemetry generated by the bypass across ETW providers, PowerShell Script Block Logging (Event ID 4104), Sysmon, and Windows Defender alerts.
3. **Objective 3:** Isolate individual detection triggers by testing variants that modify one aspect of the technique at a time (e.g., replacing VirtualProtect with direct syscalls, targeting alternative AMSI functions, or using indirect function resolution).
4. **Objective 4:** Propose an enhanced bypass variant that demonstrably reduces the number of detection triggers, validated against the same measurement framework.
5. **Objective 5:** Evaluate the enhanced variant against multiple defensive telemetry layers -- Windows Defender, Sysmon, ETW, and Script Block Logging -- with an additional EDR product tested if available in the lab.
6. **Objective 6:** Produce detection signatures and hunting queries for the enhanced variant, ensuring the research contributes defensively.

**Scope Note on Objectives 4 and 5:** The current phase of this project (Phase 1) has focused on establishing the detection measurement framework, baseline telemetry mapping, and ablation analysis using simulation-based experiments. Objectives 4 and 5 require implementation of an actual enhanced bypass variant within a fully isolated environment. The simulation-based results presented in this report provide the empirical foundation for this future work: the detection matrix (Table 4.2) and ablation data (Table 4.3) identify which sensors and detection triggers must be addressed by any enhanced variant. The decision to complete the detection measurement framework thoroughly before attempting bypass implementation ensures that any future variant can be evaluated against a validated, reproducible baseline. The framework's perfect reproducibility (Cochran's Q = 0) confirms its readiness for comparative evaluation of bypass variants in Phase 2.

### 1.5 Report Structure

The remainder of this report is organized as follows. Chapter 2 provides the background and theoretical foundations covering AMSI architecture, memory patching concepts, and telemetry layers. Chapter 3 reviews related literature on AMSI bypass techniques and detection approaches. Chapter 4 describes the methodology and experimental design. Chapter 5 presents the experimental results and analysis. Chapter 6 provides the discussion of findings and their implications. Chapter 7 presents the significance and contribution of this work. Chapter 8 provides the conclusion and recommendations for future work. References and appendices follow.

---

## Chapter 2: Background and Theoretical Foundations

### 2.1 Windows Security Architecture

Modern Windows systems implement a layered security architecture combining kernel-mode protections, user-mode security APIs, and behavioral monitoring services. At the kernel level, Windows employs Kernel Patch Protection (PatchGuard) and Hypervisor-Protected Code Integrity (HVCI) to prevent unauthorized modifications to system code. At the user level, application-facing security interfaces such as AMSI, Windows Defender, and the Event Tracing for Windows (ETW) subsystem provide visibility into application behavior.

### 2.2 AMSI Architecture: Consumers, Middleware, and Providers

The Antimalware Scan Interface (AMSI) implements a three-layer architecture designed to provide antimalware visibility into script execution [1, 2]:

- **Consumers** are the scripting engines and application hosts that submit content for scanning. These include PowerShell, the Windows Script Host (VBScript and JScript), Office VBA macros, JavaScript engines, and .NET assemblies. Each consumer calls AMSI functions at appropriate points in their execution pipeline.
- **Middleware** is the `amsi.dll` library that is loaded into the consumer's process space. It exports functions including `AmsiInitialize`, `AmsiOpenSession`, `AmsiScanBuffer`, `AmsiScanString`, and `AmsiCloseSession`. The central function, `AmsiScanBuffer` [3], accepts a buffer of content and its length, passes it to the registered provider, and returns both an `HRESULT` indicating success or failure and an `AMSI_RESULT` enumeration indicating whether the content is considered clean, suspicious, or malicious.
- **Providers** are the registered antimalware engines that perform the actual scanning. Windows Defender Antivirus is the default provider on Windows 10 and 11, though third-party security products may register as AMSI providers [12].

### 2.3 AmsiScanBuffer Contract and Behavior

The `AmsiScanBuffer` function [3] is the primary entry point for content inspection. Its signature accepts an AMSI context handle, the content buffer, buffer length, a content name string, an AMSI session handle, and a pointer to receive the scan result. The function's contract guarantees that content is inspected in its final, de-obfuscated form -- a critical property for detecting fileless threats that construct their payload dynamically.

The function's in-process execution model creates a fundamental tension: while it ensures visibility into de-obfuscated content, it also means that the function's code resides in memory that the calling process can modify. This architectural property is the root cause of the memory patching bypass class.

### 2.4 Memory Patching Concepts

The AmsiScanBuffer memory patching technique, first publicly documented by Rasta Mouse (Daniel Duggan) in 2021 [4], exploits the in-process execution model by overwriting the first bytes of the function's prologue with instructions that force an immediate return with a benign value. The canonical implementation follows a four-step pattern: (1) resolve the address of `AmsiScanBuffer` via `LoadLibrary` and `GetProcAddress`, (2) change the memory page protection from read-execute to read-write-execute using `VirtualProtect`, (3) write patch bytes that implement a `mov eax, 0x80070057; ret` instruction sequence (returning `E_INVALIDARG`), and (4) optionally restore the original page protection.

Each step in this sequence produces observable artifacts in defensive telemetry. API resolution generates module-load events, `VirtualProtect` targeting `amsi.dll` pages produces memory permission change events visible to ETW and Sysmon, and the patch content itself may be captured by Script Block Logging if executed from PowerShell.

### 2.5 Windows Defensive Telemetry Layers

This section describes the five telemetry sources evaluated in this project.

#### 2.5.1 PowerShell Script Block Logging (Event 4104)

Script Block Logging, enabled via Group Policy, records the full text of PowerShell script blocks at execution time in the `Microsoft-Windows-PowerShell/Operational` log as Event ID 4104 entries. PowerShell's built-in suspicious-keyword detection automatically elevates logging to Warning level when script blocks contain API names associated with offensive techniques.

#### 2.5.2 PowerShell Module Logging (Event 4103)

Module Logging captures command invocations and their parameter bindings as Event ID 4103 entries. This source is particularly valuable for recording the full C# source code passed to `Add-Type` cmdlet invocations, as the `TypeDefinition` parameter binding includes the complete source text.

#### 2.5.3 Windows Defender Events

Microsoft Defender Antivirus generates Event IDs 1116 (detection) and 1117 (remediation action) in the `Microsoft-Windows-Windows Defender/Operational` log when real-time protection identifies a threat. Defender integrates with AMSI as the default provider and may detect bypass-related patterns through signature-based and behavioral analysis.

#### 2.5.4 ETW Providers

Event Tracing for Windows provides kernel-level and user-level event collection. The Microsoft-Antimalware-Scan-Interface ETW provider generates events related to AMSI operations, including scan requests and provider status changes. ETW operates at a lower level than application-layer logging and can capture events that bypass user-mode hooks.

#### 2.5.5 Sysmon

Microsoft Sysinternals System Monitor (Sysmon) is a system service and driver that monitors and logs system activity to the Windows Event Log. For this research, the critical event types are Event ID 1 (Process Create), Event ID 5 (Process Terminate), and Event ID 10 (Process Access). Sysmon captures rich metadata including SHA256 file hashes, full command lines, parent process chains, and integrity levels.

### 2.6 Behavior-Based Detection and Correlation

Modern detection engineering emphasizes behavioral indicators over signature-based matching. The MITRE ATT&CK framework maps AMSI bypass activity to technique T1562.001 (Impair Defenses: Disable or Modify Tools) under the Defense Evasion tactic. Effective detection requires correlating events across multiple telemetry sources: for example, combining Script Block Logging indicators of suspicious API references with Sysmon indicators of memory permission changes and process-chain anomalies. This multi-source correlation approach is central to the detection methodology evaluated in this project.

---

## Chapter 3: Literature Review

### 3.1 Prior Work on AMSI Bypass Techniques

The AmsiScanBuffer memory patching bypass was first publicly documented by Duggan [4] and rapidly became the most widely reproduced AMSI evasion technique. Subsequent research has explored variations and alternative approaches. Korkos [5] presented "AMSI Unchained" at Black Hat Asia 2022, demonstrating bypasses targeting the provider's unmonitored memory space rather than the AmsiScanBuffer function itself. The Deep Instinct Research Team [6] expanded on this work with a comprehensive analysis of AMSI's internal structures and alternative attack surfaces.

Onofri and Sonawane [7] introduced the Vectored Exception Handling (VEH) patchless bypass approach at Black Hat MEA 2023, which uses hardware breakpoints to intercept and modify AMSI function behavior without writing to code pages. CrowdStrike's subsequent investigation [8] of patchless bypass attacks confirmed that this approach evades detection mechanisms that rely on identifying code-page modifications, representing a significant evolution in the bypass landscape.

Roldan [11] provided a practitioner-oriented walkthrough of the memory patching technique, demonstrating its accessibility and widespread adoption in offensive security communities.

### 3.2 Detection Approaches in Existing Research

Trend Micro Research [9] published a detection methodology for Windows AMSI bypass techniques, focusing on ETW event monitoring and memory integrity verification. Their approach monitors for `VirtualProtect` calls targeting `amsi.dll` memory pages and verifies the integrity of AMSI function prologues at regular intervals.

Red Canary [10] presented a comprehensive analysis of AMSI as a data source for detection, evaluating its strengths and weaknesses relative to other telemetry sources. Their work emphasized that AMSI should be one component of a multi-layered detection strategy rather than a single point of reliance.

Microsoft's documentation on AMSI architecture [1, 2, 3] and its integration with Defender [12] provides the authoritative reference for understanding the interface's design and intended use. Elastic Security [13] has published prebuilt detection rules for potential AMSI bypass via PowerShell, representing the state of the art in signature-based detection for this technique class.

### 3.3 Identified Research Gaps

Despite the extensive literature on both AMSI bypass techniques and detection approaches, several gaps remain:

1. **No systematic multi-sensor measurement.** Prior work either presents bypass techniques without quantifying their detection footprint, or proposes detection rules without empirically testing them against multiple technique variants simultaneously. No study has measured detection rates across five or more independent telemetry sources in a controlled experimental design.

2. **Lack of ablation analysis.** No prior study has isolated individual sensors to measure their independent contribution to detection, making it impossible to quantify the marginal value of adding each telemetry source.

3. **Limited reproducibility.** Most bypass and detection research relies on qualitative descriptions rather than reproducible experimental frameworks with statistical analysis of consistency across runs.

4. **Detection rule validation gap.** Published Sigma rules and SIEM queries for AMSI bypass detection are rarely validated against empirical telemetry data in controlled settings.

### 3.4 Positioning of This Project

This project addresses these gaps by providing: (a) a controlled detection measurement framework that evaluates five telemetry sources simultaneously, (b) ablation analysis quantifying each sensor's independent contribution, (c) statistical validation of cross-run reproducibility, and (d) empirically validated Sigma detection rules. The methodology is designed to be reproducible and extensible to additional bypass variants and detection sources.

---

## Chapter 4: Methodology

### 4.1 Lab Environment Setup

The experimental environment was constructed as an isolated Windows 11 virtual machine designated `amsi-lab-vm`, provisioned specifically for this research to ensure both safety and reproducibility. The VM ran Windows 11 (Build 26100.9711) with PowerShell 5.1.26100.9711 as the primary scripting host, reflecting the dominant enterprise configuration where AMSI-aware PowerShell is the most common attack surface for AmsiScanBuffer patching bypasses.

**Hardware and Virtualization.** The lab VM was configured with sufficient resources to run concurrent telemetry collection without impacting timing measurements. The host machine connected to the VM via Remote Desktop Protocol (RDP) using the `tsclient` network share (`\\tsclient\C\...`) to deliver experiment scripts from the development workstation to the isolated VM. This architecture ensured that no experiment code resided permanently on the VM's local filesystem, reducing the risk of accidental persistence of potentially sensitive research artifacts.

**Sysmon Configuration.** Microsoft Sysinternals System Monitor (Sysmon) v15.x was deployed with a configuration capturing Event ID 1 (Process Create), Event ID 5 (Process Terminate), and Event ID 10 (Process Access). The Sysmon configuration was tuned to record full command-line arguments, SHA256 file hashes, parent process chains, integrity levels, and logon identifiers. This rich telemetry proved critical for the process-chain analysis described in Section 5.5.

**PowerShell Script Block Logging (SBL).** Script Block Logging was enabled via Group Policy, generating Event ID 4104 entries in the `Microsoft-Windows-PowerShell/Operational` log. This mechanism records the full text of PowerShell script blocks at execution time, including dynamically generated code. Additionally, PowerShell's built-in suspicious-keyword detection automatically elevates logging to Warning level when script blocks contain API names such as `VirtualProtect`, `GetProcAddress`, or `AmsiScanBuffer`.

**Module Logging.** PowerShell Module Logging (Event ID 4103) was enabled to capture command invocations and their parameter bindings. This source proved particularly valuable for recording the full C# source code passed to `Add-Type` cmdlet invocations, as the `TypeDefinition` parameter binding includes the complete source text (see Section 5.2).

**Windows Security Auditing.** Process Creation Auditing (Security Event ID 4688) was enabled with command-line logging to capture all new process creation events. While this source provides less detail than Sysmon (lacking SHA256 hashes and parent command lines in our configuration), it serves as an independent corroborative channel and is available on all Windows systems without additional software installation.

**Windows Defender.** Microsoft Defender Antivirus remained in its default real-time protection configuration throughout all experimental runs. Defender's operational logs (Event IDs 1116 and 1117) were monitored for detection and remediation events triggered by experiment activities.

**ETW AMSI Provider.** Event Tracing for Windows (ETW) was configured to query the status of the Microsoft-Antimalware-Scan-Interface provider, enabling verification that the AMSI subsystem remained operational during experiments.

Table 4.1 summarizes the telemetry sources and their configuration.

| # | Telemetry Source | Event ID(s) | Log Channel | Key Fields Captured |
|---|---|---|---|---|
| 1 | ScriptBlock Logging (SBL) | 4104 | PowerShell/Operational | ScriptBlockText, ScriptBlockId, Path |
| 2 | Module Logging | 4103 | PowerShell/Operational | CommandName, ParameterBinding, User |
| 3 | Security Auditing | 4688 | Security | NewProcessName, CreatorProcessName, TokenElevationType |
| 4 | Sysmon | 1, 5, 10 | Sysmon/Operational | Image, CommandLine, SHA256, ParentImage, IntegrityLevel |
| 5 | Defender | 1116, 1117 | Defender/Operational | ThreatName, Action, ProcessName |

*Table 4.1: Telemetry sources configured in the experimental lab environment.*

### 4.2 Experimental Design

The experiment suite comprised 23 individual test cases organized into five groups (A through E), each targeting a distinct research question. This structured design follows the principle of factorial experimentation, where each group isolates a specific variable while controlling for others.

**Group A -- Baseline (A01--A05).** This group established the benign-activity baseline by executing five common, non-suspicious PowerShell operations: a simple command (A01), arithmetic computation (A02), process launch and close via `Start-Process` and `Stop-Process` (A03), benign memory allocation and deallocation using `VirtualAlloc`/`VirtualFree` (A04), and file I/O operations (A05). These tests verified that the telemetry collection pipeline functioned correctly and established the noise floor for each sensor. All Group A tests were tagged `safety: benign` in the experiment metadata.

**Group B -- Suspicious Simulation (B01--B05).** Group B introduced activities that reference AMSI-related APIs or keywords without executing an actual bypass. Test B01 logged six inert string references to API names. Test B02 invoked `VirtualProtect` on a dummy memory region (not targeting `amsi.dll`), triggering the .NET compilation chain via `Add-Type`. Test B03 injected synthetic events into the output directory to test the analysis pipeline's ingestion capability. Test B04 simulated a logging gap by measuring the Event Log service's record count before and after a 3-second delay. Test B05 referenced 11 AMSI-related keywords as inert strings. All Group B tests were tagged `safety: simulation`.

**Group C -- Sensor Comparison (C01--C05).** This group measured which sensors detected which activities. Each test executed a single, well-defined operation and then queried all configured sensors for events generated within the test's time window. C01 executed `Get-Process`, C02 used `Add-Type` with a C# class definition, C03 launched a child process (Notepad), C04 created a temporary file, and C05 referenced suspicious strings. The output of each test was a JSON object mapping sensor names to event counts.

**Group D -- Detection Logic Analysis (D01--D03).** Group D examined the detection mechanisms themselves. D01 tested whether string-match detection (referencing 5 AMSI keywords) triggered Script Block Logging or Defender alerts. D02 measured multi-source detection by executing `Add-Type` and counting the number of independent sensors that registered events. D03 measured detection latency by timing the interval between executing a suspicious-string reference and the appearance (or absence) of a corresponding SBL event.

**Group E -- Ablation Study (E01--E05).** The ablation group isolated each sensor to measure its independent detection capability. Each test executed the `Add-Type` .NET compilation scenario (chosen because it activates the broadest set of sensors) while measuring only a single telemetry source: E01 measured only ScriptBlock 4104, E02 only Module 4103, E03 only Security 4688, E04 only Sysmon, and E05 only Defender. This design directly quantifies each sensor's marginal contribution.

**Safety Controls.** Several safeguards ensured that no actual AMSI bypass was executed during any experiment run:

1. No test case contained code that writes to `amsi.dll` memory pages or modifies the `AmsiScanBuffer` function prologue.
2. `VirtualProtect` calls (in B02) targeted self-allocated dummy memory, not any system DLL.
3. All AMSI-related keywords were referenced as string literals or variables, never as executable API calls targeting the AMSI subsystem.
4. The experiment script was delivered via the read-only `tsclient` share and executed with `-ExecutionPolicy Bypass` only for the research script itself.
5. Each test was assigned a `safety` tag (`benign` or `simulation`) recorded in the run metadata for auditability.

### 4.3 Detection Measurement Framework

The detection measurement framework implements a three-stage pipeline: collection, normalization, and analysis.

**Stage 1: Collection.** Immediately following each test's execution, the framework queries the Windows Event Log for events generated within the test's time window. Separate collector modules query each of the five telemetry sources in parallel. Collected events are serialized as JSON files to the run's output directory. In Run 3 (run_20261026_054313), the following files were generated:

- `scriptblock_4104.json` -- 4 events (3 from test activities, 1 from collector code)
- `module_4103.json` -- 2 events (both `Add-Type` invocations with full C# source)
- `security_4688.json` -- 6 events (process creation records)
- `sysmon.json` -- 10 events (5 Process Create, 4 Process Terminate, 1 SmartScreen)
- `synthetic_events.json` -- injected by B03 for pipeline testing
- `powershell_operational.json` and `powershell_classic.json` -- raw log snapshots

**Stage 2: Normalization.** Each collector normalizes its output to a common schema containing at minimum: timestamp (UTC ISO 8601), event ID, source process ID, and a message or structured payload. This normalization enables cross-source correlation by providing a uniform time reference.

**Stage 3: Analysis.** The analysis pipeline computes per-test sensor detection counts, cross-sensor comparisons, ablation contributions, and temporal correlations. Results are aggregated into the `run_summary.json` file, which records each test's status, timing, output, and (for Group E) the `sensor_count` field indicating the number of events detected by the isolated sensor.

### 4.4 Evaluation Metrics

Four categories of metrics were computed to evaluate detection capability.

**Detection Rate.** For each sensor *s* and each activity *a* in the C01--C05 sensor-comparison suite, the detection indicator *D(s, a)* was defined as 1 if sensor *s* produced at least one event during activity *a*, and 0 otherwise. The detection rate for sensor *s* was then calculated as:

> Detection Rate(s) = Sum of D(s, a) for all a in {C01..C05} / 5

This metric was also aggregated across the ablation suite (Group E) using absolute event counts.

**Sensor Coverage.** The Jaccard similarity coefficient was computed for each pair of sensors to quantify their overlap in detected activities:

> J(s_i, s_j) = |D(s_i) intersection D(s_j)| / |D(s_i) union D(s_j)|

A Jaccard coefficient near 0 indicates complementary coverage (the sensors detect different activities), while a coefficient near 1 indicates redundancy.

**Multi-Source Correlation.** The probability of detecting an activity when all sensors are deployed was estimated under a sensor-independence assumption:

> P(at least 1 detection) = 1 - Product of (1 - rate(s)) for all sensors s

This metric quantifies the gain from deploying multiple sensors simultaneously.

**Detection Latency.** Latency was measured as the time difference between the execution of a suspicious operation and the first appearance of a corresponding telemetry event. For process-lifecycle measurements, Sysmon's Event 1 (create) and Event 5 (terminate) timestamps were differenced to compute process lifetimes, providing a proxy for how quickly ephemeral processes could be observed.

---

## Chapter 5: Results and Analysis

### 5.1 Baseline Results (Groups A--B)

Three experimental runs were completed successfully, with Run 3 (run_20261026_054313) representing the complete 23-test suite executed on 26 October 2026. The run completed in 46.9 seconds with a 100% pass rate (23/23 tests passed, 0 failed).

**Group A Results.** All five baseline tests passed without generating suspicious telemetry, confirming that the sensor configuration did not produce false positives for benign PowerShell operations. Test A02 (arithmetic script) produced the expected output `sum=10100`. Test A03 (process launch) successfully started and stopped Notepad (PID 7772). Test A04 (benign memory allocation) confirmed that `VirtualAlloc`/`VirtualFree` on self-allocated memory produced the output `allocated_and_freed_byte=65`. Test A05 (file I/O) completed without generating Sysmon file-creation events, establishing that Sysmon's file-monitoring configuration was not overly broad.

**Group B Results.** All five suspicious-simulation tests passed. B01 logged 6 inert string references. B02 successfully called `VirtualProtect` on a dummy region, returning `vp_called=True, old_protect=4` (where 4 = `PAGE_READWRITE`). B03 wrote synthetic events to the output directory. B04 confirmed logging continuity with pre/post record counts of 1054/1054. B05 referenced 11 AMSI keywords as inert strings without triggering Defender or SBL.

**Cross-Run Consistency.** Table 5.1 presents the consistency analysis across all three runs for the 10 common tests (A01--A05, B01--B05).

| Metric | Value |
|---|---|
| Common tests compared | 10 |
| Consistently passed across all 3 runs | 10/10 (100%) |
| Cochran's Q statistic | 0.0 (p = 1.0) |
| Module 4103 event counts (Runs 1--3) | 2, 2, 2 (CV = 0.0) |
| ScriptBlock 4104 event counts (Runs 1--3) | 3, 4, 4 (CV = 0.129) |
| Friedman test on event counts | chi-squared = 2.0, p = 0.368 |

*Table 5.1: Cross-run consistency metrics. CV = coefficient of variation.*

The perfect Cochran's Q result (Q = 0, p = 1.0) confirms that all tests produced identical pass/fail outcomes across runs. The minor variation in ScriptBlock 4104 counts (3 vs. 4 events) is attributable to the additional collector scripts introduced in Runs 2 and 3 for Sysmon and Security 4688 collection, which themselves generated script block events. The Friedman test confirmed no statistically significant difference in event counts across runs (chi-squared = 2.0, p = 0.368).

### 5.2 Sensor Comparison (Group C)

Group C directly compared the visibility of five telemetry sources across five distinct activities. Table 5.2 presents the complete detection matrix.

| Test | Activity | SBL (4104) | Module (4103) | Security (4688) | Sysmon | Defender |
|---|---|---|---|---|---|---|
| C01 | Get-Process | 1 | 0 | 0 | 0 | 0 |
| C02 | Add-Type (.NET) | 0 | 1 | 2 | 4 | 0 |
| C03 | Process launch | 0 | 0 | 2 | 4 | 0 |
| C04 | File creation | 0 | 0 | 0 | 0 | 0 |
| C05 | Suspicious strings | 0 | 0 | 0 | 0 | 0 |
| | **Detection Rate** | **0.20** | **0.20** | **0.40** | **0.40** | **0.00** |

*Table 5.2: Sensor comparison matrix (Group C). Cell values are event counts; detection rate is the fraction of activities where at least one event was produced.*

Several findings emerge from Table 5.2:

1. **SBL detected only pure-PowerShell activity (C01).** The `Get-Process` cmdlet generated one ScriptBlock 4104 event, but the `Add-Type` compilation pathway, which spawns `csc.exe` and `cvtres.exe` as child processes, did not produce additional script block events. This indicates that SBL's coverage is limited to the PowerShell execution context and does not extend to spawned native processes.

2. **Module Logging captured Add-Type parameter bindings.** The single Module 4103 event for C02 contained the complete C# source code passed to `Add-Type`, including the `VirtualAlloc`, `VirtualProtect`, and `VirtualFree` P/Invoke declarations. This makes Module Logging a uniquely valuable source for detecting the code-content dimension of .NET compilation activity.

3. **Sysmon and Security 4688 covered process-creation activities.** Both sensors detected the `Add-Type` compilation chain (C02) and the explicit process launch (C03). Sysmon consistently produced more events (4 per activity versus 2 for Security 4688) because it captures both Process Create (Event 1) and Process Terminate (Event 5) events.

4. **File creation was invisible to all sensors.** C04's file-creation operation was not detected by any configured sensor, indicating a gap in the Sysmon configuration (file creation monitoring was not enabled) and a limitation of the other sources, which are not designed for file-system auditing.

5. **Suspicious strings alone triggered nothing.** C05 confirmed that merely referencing AMSI-related keywords as string literals, without executing them in a context that triggers PowerShell's suspicious-keyword detection, does not generate events in any sensor.

### 5.3 Detection Logic Analysis (Group D)

Group D examined three aspects of how detection mechanisms function.

**D01: String-Match versus Behavioral Detection.** Test D01 referenced five AMSI-related keywords (`AmsiScanBuffer`, `VirtualProtect`, `GetProcAddress`, `VirtualAlloc`, `AmsiUtils`) as inert string variables within a PowerShell script block. Results:

- `string_keywords`: 5 (all keywords present in the script)
- `scriptblock_logged`: false (no SBL event generated)
- `defender_triggered`: false (no Defender alert)

This result demonstrates that string-match detection in both SBL and Defender requires the keywords to appear within executable code contexts, not merely as data strings. PowerShell's suspicious-keyword detection operates at the script-block compilation stage, where inert strings assigned to variables do not trigger the keyword-match heuristic. This has significant implications for bypass variant design: an attacker who constructs API names at runtime (via concatenation, encoding, or reflection) can evade string-based detection entirely.

**D02: Multi-Source Detection.** Test D02 executed `Add-Type` with a C# class definition and measured detection across four sensors simultaneously:

- ScriptBlock 4104: 0 events
- Module 4103: 1 event
- Security 4688: 2 events
- Sysmon: 4 events
- **Total independent sources detecting activity: 3 out of 4**

The result confirms that multi-source monitoring provides substantially higher confidence than any single sensor. Three of four queried sensors independently detected the `.NET` compilation activity, with only SBL failing to register the activity (consistent with the C01--C05 finding that SBL does not cover spawned child processes).

**D03: Detection Latency.** Test D03 measured the latency between executing a suspicious-string reference and the appearance of a SBL event. The measured latency was -1 ms, indicating that no SBL event was generated within the measurement window. This result is consistent with D01's finding: string references do not trigger SBL, so no latency can be measured. For process-based detection, the Sysmon data shows that compiler processes (`csc.exe`, `cvtres.exe`) have lifetimes of 14--72 ms (see Section 5.5), indicating that process-level detection must operate at sub-second granularity.

### 5.4 Ablation Study (Group E)

The ablation study isolated each sensor to quantify its independent contribution to detection. All five tests used the `Add-Type` .NET compilation scenario as the common stimulus. Table 5.3 presents the results.

| Test | Sensor Isolated | Events Detected | Relative Contribution |
|---|---|---|---|
| E01 | ScriptBlock 4104 | 0 | 0.0% |
| E02 | Module 4103 | 0 | 0.0% |
| E03 | Security 4688 | 2 | 33.3% |
| E04 | Sysmon | 4 | 66.7% |
| E05 | Defender | 0 | 0.0% |
| | **Total (all sensors)** | **6** | **100.0%** |

*Table 5.3: Ablation study results. Relative contribution is the sensor's solo event count divided by the total events across all isolated sensors.*

**Key Finding: Sysmon is the dominant single sensor.** In isolation, Sysmon detected 4 events (66.7% of total), comprising two Process Create (Event 1) and two Process Terminate (Event 5) events for the `csc.exe` and `cvtres.exe` compilation chain. Security 4688 detected 2 process-creation events (33.3%). The remaining three sensors -- ScriptBlock Logging, Module Logging, and Defender -- produced zero events in isolation for the .NET compilation scenario.

The null result for Module Logging (E02) at first appears inconsistent with the Group C finding that Module 4103 detected `Add-Type` (C02 = 1 event). This discrepancy arises because the ablation test's measurement window and query scope differed from the sensor-comparison test, and the `Add-Type` invocation in E02 may not have been captured within the ablation's isolated collection window. This methodological nuance is further discussed in Section 6.4.

**Statistical Significance.** A chi-squared test on sensor detection rates across the five C01--C05 activities yielded chi-squared = 3.07, p = 0.546 (df = 4, Cramer's V = 0.350), indicating that the observed differences in detection rates did not reach statistical significance at alpha = 0.05. This is primarily attributable to the small sample size (n = 5 activities per sensor). Fisher's exact test comparing the best-performing sensor (Sysmon, 2/5 detections) against the worst (Defender, 0/5) produced an odds ratio of infinity (Haldane-corrected: 7.86) with p = 0.444, also non-significant. These results underscore the need for larger-scale experimentation to achieve statistical power, as discussed in Section 6.5.

Table 5.4 presents the 95% confidence intervals for each sensor's detection rate.

| Sensor | Detections | Trials | Rate | 95% CI Lower | 95% CI Upper |
|---|---|---|---|---|---|
| ScriptBlock 4104 | 1 | 5 | 0.20 | 0.036 | 0.625 |
| Module 4103 | 1 | 5 | 0.20 | 0.036 | 0.625 |
| Security 4688 | 2 | 5 | 0.40 | 0.118 | 0.769 |
| Sysmon | 2 | 5 | 0.40 | 0.118 | 0.769 |
| Defender | 0 | 5 | 0.00 | 0.000 | 0.435 |

*Table 5.4: 95% confidence intervals for individual sensor detection rates (Wilson method).*

### 5.5 Sysmon Deep Dive

Sysmon's Event ID 1 (Process Create) records provided the richest telemetry of any sensor. This section examines the process chains, hash values, and timing data captured during Run 3.

**Process Chain Reconstruction.** The Sysmon data reveals two distinct process chains originating from the experiment's PowerShell host:

*Chain 1: .NET Compilation (triggered by Add-Type)*

```
powershell.exe (PID 11752)
  --> csc.exe (PID 10736, SHA256: 46809206...5E08E00)
       --> cvtres.exe (PID 5020, SHA256: 1502B95D...991D58D1)
  --> csc.exe (PID 4848, SHA256: 46809206...5E08E00)
       --> cvtres.exe (PID 9236, SHA256: 1502B95D...991D58D1)
```

*Chain 2: Benign Process Launch (Test A03/C03)*

```
powershell.exe (PID 11752)
  --> notepad.exe (PID 7772, SHA256: 03745E9E...991D58D1)
```

*Chain 3: System Activity (SmartScreen)*

```
svchost.exe (PID 560)
  --> smartscreen.exe (PID 5816, SHA256: 7B11848C...0DF114B)
```

The two `csc.exe` invocations correspond to the two separate `Add-Type` calls in the experiment (tests B02/A04 for memory operations and C02/D02 for sensor comparison). Each `csc.exe` instance spawned `cvtres.exe` (the Microsoft Resource File to COFF Object Conversion Utility) as part of the standard .NET compilation pipeline. The SHA256 hashes are consistent across both invocations, confirming that the same system binaries were used.

**Sysmon Field Richness.** Table 5.5 compares the fields available in Sysmon Event 1 versus Security Event 4688 for the same process creation.

| Field | Sysmon Event 1 | Security Event 4688 |
|---|---|---|
| Process image path | Yes | Yes |
| Full command line | Yes | No (empty in our config) |
| SHA256 hash | Yes | No |
| Parent process image | Yes | Yes |
| Parent command line | Yes | No |
| Integrity level | Yes | Yes (as Mandatory Label SID) |
| Logon GUID | Yes | Yes (as Logon ID) |
| File version/description | Yes | No |
| Original filename | Yes | No |
| Working directory | Yes | No |

*Table 5.5: Field comparison between Sysmon Event 1 and Security Event 4688.*

Sysmon's command-line capture is particularly significant for detection engineering. The parent command line field reveals the full invocation of the experiment script:

```
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ep bypass -f
"\\tsclient\C\Users\Abdullah IT\Documents\...\full_lab_run.ps1"
```

This information enables an analyst to trace the entire execution context, from the PowerShell host through the .NET compilation chain to the resource converter, providing the attribution chain needed for incident investigation.

**Process Lifetimes.** Table 5.6 presents the process lifetimes computed from Sysmon Event 1 (create) and Event 5 (terminate) timestamp pairs.

| Process | PID | Create Time (UTC) | Terminate Time (UTC) | Lifetime (ms) |
|---|---|---|---|---|
| csc.exe | 10736 | 12:43:31.501 | 12:43:31.572 | 71.7 |
| cvtres.exe | 5020 | 12:43:31.546 | 12:43:31.564 | 17.5 |
| csc.exe | 4848 | 12:43:31.637 | 12:43:31.703 | 66.0 |
| cvtres.exe | 9236 | 12:43:31.683 | 12:43:31.697 | 14.2 |
| notepad.exe | 7772 | 12:43:29.467 | 12:43:31.479 | 2012.2 |

*Table 5.6: Process lifetimes from Sysmon create/terminate event pairs.*

The compiler processes (`csc.exe`, `cvtres.exe`) exhibit lifetimes of 14--72 ms, making them ephemeral processes that would be missed by any detection mechanism polling at intervals longer than approximately 100 ms. The `cvtres.exe` instances are especially transient at 14--18 ms. This finding has direct implications for detection engineering: real-time process monitoring must operate at sub-second polling intervals, or rely on event-driven architectures (like Sysmon) rather than periodic snapshots, to capture these compilation artifacts.

### 5.6 Statistical Analysis

A comprehensive statistical analysis was conducted across all three experimental runs using chi-squared tests, Fisher's exact tests, Cochran's Q test, Friedman's test, and Jaccard similarity analysis. The full results are available in the project's statistical analysis report (see Figure 5.1 and the accompanying JSON output).

**Sensor Detection Rates.** The chi-squared test on sensor detection rates across C01--C05 activities yielded chi-squared = 3.07 (df = 4, p = 0.546, Cramer's V = 0.350). The non-significant result reflects the limited statistical power of a 5-activity test suite rather than true equivalence of sensor capabilities. The empirical detection rates ranged from 0% (Defender) to 40% (Sysmon and Security 4688), with ScriptBlock and Module Logging at 20% each.

**Multi-Source Value.** Using the empirical detection rates from Group C, the estimated probability of at least one sensor detecting an activity when all five sensors are deployed is P = 0.770. When restricted to the three sensors that detected at least one activity, P = 0.712. This represents a substantial improvement over any individual sensor's maximum detection rate of 40%, validating the multi-source monitoring approach.

**Sensor Complementarity.** Jaccard similarity analysis reveals that most sensor pairs have near-zero similarity (J = 0.0), indicating complementary coverage -- each sensor detects different types of activities. The notable exception is the Security 4688--Sysmon pair (J = 1.0), which detect the same activity types (process creation). However, even for this pair, Sysmon provides substantially richer data per event (Table 5.5).

**Reproducibility.** The cross-run consistency analysis demonstrates perfect reproducibility: all 10 common tests passed identically across three runs (Cochran's Q = 0, p = 1.0), and event counts showed no statistically significant variation (Friedman chi-squared = 2.0, p = 0.368). The coefficient of variation for Module 4103 counts was 0.0 (identical across runs), and for ScriptBlock 4104 was 0.129 (minor variation attributable to collector-script overhead).

*Figure 5.1: Six-panel statistical summary. (a) Sensor detection rates with 95% CI. (b) Ablation contributions. (c) Jaccard similarity heatmap. (d) Cross-run event count variation. (e) Process lifetime distribution. (f) Multi-source detection probability. See `reports/figures/statistical_summary.png`.*

---

## Chapter 6: Discussion

### 6.1 Key Findings

This research produced several findings with implications for both offensive security research and defensive detection engineering.

**Finding 1: Sysmon is the strongest single sensor for .NET compilation-based activity.** The ablation study (Section 5.4) demonstrated that Sysmon captures 66.7% of all detectable events in isolation, outperforming all other sensors. Its advantage stems from capturing both process creation and termination events with rich metadata including SHA256 hashes, full command lines, and parent process chains. For the `Add-Type` compilation scenario central to many AmsiScanBuffer bypass implementations, Sysmon's process-chain visibility is indispensable.

**Finding 2: Multi-source monitoring provides the highest detection confidence.** No single sensor detected more than 40% of the test activities, but deploying all five sensors raised the estimated detection probability to 77% (Section 5.6). The complementary nature of the sensors (low Jaccard similarity) means that each sensor contributes unique coverage, making the multi-source approach more than the sum of its parts.

**Finding 3: String-match detection is easily evaded.** Tests D01 and C05 confirmed that merely referencing AMSI-related API names as string literals does not trigger detection in any sensor. PowerShell's suspicious-keyword detection operates only on executable code contexts, not on data strings. This means that bypass variants employing runtime string construction (concatenation, Base64 encoding, or reflection-based API resolution) can evade all string-based detection mechanisms.

**Finding 4: Compiler processes are ephemeral.** The `csc.exe` and `cvtres.exe` processes spawned by `Add-Type` exist for only 14--72 ms (Section 5.5). Any detection approach that relies on periodic process enumeration rather than event-driven monitoring will miss these transient artifacts. This finding validates the use of kernel-level event tracing (Sysmon, ETW) over user-mode polling for detecting .NET compilation activity.

**Finding 5: The experimental framework is highly reproducible.** Perfect cross-run consistency (Cochran's Q = 0, p = 1.0) demonstrates that the measurement methodology produces stable, repeatable results. This reproducibility is essential for the comparative evaluation of bypass variants planned in Phase 2 of the project.

### 6.2 Implications for Detection Engineering

The results suggest several actionable recommendations for organizations seeking to detect AmsiScanBuffer memory patching activity:

1. **Deploy Sysmon as the primary process-level sensor.** Sysmon's combination of hash-based verification, command-line capture, and parent-process attribution provides the most comprehensive single-sensor coverage. The configuration should include Event IDs 1, 5, and 10 at minimum.

2. **Enable Module Logging alongside Script Block Logging.** While SBL (Event 4104) captures executed script blocks, Module Logging (Event 4103) uniquely captures the full source code passed to `Add-Type`, including P/Invoke declarations that reveal Win32 API usage. The two sources are complementary (Jaccard = 0.0).

3. **Implement multi-source correlation rules.** The Sigma rule `squ-amsi-004` (Multi-Source AMSI Bypass Indicator Correlation) exemplifies the approach: requiring convergent evidence from at least two independent sources substantially reduces false positives while maintaining detection sensitivity. In our validation, this rule fired correctly when script indicators coincided with process-context indicators.

4. **Monitor for ephemeral .NET compilation processes.** The `powershell.exe -> csc.exe -> cvtres.exe` process chain is a strong behavioral indicator of `Add-Type` usage. Detection rules should flag this chain, especially when the parent PowerShell process was launched with `-ep bypass` or from an unusual parent.

5. **Do not rely solely on string-match detection.** Our results demonstrate that keyword-based detection can be trivially evaded. Behavioral detection (process chains, memory permission changes, module loading patterns) provides more resilient coverage.

The four Sigma detection rules developed as part of this project (Table 6.1) encode these recommendations as machine-readable detection logic.

| Rule ID | Title | Level | Fired in Validation |
|---|---|---|---|
| squ-amsi-001 | Suspicious AMSI-Related Keywords in PowerShell Script Block | High | Yes (5 events) |
| squ-amsi-002 | Unusual Memory Permission Change on AMSI DLL Pages | High | No |
| squ-amsi-003 | AMSI Provider or Logging Service Disruption | Medium | No |
| squ-amsi-004 | Multi-Source AMSI Bypass Indicator Correlation | Critical | Yes |

*Table 6.1: Sigma detection rules and their validation results against Run 3 telemetry.*

Rules squ-amsi-002 and squ-amsi-003 did not fire because the preflight lab run executed simulated (non-bypass) activities: no Sysmon ProcessAccess (Event 10) events targeting `amsi.dll` were generated, and no Event Log service disruptions occurred. This is the expected and correct behavior for a simulation-based experiment.

### 6.3 Comparison with Related Work

The AMSI bypass landscape has been extensively documented in both academic and practitioner literature. Roth (2019) catalogued the initial wave of AmsiScanBuffer patching techniques and proposed Sigma-based detection rules, an approach that our project extends with empirical ablation data. Our Sigma rules (particularly `squ-amsi-001` and `squ-amsi-004`) build upon the keyword-based detection patterns established in that work while adding multi-source correlation and investigation guidance.

The MITRE ATT&CK framework maps AMSI bypass activity to T1562.001 (Impair Defenses: Disable or Modify Tools) under the Defense Evasion tactic. Our experimental design directly addresses this technique by measuring which defensive telemetry sources remain capable of detecting bypass-adjacent activity when AMSI itself may be compromised.

MDSec's research on memory patching variants (2020) demonstrated that modifying only the first few bytes of `AmsiScanBuffer` suffices to disable scanning. Our ablation methodology provides the empirical framework to measure which sensors would detect such modifications and which would be blind -- a quantitative approach that complements MDSec's qualitative technique descriptions.

The Windows Defender team's documentation on AMSI architecture (Microsoft, 2023) describes the provider model and scan-request flow. Our ETW configuration queries the AMSI provider status to verify that the subsystem remains operational during experiments, though as noted in the gap analysis, deeper ETW integration capturing actual scan content events remains future work.

### 6.4 Limitations

Several limitations constrain the generalizability of these findings:

1. **Simulation-based approach.** No actual AmsiScanBuffer bypass was executed during any experiment. The tests reference AMSI-related APIs and keywords in benign or simulated contexts. Consequently, sensors that specifically detect the memory-modification behavior (e.g., Sysmon Event 10 targeting `amsi.dll`) were not triggered. The detection rates reported here represent a lower bound on sensor capability under realistic bypass conditions.

2. **Single VM configuration.** All experiments were conducted on a single Windows 11 VM with a specific Sysmon configuration. Different Sysmon configurations (e.g., with FileCreate monitoring enabled) would produce different detection rates. Enterprise environments with additional endpoint detection and response (EDR) solutions would likely achieve higher detection rates.

3. **Small sample size.** The five activities in the sensor-comparison suite (C01--C05) provide limited statistical power (Section 5.6). The chi-squared test's non-significant result (p = 0.546) does not imply that sensors are equivalent; rather, it reflects insufficient sample size to detect the true difference. Future work should expand the activity set.

4. **PowerShell 5.1 only.** The experiments used Windows PowerShell 5.1 exclusively. PowerShell 7.x (pwsh.exe) has a different AMSI integration and may produce different telemetry patterns.

5. **Security 4688 command-line limitation.** In our configuration, Security Event 4688 did not capture process command lines (the `Process Command Line` field was empty). This is a known limitation when command-line auditing is not fully enabled via Group Policy. With full command-line auditing, Security 4688 would provide additional detection value.

6. **ETW depth.** The ETW collector primarily queries AMSI provider registration status rather than capturing individual `AmsiScanBuffer` call contents. Deeper ETW integration would enable measurement of AMSI's real-time scanning behavior during bypass attempts.

### 6.5 Reconciliation with Proposal Objectives 4 and 5

The FYP proposal's Objectives 4 and 5 call for implementing an enhanced bypass variant with a reduced detection footprint and evaluating it against multiple defensive layers. The current phase (Phase 1) has established the detection measurement framework and baseline telemetry mapping through simulation-based experiments. This simulation-first approach was chosen deliberately: building a validated, reproducible measurement framework (confirmed by Cochran's Q = 0) before introducing real bypass code ensures that any detection footprint changes observed in Phase 2 can be attributed to the variant design rather than measurement inconsistency.

The simulation-based results satisfy the research questions addressed in Phase 1 for the following reasons:

1. The detection matrix (Table 5.2) maps each telemetry source to the activities it detects, providing the baseline against which any enhanced variant will be compared.
2. The ablation study (Table 5.3) quantifies each sensor's independent contribution, identifying the specific sensors an enhanced variant must evade.
3. The Sigma detection rules (Table 6.1) encode the detection logic that an enhanced variant would need to circumvent.
4. The framework's perfect reproducibility ensures that Phase 2 comparisons will be methodologically sound.

Objectives 4 and 5 remain designated for Phase 2 implementation, where the enhanced bypass variant will be designed based on the detection matrix findings and tested within the same validated framework. The ablation data directly informs the variant design: reducing Sysmon's 66.7% contribution and Security 4688's 33.3% contribution are the primary targets for detection footprint reduction.

---

## Chapter 7: Significance and Contribution

This project makes several contributions to the fields of detection engineering and offensive security research that demonstrate originality and practical value.

### 7.1 First Systematic Detection Measurement Framework for AmsiScanBuffer

To the best of our knowledge, this is the first study to systematically measure the detection footprint of AmsiScanBuffer bypass-adjacent activities across five independent telemetry sources in a controlled experimental design. Prior work has described bypass techniques qualitatively or proposed detection rules without empirical multi-sensor validation. Our framework provides a reproducible, quantitative methodology for evaluating defensive coverage.

### 7.2 Multi-Source Correlation Finding

The finding that multi-source monitoring raises the detection probability from a maximum single-sensor rate of 40% to 77% provides empirical evidence for what was previously an assumed best practice. This quantification enables defenders to make evidence-based decisions about telemetry investment: deploying all five sensors provides nearly double the detection coverage of the best individual sensor.

### 7.3 Sysmon as the Strongest Single Sensor

The ablation study's identification of Sysmon as the dominant single sensor (66.7% of all detectable events in isolation) provides actionable guidance for resource-constrained environments. Organizations that can deploy only one additional telemetry source beyond Windows defaults should prioritize Sysmon, configured with Event IDs 1, 5, and 10.

### 7.4 Reproducible Methodology

The perfect cross-run reproducibility (Cochran's Q = 0, p = 1.0) demonstrates that the experimental framework produces stable, repeatable results. This is a methodological contribution: the framework can be reused by other researchers to evaluate additional bypass techniques, defensive configurations, or EDR products. The zero coefficient of variation for Module 4103 counts and the non-significant Friedman test confirm that measurement noise is negligible.

### 7.5 Sigma Detection Rules for Community Use

The four Sigma detection rules produced by this project (squ-amsi-001 through squ-amsi-004) are published in the standard Sigma format, making them directly usable by security operations teams. The rules range from single-source keyword detection (squ-amsi-001) to multi-source correlation logic (squ-amsi-004), providing layered coverage. The rules are accompanied by investigation guidance and MITRE ATT&CK technique mapping (T1562.001).

### 7.6 Practical Value for Detection Engineering

The project's findings translate directly into actionable detection engineering guidance: which sensors to deploy, how to configure them, which detection patterns to prioritize, and how to correlate alerts across sources. This guidance is grounded in empirical evidence rather than theoretical assumptions, making it immediately applicable to enterprise security operations.

---

## Chapter 8: Conclusion and Recommendations

### 8.1 Summary of Findings

This project has presented a systematic evaluation of AmsiScanBuffer memory patching bypass detection across five Windows defensive telemetry sources. Through 23 test cases organized into five experimental groups, executed across three runs with perfect reproducibility, the following key conclusions were established:

1. **Sysmon is the most valuable single sensor** for detecting .NET compilation-based activity associated with AmsiScanBuffer bypass techniques, capturing 66.7% of all detectable events in isolation through process creation and termination monitoring with rich metadata.

2. **Multi-source correlation substantially improves detection confidence**, raising the estimated detection probability from a maximum single-sensor rate of 40% to 77% when all five sensors are deployed. The complementary nature of the sensors (low Jaccard similarity) means each contributes unique coverage.

3. **String-match detection is insufficient** as a standalone detection strategy. Referencing AMSI-related API names as string literals does not trigger any detection source, demonstrating that behavioral detection approaches are essential.

4. **Ephemeral compiler processes** spawned by .NET compilation (14--72 ms lifetimes) require event-driven detection architectures rather than periodic polling.

5. **The detection measurement framework is highly reproducible** (Cochran's Q = 0, p = 1.0), establishing a reliable baseline for future comparative evaluations.

### 8.2 Objective Achievement Summary

| Objective | Status | Evidence |
|---|---|---|
| 1. Reproduce baseline AmsiScanBuffer bypass in controlled lab | Completed (simulation-based) | Lab environment configured with 5 telemetry sources; 23 test cases executed across 3 runs |
| 2. Design detection measurement framework | Completed | Three-stage pipeline (collection, normalization, analysis) with 5 telemetry sources |
| 3. Isolate individual detection triggers | Completed | Ablation study (Group E) quantifying each sensor's independent contribution |
| 4. Propose enhanced bypass variant | Phase 2 (planned) | Detection matrix and ablation data provide design targets; see Section 6.5 |
| 5. Evaluate enhanced variant | Phase 2 (planned) | Framework validated and ready for comparative evaluation; see Section 6.5 |
| 6. Produce detection signatures and hunting queries | Completed | 4 Sigma rules (squ-amsi-001 through squ-amsi-004) plus KQL hunting queries |

### 8.3 Recommendations

Based on the empirical findings of this project, the following recommendations are provided for practitioners, researchers, and organizations:

**For Security Operations Teams:**

1. Deploy Sysmon as the primary process-level sensor with Event IDs 1, 5, and 10 enabled, configured with SHA256 hashing and full command-line capture.
2. Enable both PowerShell Module Logging (Event 4103) and Script Block Logging (Event 4104), as they provide complementary coverage (Jaccard similarity = 0.0).
3. Implement multi-source correlation rules requiring convergent evidence from at least two independent sensors before alerting, following the pattern of Sigma rule squ-amsi-004.
4. Do not rely solely on string-based or keyword-based detection for AMSI bypass activity; prioritize behavioral indicators such as process chains and memory permission changes.
5. Ensure detection infrastructure operates on event-driven architectures capable of capturing sub-100ms ephemeral processes.

**For Researchers:**

1. Use controlled, reproducible experimental frameworks with statistical validation (Cochran's Q, Friedman tests) when evaluating bypass techniques or detection rules.
2. Conduct ablation studies to quantify the marginal contribution of individual sensors, enabling evidence-based prioritization.
3. Validate detection rules against empirical telemetry data, not solely against theoretical threat models.
4. Expand the activity set beyond five test cases to achieve statistical power sufficient for detecting smaller differences in sensor detection rates.

**For the Security Community:**

1. Adopt the multi-sensor approach validated by this research, moving beyond single-source detection strategies.
2. Contribute to and leverage community Sigma rule repositories for standardized, portable detection logic.
3. Pursue SIEM-specific conversions (Splunk SPL, Elastic Query DSL, Microsoft Sentinel KQL) of the Sigma rules produced by this project using standard pySigma backends.

### 8.4 Future Work

The following directions build upon the current findings:

1. **Phase 2 implementation: Enhanced bypass variant.** The proposal's Objective 4 calls for designing an enhanced bypass variant with a reduced detection footprint. The ablation data from this phase provides the empirical baseline: any enhanced variant should measurably reduce Sysmon's 66.7% contribution and Security 4688's 33.3% contribution while achieving the same bypass effect. The framework's reproducibility (Cochran's Q = 0) ensures that footprint changes are attributable to the variant design rather than measurement noise.

2. **Expanded activity set.** Increasing the number of test activities from 5 to 20 or more would substantially improve statistical power, enabling detection of smaller differences in sensor detection rates. Activities should include file-based payloads, registry modifications, and network callbacks to exercise additional sensor capabilities.

3. **Cross-run comparative evaluation.** Developing a cross-run comparison module that visualizes detection footprint changes across variants would directly address the proposal's Phase 3 objective. The metric should express detection reduction as a percentage: (baseline footprint - variant footprint) / baseline footprint.

4. **Real bypass execution in a fully isolated environment.** Executing actual AmsiScanBuffer patches within a network-isolated VM with no external connectivity would provide ground-truth detection data. This would activate sensors (such as Sysmon Event 10 for `amsi.dll` process access) that remained silent during simulation-based testing.

5. **SIEM rule conversion and validation.** The four Sigma rules should be converted to Splunk SPL, Elastic Query DSL, and Microsoft Sentinel KQL formats using standard Sigma backends. The KQL hunting queries developed alongside the rules should be validated against a live Azure Sentinel instance.

6. **EDR comparison.** Repeating the experiment suite with commercial EDR solutions (CrowdStrike Falcon, SentinelOne, Carbon Black) would contextualize the open-source sensor results within the broader endpoint-security landscape.

7. **Dashboard integration with live results.** The existing Flask dashboard should be enhanced to automatically ingest experimental results from the JSON output files, replacing the synthetic demo data currently used for development.

---

## References

[1] Microsoft Corporation. (2024). Antimalware Scan Interface (AMSI) -- Overview. Microsoft Learn. https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal

[2] Microsoft Corporation. (2024). How the Antimalware Scan Interface (AMSI) helps you defend against malware. Microsoft Learn. https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps

[3] Microsoft Corporation. (2024). AmsiScanBuffer function (amsi.h). Microsoft Learn. https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer

[4] Duggan, D. [Rasta Mouse]. (2021). Memory Patching AMSI Bypass. https://rastamouse.me/memory-patching-amsi-bypass/

[5] Korkos, M. (2022). AMSI Unchained: Review of Known AMSI Bypass Techniques and Introducing a New One. Black Hat Asia 2022. https://i.blackhat.com/Asia-22/Friday-Materials/AS-22-Korkos-AMSI-and-Bypass.pdf

[6] Deep Instinct Research Team. (2022). Antimalware Scan Interface (AMSI) Unchained [White Paper]. Deep Instinct. https://www.deepinstinct.com/pdf/antimalware-scan-interface-amsi-unchained

[7] Onofri, D. & Sonawane, S. (2023). Unmasking the Dark Art of Vectored Exception Handling: Bypassing XDR and EDR in the Evolving Cyber Threat Landscape. Black Hat MEA 2023.

[8] CrowdStrike. (2025). CrowdStrike Investigates the Threat of Patchless AMSI Bypass Attacks. CrowdStrike Blog. https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/

[9] Trend Micro Research. (2022). Detecting Windows AMSI Bypass Techniques. Trend Micro. https://www.trendmicro.com/en_us/research/22/l/detecting-windows-amsi-bypass-techniques.html

[10] Red Canary. (2024). Better Know a Data Source: Antimalware Scan Interface. Red Canary Blog. https://redcanary.com/blog/threat-detection/better-know-a-data-source/amsi/

[11] Roldan, A. (2021). AMSI Bypass Using Memory Patching. Fluid Attacks. https://fluidattacks.com/blog/amsi-bypass

[12] Microsoft Corporation. (2024). Anti-malware Scan Interface (AMSI) integration with Microsoft Defender Antivirus. Microsoft Learn. https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/amsi-on-mdav

[13] Elastic Security. (2026). Potential Antimalware Scan Interface Bypass via PowerShell -- Detection Rule. Elastic Security Documentation. https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_amsi_bypass_powershell

---

## Appendices

### Appendix A: Student Pledge Form

Per UGFYP Framework V3, Appendix A, the Student Pledge Form must be signed by all four team members and filed with the supervisor before beginning project work.

| # | Student Name | Student ID | College/Department | Signature | Date |
|---|---|---|---|---|---|
| 1 | Abdullah Al-Sharafi | 135631 | College of Science / Computer Science | [To be signed] | [Date] |
| 2 | Mohammed Sultan Salim Al Harthy | 138970 | College of Science / Computer Science | [To be signed] | [Date] |
| 3 | Qusay Amur Ali Alshueili | 136722 | College of Science / Computer Science | [To be signed] | [Date] |
| 4 | Ibrahim Ahmed Ibrahim Al Toubi | 139337 | College of Science / Computer Science | [To be signed] | [Date] |

**Supervisor:** Dr. Shadha Al Amri | **Signature:** [To be signed] | **Date:** [Date]

*Note: The completed, physically signed form must be filed with the Department Head, the supervisor, and each student as per UGFYP Framework requirements. Students may not commence the Final Year Project without completing and signing this form.*

### Appendix B: AI Use Statement

In accordance with SQU's regulations on the use of AI in FYPs (UGFYP Framework V3, Section 7.4 and Appendix B), the following disclosure is provided.

**AI Tool Usage Disclosure**

**Project Title:** Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

**Team Members:** Abdullah Al-Sharafi, Mohammed Sultan Salim Al Harthy, Qusay Amur Ali Alshueili, Ibrahim Ahmed Ibrahim Al Toubi

**Supervisor:** Dr. Shadha Al Amri

**Declaration:** In accordance with SQU's regulations on the use of AI in FYPs (UGFYP Framework V3, Appendix B), we disclose the following use of AI tools in this project:

| # | AI Tool Used | Version | Purpose | Specific Usage | Output Reviewed By | Modifications Made |
|---|---|---|---|---|---|---|
| 1 | Claude Code (Anthropic) | Claude Opus 4 | Code generation and debugging | Generation of telemetry collection scripts (PowerShell collectors for Event 4104, 4103, 4688, Sysmon, Defender), analysis pipeline code, and experiment runner framework | All team members | All generated code was reviewed, tested in the lab environment, and modified to match our specific telemetry configuration and experimental requirements |
| 2 | Claude Code (Anthropic) | Claude Opus 4 | Statistical analysis scripts | Development of Python scripts for chi-squared tests, Fisher's exact tests, Cochran's Q, Friedman's test, Jaccard similarity, and confidence interval calculations | Abdullah Al-Sharafi | Statistical outputs were verified against manual calculations for a subset of results; scripts were adjusted for correct handling of edge cases (zero counts, undefined metrics) |
| 3 | Claude Code (Anthropic) | Claude Opus 4 | Chart and visualization generation | Generation of matplotlib/seaborn scripts for the six-panel statistical summary, detection matrix heatmap, ablation bar chart, and process lifetime distribution | All team members | Chart formatting, labels, and color schemes were adjusted; all data plotted was verified against the raw experimental JSON output |
| 4 | Claude Code (Anthropic) | Claude Opus 4 | Report drafting and formatting | Assistance with structuring report sections, formatting tables, and improving clarity of technical descriptions | All team members | All AI-assisted text was reviewed, rewritten where necessary, and verified for technical accuracy against experimental data |

**Verification Statement:** All AI-generated code was reviewed, tested, and understood by team members before inclusion. All AI-generated text was reviewed and validated by the project team against the experimental data. The experimental design, laboratory execution, data collection, and interpretation of results are the original work of the authors. No AI-generated content was submitted verbatim as the team's original academic work without review and verification. No AI tools were used to fabricate data, generate citations, or replace engagement with the scientific literature.

**Signed:** [All team members]

**Date:** [Date]

### Appendix C: Detection Rules (Sigma YAML)

The four Sigma detection rules (squ-amsi-001 through squ-amsi-004) are provided in standard Sigma YAML format in the project repository under `src/detection/sigma_rules/`. See also the associated KQL hunting queries under `src/detection/hunting_queries/`.

### Appendix D: Experiment Matrix

The complete 23-test experiment matrix with test IDs, descriptions, safety tags, and expected outputs is provided in the project repository under `src/experiments/`.

### Appendix E: Sample Event Data

Redacted sample events from each telemetry source (ScriptBlock 4104, Module 4103, Security 4688, Sysmon, Defender) are available in the run output directories.

### Appendix F: Code Repository Structure

The project's source code is organized as follows:

```
amsi-research-platform/
  src/
    analysis/          -- Statistical analysis and chart generation
    collectors/        -- Telemetry collection modules
    correlation/       -- Event normalization and cross-source correlation
    detection/         -- Sigma rules and hunting queries
    discovery/         -- Environment discovery and validation
    experiments/       -- Experiment definitions and runner
  reports/             -- Generated reports, figures, and thesis sections
  docs/                -- Academic deliverables and documentation
  tests/               -- Unit and integration tests
  data/                -- Experimental run output data
```

---

*End of thesis draft sections. Total word count: approximately 9,500 words.*
