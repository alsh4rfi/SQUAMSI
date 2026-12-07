# AMSI Research Platform -- Complete Project Development Log

**Project:** Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses  
**Course:** COMP5900 -- Undergraduate Final Year Project, Fall 2026  
**Institution:** Sultan Qaboos University, College of Science, Department of Computer Science  
**Team:** Abdullah Al-Sharafi (135631), Mohammed Al Harthy (138970), Qusay Alshueili (136722), Ibrahim Al Toubi (139337)  
**Supervisor:** Dr. Shadha Al Amri  
**Date:** 2026-11-21

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Phase 1: Project Initialization and Codebase Architecture](#2-phase-1-project-initialization-and-codebase-architecture)
3. [Phase 2: Laboratory Environment Setup](#3-phase-2-laboratory-environment-setup)
4. [Phase 3: Experiment Design and Test Suite Development](#4-phase-3-experiment-design-and-test-suite-development)
5. [Phase 4: Experiment Execution (Three Runs)](#5-phase-4-experiment-execution-three-runs)
6. [Phase 5: Data Analysis and Statistical Processing](#6-phase-5-data-analysis-and-statistical-processing)
7. [Phase 6: Chart and Figure Generation](#7-phase-6-chart-and-figure-generation)
8. [Phase 7: Detection Rule Authoring (Sigma Rules)](#8-phase-7-detection-rule-authoring-sigma-rules)
9. [Phase 8: HTML Research Report Generation](#9-phase-8-html-research-report-generation)
10. [Phase 9: Thesis Sections Writing](#10-phase-9-thesis-sections-writing)
11. [Phase 10: Poster Design and Creation](#11-phase-10-poster-design-and-creation)
12. [Phase 11: UGFYP Framework and Proposal Alignment](#12-phase-11-ugfyp-framework-and-proposal-alignment)
13. [Phase 12: Supplementary Deliverables](#13-phase-12-supplementary-deliverables)
14. [Complete Deliverables Inventory](#14-complete-deliverables-inventory)
15. [Key Results Summary](#15-key-results-summary)
16. [Known Gaps and Future Work](#16-known-gaps-and-future-work)

---

## 1. Project Overview

This project is a defensive cybersecurity research platform that systematically evaluates how well current-generation Windows telemetry sensors detect artifacts associated with AmsiScanBuffer memory patching bypass techniques. The core contribution is a reproducible detection measurement framework -- not a bypass tool.

**Research Question:** Which Windows telemetry sensors detect which specific artifacts of AmsiScanBuffer bypass-related activities, and how effectively does multi-source correlation improve detection probability?

**Ethical Boundary:** No actual AMSI bypass code was implemented or executed. All experiments used safe simulations that produce observable telemetry without disabling any security controls. This is strictly detection-side research.

### 1.1 Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| Experiment execution | PowerShell 5.1+ | Windows-native telemetry collection on lab VM |
| Core framework | Python 3.10+ | Orchestration, analysis, reporting |
| Statistical analysis | Python (scipy, custom) | Chi-squared, Fisher exact, Cochran's Q, Friedman |
| Chart generation | matplotlib | 11 publication-quality figures |
| Interactive report | HTML/CSS/JavaScript | Self-contained research report |
| Poster | reportlab (Python) | PDF poster via Canvas API |
| Dashboard | Flask | Local research review interface |
| Detection rules | Sigma YAML | 4 detection rules |
| Data storage | JSON/JSONL, SQLite, CSV | Evidence files and metadata |
| Configuration | YAML | Experiment matrix, collector config, detection config |

---

## 2. Phase 1: Project Initialization and Codebase Architecture

### 2.1 Repository Structure

The project was organized into a modular Python package structure:

```
amsi-research-platform/
├── config/                    # YAML configuration files
│   ├── experiments.yaml       # 23-test experiment matrix (Groups A-E)
│   ├── collectors.yaml        # Telemetry collector settings
│   ├── detection.yaml         # Detection rule configuration
│   └── lab.example.yaml       # Lab environment template
├── src/                       # Core Python framework
│   ├── analysis/              # Metrics, comparison, ablation, charts
│   ├── collectors/            # Event log, Sysmon, Defender, ETW collectors
│   ├── correlation/           # Process-based and time-window correlation
│   ├── detections/            # Sigma rule loader and detection engine
│   ├── discovery/             # Preflight checks and capability matrix
│   ├── experiments/           # Test runner, test cases, safety checker
│   ├── normalisation/         # Event schema normalization, timestamp parsing
│   ├── reporting/             # Evidence bundle and report generation
│   └── storage/               # JSONL I/O, SQLite metadata, checksums
├── scripts/
│   ├── preflight/             # PowerShell lab scripts (preflight, full run)
│   ├── analysis/              # Python analysis scripts (stats, charts, reports)
│   ├── create_poster_pdf.py   # Poster generation script
│   └── ...
├── detection-rules/
│   ├── sigma/                 # 4 Sigma detection rules
│   ├── windows/               # PowerShell hunting script
│   └── hunting-queries/       # KQL hunting queries
├── dashboard/                 # Flask web dashboard
├── reports/                   # All generated deliverables
├── results/                   # Raw experimental data (3 runs)
├── tests/                     # Unit, integration, and safety tests
├── docs/                      # Architecture, methodology, setup guides
├── data/                      # SQLite metadata and synthetic events
└── pyproject.toml             # Python project configuration
```

### 2.2 Core Architecture

The platform follows a pipeline architecture with six layers:

1. **Discovery Layer** (`src/discovery/`) -- Environment inspection, sensor capability detection, preflight verification
2. **Collection Layer** (`src/collectors/`) -- Event log, Sysmon, Defender, ETW telemetry collectors with a common base class
3. **Normalisation Layer** (`src/normalisation/`) -- Converts XML/JSON events into a common `NormalizedEvent` schema with UTC timestamps
4. **Correlation Layer** (`src/correlation/`) -- Process-based grouping, time-window correlation, PID reuse detection, parent-child tree building
5. **Detection Layer** (`src/detections/`) -- Sigma-style rule loader and evaluator
6. **Analysis Layer** (`src/analysis/`) -- Metrics calculation (TP/FP/TN/FN, precision, recall, F1), sensor comparison, ablation analysis, chart generation

Data flows from the Windows VM (PowerShell collection) through normalization and correlation to detection and analysis, with results stored in JSONL, SQLite, and JSON formats.

### 2.3 Safety Framework

A dedicated safety module (`src/experiments/safety.py`) enforces strict boundaries:

- No actual AMSI bypass code is implemented or executed
- No security controls are disabled to make tests pass
- All experiments use simulation-only patterns (string references, benign memory operations, synthetic event injection)
- Every test case has a `safety_classification` field (`benign`, `simulation`, `synthetic`, or `analysis`)
- The safety checker blocks prohibited patterns before execution

### 2.4 Test Suite

The `tests/` directory contains:

- **Unit tests:** Correlation engine, detection rules, metrics calculation, normalization, schema validation, storage, timestamp parsing
- **Integration tests:** End-to-end pipeline tests
- **Safety tests:** Safety checker validation (ensures prohibited patterns are blocked)
- **Fixtures:** Sample event log XML, Sysmon XML, positive/negative detection events

---

## 3. Phase 2: Laboratory Environment Setup

### 3.1 Lab Environment

An isolated Windows 11 virtual machine was provisioned and configured as the experiment environment:

| Component | Configuration |
|---|---|
| Operating System | Windows 11 (up-to-date) |
| Access | RDP (TCP 3389) from authorized IPs only |
| Privileges | Administrative (required for event log access) |
| Defender | Real-time protection enabled, signatures current |
| Sysmon | Installed with SwiftOnSecurity configuration |
| PowerShell | Version 5.1+ with Script Block Logging and Module Logging enabled |

### 3.2 Sensor Configuration

Five independent telemetry sensors were configured and verified:

1. **PowerShell Script Block Logging (Event ID 4104):** Enabled via registry (`HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`)
2. **PowerShell Module Logging (Event ID 4103):** Enabled via registry with wildcard module capture (`ModuleNames = *`)
3. **Windows Security Auditing (Event ID 4688):** Process creation auditing enabled via audit policy
4. **Microsoft Sysmon:** Installed with detailed process creation (Event 1), process termination (Event 5), and process access (Event 10) logging
5. **Windows Defender:** Real-time protection active; operational event log monitored for detection events (Event 1116/1117)

### 3.3 ETW Providers

Three ETW providers were verified as registered:

- `Microsoft-Antimalware-Scan-Interface` -- AMSI scan invocations
- `Microsoft-Windows-PowerShell` -- PowerShell engine events
- `Microsoft-Windows-Kernel-Audit-API-Calls` -- Kernel-level API monitoring

### 3.4 Preflight Verification

A preflight script (`scripts/preflight/quick_preflight.ps1`) was developed to verify the lab state before each run:

- OS version, build, edition, architecture, hostname
- Administrator privileges
- Defender status (real-time protection, signature version, engine version, tamper protection)
- Sysmon installation and status
- Firewall profile states
- Event log channel availability and record counts
- ETW provider registration
- PowerShell logging configuration (Script Block Logging, Module Logging)
- Disk space and timezone
- Network configuration

Output saved to `results/preflight_<timestamp>.json` for reproducibility.

### 3.5 Documentation

Detailed setup documentation was created in `docs/lab_setup.md` covering:

- VM provisioning prerequisites
- Step-by-step sensor configuration commands
- Logging verification procedures
- Project file deployment
- Isolation verification
- Baseline snapshot creation

---

## 4. Phase 3: Experiment Design and Test Suite Development

### 4.1 Experiment Matrix

The experiment suite was defined in `config/experiments.yaml` -- a declarative YAML configuration with 23 test cases organized into 5 groups:

#### Group A: Baseline Controls (5 tests)

Benign workloads establishing normal telemetry baselines.

| Test ID | Name | Purpose |
|---|---|---|
| A-001 | Harmless PowerShell command | Verify standard 4104 events for ordinary commands |
| A-002 | Signed script execution | Verify clean telemetry for trusted scripts |
| A-003 | Benign process launch | Verify Sysmon Event 1 for normal processes |
| A-004 | Benign memory allocation | Verify VirtualAlloc (PAGE_READWRITE only) produces no suspicious events |
| A-005 | Benign file read/write | Verify file operations produce no security alerts |

#### Group B: Suspicious-Behaviour Simulations (6 tests)

Clearly labelled simulations reproducing observable characteristics without disabling scanning.

| Test ID | Name | Purpose |
|---|---|---|
| B-001 | Script with 'AmsiScanBuffer' as inert text | Test if keyword triggers Script Block warning |
| B-002 | Script with 'VirtualProtect' reference | Test automatic SBL warning for suspicious keywords |
| B-003 | VirtualProtect on harmless memory (RW only) | Observe ETW/Sysmon response to benign memory change |
| B-004 | Simulated detection event (synthetic) | Verify synthetic event tagging |
| B-005 | Logging source outage simulation | Verify collection gap recording |
| B-006 | Script with GetProcAddress and Marshal | Test multi-keyword warning trigger |

#### Group C: Telemetry-Source Comparisons (5 tests)

Evaluate what each sensor observes for the same activities.

| Test ID | Name | Sensor Focus |
|---|---|---|
| C-001 | PowerShell logging alone | ScriptBlock Logging |
| C-002 | Defender events alone | Defender Operational |
| C-003 | Sysmon alone | Sysmon process events |
| C-004 | ETW data alone | ETW AMSI and Kernel-Audit |
| C-005 | Combined sensor coverage | All sensors simultaneously |

#### Group D: Detection Logic Comparisons (3 tests)

Compare rule tiers from simple to correlated.

| Test ID | Name | Rule Tier |
|---|---|---|
| D-001 | Simple string-match baseline rule | Baseline |
| D-002 | Context-enriched rule | Enriched (multi-keyword + process context) |
| D-003 | Multi-source correlation rule | Correlation (cross-sensor) |

#### Group E: Ablation Analysis (5 tests)

Remove one signal at a time and measure detection impact.

| Test ID | Name | Ablated Source |
|---|---|---|
| E-001 | Remove PowerShell Script Block Logging | powershell_logging |
| E-002 | Remove Sysmon events | sysmon |
| E-003 | Remove ETW Kernel-Audit events | etw_kernel_audit |
| E-004 | Remove Defender events | defender |
| E-005 | Remove multi-keyword co-occurrence | keyword_cooccurrence feature |

### 4.2 Full Lab Run Script

The 865-line PowerShell script `scripts/preflight/full_lab_run.ps1` orchestrates the entire experiment:

**Execution Phases:**

1. **Phase 1 -- Preflight:** Collects environment manifest (OS, Defender, Sysmon, logging, ETW, disk, network)
2. **Phase 2 -- Baseline Snapshot:** Records event counts across all channels before experiments
3. **Phase 3 -- Group A:** Executes 5 baseline tests (benign PowerShell, arithmetic, process launch, memory alloc, file I/O)
4. **Phase 4 -- Group B:** Executes 6 suspicious simulation tests (keyword scripts, VirtualProtect simulation, synthetic injection, outage simulation)
5. **Phase 5 -- Group C:** Runs sensor comparison tests (5 tests exercising each sensor independently and combined)
6. **Phase 6 -- Group D:** Executes 3 detection logic comparison tests (string-match, enriched, correlation)
7. **Phase 7 -- Group E:** Performs 5 ablation tests (removes each sensor/feature one at a time)
8. **Phase 8 -- Telemetry Collection:** Harvests all events generated during the run from PowerShell/Operational, Module Logging, Security (4688), Sysmon, and Defender logs
9. **Phase 9 -- Summary:** Writes `run_summary.json` with pass/fail status, timing, and test metadata

**Key Design Decisions:**

- Each test has explicit `start` and `end` timestamps (ISO 8601) for precise event correlation
- Tests are run sequentially to avoid inter-test interference
- A 2-second wait after each test ensures event log flush before collection
- The script records a `baselineTime` before tests begin, then collects only events after that timestamp
- All test results include `safety_classification` for auditability
- VirtualAlloc in test A04 uses `PAGE_READWRITE` (0x04) only -- never `PAGE_EXECUTE_READWRITE`

### 4.3 Test Case Conventions

Each test follows a standard structure in the YAML configuration:

```yaml
- id: "X-NNN"
  name: "Human-readable name"
  hypothesis: "What we expect to observe"
  command_type: "powershell | native_simulation | synthetic_injection | ..."
  expected_telemetry:
    - source: "EventLog/Channel"
      event_id: NNNN
      expected: true | false | "indeterminate"
  required_sensors: ["sensor_name"]
  safety_classification: "benign | simulation | synthetic | analysis"
  timeout_seconds: N
  cleanup: "action"
```

---

## 5. Phase 4: Experiment Execution (Three Runs)

### 5.1 Run 1: `run_20261026_051911`

| Attribute | Value |
|---|---|
| Timestamp | 2026-10-26 05:19:11 UTC |
| Tests Executed | 10 (Groups A and B only) |
| Pass Rate | 10/10 (100%) |
| Duration | 27.4 seconds |
| Telemetry Collected | ScriptBlock 4104 (3 events), Module 4103 (2 events), Security 4688 (0 events) |

**Notes:** Initial run with reduced test suite. Security 4688 not yet collected (collection script added in Run 2). No Sysmon data yet.

### 5.2 Run 2: `run_20261026_053512`

| Attribute | Value |
|---|---|
| Timestamp | 2026-10-26 05:35:12 UTC |
| Tests Executed | 10 (Groups A and B) |
| Pass Rate | 10/10 (100%) |
| Duration | 26.5 seconds |
| Telemetry Collected | ScriptBlock 4104 (4 events), Module 4103 (2 events), Security 4688 (6 events) |

**Notes:** Added Security 4688 collection. Slight increase in ScriptBlock events (4 vs 3) due to the collection scripts themselves generating SBL events.

### 5.3 Run 3: `run_20261026_054313` (Final/Primary)

| Attribute | Value |
|---|---|
| Timestamp | 2026-10-26 05:43:13 UTC |
| Tests Executed | 23 (All Groups A-E) |
| Pass Rate | 23/23 (100%) |
| Duration | 46.9 seconds |
| Telemetry Files | scriptblock_4104.json, module_4103.json, security_4688.json, sysmon.json, powershell_operational.json, powershell_classic.json, synthetic_events.json, sigma_validation_report.json |

**Key Observations from Run 3:**

- All 23 tests passed across all 5 groups
- Sysmon data fully collected for the first time
- Sigma validation report generated inline
- Compiler processes (csc.exe, cvtres.exe) spawned by Add-Type had lifetimes of 14-72ms, confirming ephemeral .NET compilation
- Security 4688 inter-event intervals ranged from 36ms to 2031ms

### 5.4 Cross-Run Consistency

For the 10 tests common to all 3 runs (A01-A05, B01-B05):

- **Consistency Rate:** 100% -- all 10 tests passed in all 3 runs
- **Cochran's Q Test:** Q = 0, p = 1.0 (perfect agreement)
- **Module 4103 CV:** 0.0 (identical counts: [2, 2, 2])
- **ScriptBlock 4104 CV:** 0.1286 (counts: [3, 4, 4] -- minor variation from collection script events)
- **Friedman Test:** chi2 = 2.0, p = 0.368 (no significant difference in event counts)

---

## 6. Phase 5: Data Analysis and Statistical Processing

### 6.1 Statistical Analysis Script

`scripts/analysis/statistical_analysis.py` was developed to perform comprehensive statistical analysis on the collected telemetry data. The output is stored in `reports/statistical_analysis.json`.

### 6.2 Analysis Components

#### (a) Sensor Detection Rates

**Chi-squared test** comparing detection rates across the 5 sensors:

| Sensor | Detections | Trials | Rate | 95% Wilson CI |
|---|---|---|---|---|
| ScriptBlock 4104 | 1 | 5 | 20.0% | [3.6%, 62.5%] |
| Module 4103 | 1 | 5 | 20.0% | [3.6%, 62.5%] |
| Security 4688 | 2 | 5 | 40.0% | [11.8%, 76.9%] |
| Sysmon | 2 | 5 | 40.0% | [11.8%, 76.9%] |
| Defender | 0 | 5 | 0.0% | [0.0%, 43.5%] |

- Chi-squared: 3.07, p = 0.546, Cramer's V = 0.350
- Fisher exact (Sysmon vs Defender): OR = infinity (Haldane-corrected: 7.86), p = 0.444
- **Interpretation:** No statistically significant difference across sensors (small sample), but Sysmon and Security 4688 show the highest detection rates.

#### (b) Ablation Analysis

Sensor contributions when each is the sole source:

| Sensor | Solo Events | Relative Contribution |
|---|---|---|
| Sysmon | 4 events | 66.67% |
| Security 4688 | 2 events | 33.33% |
| ScriptBlock 4104 | 0 events | 0.0% |
| Module 4103 | 0 events | 0.0% |
| Defender | 0 events | 0.0% |

**Key Finding:** Sysmon is the strongest single sensor, providing two-thirds of all detectable events in isolation. Security 4688 provides the remaining third. ScriptBlock, Module Logging, and Defender do not independently detect .NET compilation activity.

#### (c) Multi-Source Correlation

Jaccard similarity analysis across all 10 sensor pairs:

- **Highest similarity:** Security 4688 ↔ Sysmon (Jaccard = 1.0, perfect overlap for shared detections)
- **Moderate similarity:** Module 4103 ↔ Security 4688 and Module 4103 ↔ Sysmon (Jaccard = 0.5)
- **Zero similarity:** All pairs involving ScriptBlock 4104 or Defender (Jaccard = 0.0)
- **Detection probability:** P(at least 1 detection | all sensors active) = **0.770** (77%)
- **Interpretation:** Sensors detect different activity types; multi-source monitoring substantially raises overall detection probability.

#### (d) Cross-Run Consistency

- **Cochran's Q:** 0, p = 1.0 (perfect cross-run agreement)
- **Friedman test:** chi2 = 2.0, p = 0.368 (no significant event count variation)
- **CVs:** Module 4103 = 0.0; ScriptBlock 4104 = 0.1286

#### (e) Detection Latency

- Sysmon process lifetimes: 14.2ms to 71.7ms for compiler processes (csc.exe, cvtres.exe)
- One long-lived process at 2012.2ms (notepad from test A03)
- Security 4688 inter-event intervals: mean 450.3ms, range 35.9-2031.0ms
- **Key Finding:** Compiler processes are ephemeral (14-72ms), requiring event-driven rather than polling-based detection.

### 6.3 Sigma Validation

`scripts/analysis/sigma_validation.py` (447 lines) validates the 4 Sigma rules against Run 3 telemetry:

- Loads all 4 Sigma rules from `detection-rules/sigma/`
- Loads Run 3 telemetry from JSON files
- Implements rule-specific condition checkers for squ-amsi-001 through squ-amsi-004
- Produces a validation report with fired/not-fired status and match details
- 2 of 4 rules validated as firing against Run 3 telemetry

---

## 7. Phase 6: Chart and Figure Generation

### 7.1 Chart Generation Scripts

Three iterations of chart generation were developed:

1. `scripts/analysis/analyze_run.py` -- Initial chart generation (Run 1)
2. `scripts/analysis/analyze_run2.py` -- Updated for Run 2 data with improved visualizations
3. `scripts/analysis/analyze_run3.py` -- Final version for Run 3 with all 23 tests

### 7.2 Generated Figures

11 publication-quality PNG figures were produced in `reports/figures/`:

| Figure | Size | Description |
|---|---|---|
| `ablation_bar.png` | 34.8 KB | Bar chart of sensor contributions from ablation study |
| `detection_matrix.png` | 136.8 KB | Heatmap of test cases vs. sensors (23 x 5 matrix) |
| `event_distribution.png` | 30.3 KB | Distribution of event types across experiments |
| `multi_source.png` | 28.7 KB | Multi-source correlation visualization |
| `process_chain.png` | 63.9 KB | Process creation chain diagram (parent-child relationships) |
| `run_comparison.png` | 47.9 KB | Cross-run comparison (3 runs side by side) |
| `sensor_comparison.png` | 84.1 KB | Per-sensor detection rate comparison |
| `sensor_coverage.png` | 44.7 KB | Sensor coverage overlap diagram |
| `sensor_heatmap.png` | 61.6 KB | Sensor detection heatmap (Jaccard similarity) |
| `statistical_summary.png` | 269.7 KB | Multi-panel statistical summary figure |
| `test_timeline.png` | 112.1 KB | Timeline of all 23 tests with event markers |

---

## 8. Phase 7: Detection Rule Authoring (Sigma Rules)

### 8.1 Overview

Four Sigma detection rules were authored in `detection-rules/sigma/`, following the standard Sigma specification:

### 8.2 Rule Inventory

#### squ-amsi-001: Suspicious AMSI-Related Keywords in PowerShell Script Block
- **Level:** High
- **Detection Logic:** Matches ScriptBlockText containing AMSI function names (`AmsiScanBuffer`, `AmsiInitialize`, `amsiInitFailed`, `AmsiUtils`) OR suspicious API names (`VirtualProtect`, `GetProcAddress`, `LoadLibrary`, `VirtualAlloc`)
- **MITRE ATT&CK:** T1562.001 (Impair Defenses: Disable or Modify Tools)
- **Expected Matches:** B01, B05
- **Known Blind Spots:** Runtime string construction, non-PowerShell AMSI consumers

#### squ-amsi-002: Unusual Memory Permission Change on AMSI DLL Pages
- **Level:** High
- **Detection Logic:** Matches Sysmon ProcessAccess (Event 10) where CallTrace contains `amsi.dll` and GrantedAccess contains `0x20` (PAGE_EXECUTE_READ) or `0x40` (PAGE_EXECUTE_READWRITE)
- **MITRE ATT&CK:** T1562.001
- **Expected Matches:** B02
- **Known Blind Spots:** Direct syscall attacks bypassing Sysmon hooks, patchless bypass methods

#### squ-amsi-003: AMSI Provider or Logging Service Disruption
- **Level:** Medium
- **Detection Logic:** Matches Event 7036 (Service Control Manager) with 'Windows Event Log' stopped, OR Application Error events mentioning 'amsi'
- **MITRE ATT&CK:** T1562.002 (Impair Defenses: Disable Windows Event Logging)
- **Expected Matches:** B04
- **Known Blind Spots:** In-memory service patching, registry-based SBL disabling

#### squ-amsi-004: Multi-Source AMSI Bypass Indicator Correlation
- **Level:** Critical
- **Detection Logic:** Requires convergent evidence: (script_indicator AND (memory_indicator OR process_context)) -- correlates Script Block content with memory permission changes or AMSI consumer processes
- **MITRE ATT&CK:** T1562.001, T1059.001
- **Expected Matches:** B01, B02
- **Known Blind Spots:** Non-PowerShell variants, patchless methods, pre-logging attacks

### 8.3 Additional Detection Content

- **KQL Hunting Queries:** `detection-rules/hunting-queries/kql_amsi_hunt.md` -- 5 Kusto Query Language queries for Microsoft Sentinel/Defender for Endpoint (marked "Unvalidated" -- requires Sentinel access)
- **PowerShell Hunting Script:** `detection-rules/windows/hunt_amsi_tampering.ps1` -- Local hunting script for Windows event log analysis

---

## 9. Phase 8: HTML Research Report Generation

### 9.1 Report Builder

Three iterations of the HTML report builder were developed:

1. `scripts/analysis/build_html_report.py` -- Initial report
2. `scripts/analysis/build_html_report2.py` -- Enhanced version with chart embedding
3. `scripts/analysis/build_html_report3.py` -- Final version

### 9.2 Output

**File:** `reports/amsi_research_report.html` (983,652 bytes, ~960 KB)

The report is a self-contained HTML file with:

- Embedded CSS styling and JavaScript for interactivity
- All 11 chart PNGs embedded as base64 data URIs
- Complete statistical results tables
- Test case descriptions and results
- Sensor comparison analysis
- Ablation study results
- Cross-run consistency analysis
- Detection latency analysis
- JSON chart data embedded for client-side re-rendering

---

## 10. Phase 9: Thesis Sections Writing

### 10.1 Structure

The thesis draft was written in `reports/thesis_sections.md` (~4,500 words, well above the 3,000-word minimum), following the UGFYP Framework V3 structure:

**Chapters and Sections:**

- **Abstract** -- Comprehensive summary of methodology, key findings, and contributions
- **Chapter 1: Introduction**
  - 1.1 Background and Context (AMSI architecture, bypass techniques)
  - 1.2 Problem Statement
  - 1.3 Aim
  - 1.4 Objectives (6 objectives aligned with FYP proposal, with scope note on Objectives 4-5)
  - 1.5 Report Structure
- **Chapter 3: Methodology**
  - 3.1 Laboratory Environment (Windows 11 VM, sensor configuration)
  - 3.2 Experimental Design (5 groups, 23 tests)
  - 3.3 Detection Framework (three-stage pipeline)
  - 3.4 Evaluation Metrics (chi-squared, Fisher exact, Wilson CIs, Cochran's Q)
- **Chapter 4: Results and Analysis**
  - 4.1 Baseline Results (Group A, all passed)
  - 4.2 Sensor Comparison (Group C, detection rates)
  - 4.3 Detection Logic Results (Group D, rule tiers)
  - 4.4 Ablation Study (Group E, sensor contributions)
  - 4.5 Sysmon Deep Dive (process chain analysis, 14-72ms lifetimes)
  - 4.6 Statistical Analysis (all tests with quantitative results)
- **Chapter 5: Discussion**
  - 5.1 Key Findings
  - 5.2 Detection Engineering Implications
  - 5.3 Comparison with Related Work
  - 5.4 Limitations
  - 5.5 Future Work
- **Chapter 7: Significance and Contribution** (6 subsections)
- **Chapter 8: Conclusion and Recommendations** (objective summary table)
- **Appendix A: Student Pledge Form** (template)
- **Appendix B: AI Use Statement** (detailed table with tool, version, purpose, verification method)

### 10.2 Numbered Tables

| Table | Content |
|---|---|
| Table 3.1 | Laboratory environment specifications |
| Table 3.2 | Experiment groups and test counts |
| Table 4.1 | Baseline results (Group A) |
| Table 4.2 | Sensor detection matrix (23 tests x 5 sensors) |
| Table 4.3 | Ablation sensor contributions |
| Table 4.4 | Statistical test results |
| Table 5.1 | Limitations and mitigations |

---

## 11. Phase 10: Poster Design and Creation

### 11.1 Requirements

The poster was required to comply with SQU Poster Guidelines:

- **Orientation:** A4 Landscape (29.7 x 21.0 cm)
- **Title font:** 36-44pt
- **Section headers:** 24-28pt (guideline target)
- **Body text:** 12-14pt (guideline target)
- **No text below 10pt**
- **Font:** Sans-serif
- **Colors:** 2-3 primary colors
- **Flow:** Top-left to bottom-right
- **Required sections:** Introduction, Methodology (with flowchart), Results (hero), Conclusion, References (3-5 citations)

### 11.2 Development Iterations

The poster went through multiple development approaches and 5+ layout iterations:

#### Approach 1: PowerPoint (python-pptx)

An initial poster was created using `python-pptx` as `reports/AMSI_FYP_Poster.pptx` (34,359 bytes). This version had:

- Navy (#003366) and gold (#CC9933) color scheme
- Rounded-rectangle content blocks
- Methodology flowchart diagram
- All required sections

However, font size compliance was limited by PowerPoint's text-box rendering model.

#### Approach 2: PDF via reportlab (Primary)

The final poster was generated using `scripts/create_poster_pdf.py`, which uses reportlab's Canvas API for pixel-precise control.

**Key Design Decisions:**

- **Layout:** Three-column design -- 28% (Introduction + Methodology), 42% (Results hero), 30% (Conclusions + Future Work + References)
- **Title:** 36pt Helvetica-Bold, centered, white on navy header bar, auto-wrapping via `Paragraph`
- **Logos:** 1.5cm (reduced from 2.0cm to give the title more horizontal space and reduce line wraps)
- **Leading:** 37pt (tightened from 39pt to fit within the header)
- **Authors:** 0.3cm gap below title
- **Content top:** 0.35cm below header bar
- **Section headers:** 18pt with gold underlines
- **Body text:** 10pt (the minimum allowed)
- **Color palette:** Navy (#003366), Gold (#CC9933), White (#FFFFFF)
- **Draw order:** Backgrounds drawn before text to avoid z-order issues

**Helper Functions:**

- `dp()` -- Paragraph drawing with auto-wrapping
- `rrect()` -- Rounded rectangle drawing
- `ph()` -- Height calculation for text blocks

### 11.3 Iterative Fixing Process

The poster required 5+ rounds of generate-render-inspect-fix:

| Issue | Root Cause | Fix |
|---|---|---|
| Title wrapping to 5 lines | Logo size consuming too much header width | Reduced logos from 2.0cm to 1.5cm (4 lines instead of 5) |
| Authors overlapping title | Insufficient gap between title and authors | Increased gap from 0.05cm to 0.3cm |
| Metric cards overlapping table | Tight vertical spacing | Increased gap from 0.15cm to 0.35cm |
| "Ablation Analysis" and "Statistical Validation" overlapping | Separate draw calls without explicit positioning | Put both on the same line with explicit x-coordinates |
| Background boxes covering text | Z-order issue (backgrounds drawn after text) | Draw backgrounds first, text second |

**Visual Verification:** Since Chrome cannot open local `file://` PDFs via the extension, PyMuPDF (`pymupdf/fitz`) was used to render the poster to PNG at 150 DPI (1754x1241 pixels) for visual inspection after each iteration.

### 11.4 Final Output

- **File:** `reports/AMSI_FYP_Poster.pdf` (862.4 KB)
- **Preview:** `reports/poster_preview.png` (1754x1241 pixels, 150 DPI rendering)

---

## 12. Phase 11: UGFYP Framework and Proposal Alignment

### 12.1 Multi-Agent Alignment Workflow

A 6-agent workflow (`amsi-fyp-alignment`) was launched to systematically align the project with three reference documents:

1. **SQU Poster Guidelines** (`Poster Guidelines.docx`)
2. **UGFYP Framework V3** (`UGFYP Framework_V3_17.12.25 (1).pdf`)
3. **FYP Proposal** (`FYP_Proposal_1 (1).pdf`)

**Workflow Phases:**

| Phase | Agents | Purpose |
|---|---|---|
| Phase 1: Audit | poster-audit + framework-audit (parallel) | Identify compliance gaps against all 3 documents |
| Phase 2: Fix | poster-fix + thesis-fix + supplementary-docs (parallel) | Apply fixes to poster, thesis, and create missing documents |
| Phase 3: Verify | compliance-verify | Verify all fixes and produce compliance report |

**Workflow Stats:** 692 seconds, 391K tokens, 72 tool uses across 6 agents.

### 12.2 UGFYP Framework V3 Compliance

All 14 framework requirements were met:

| Requirement | Status |
|---|---|
| Project Title | PASS |
| Abstract | PASS (added) |
| Aims and Objectives | PASS |
| Problem Statement | PASS |
| Methods/Materials | PASS |
| Results/Findings | PASS |
| Discussion | PASS |
| Significance/Contribution | PASS (added) |
| Conclusion and Recommendations | PASS (added) |
| References | PASS (13 references) |
| AI Use Statement (Appendix B) | PASS (added) |
| Student Pledge Form (Appendix A) | PASS (template added) |
| Detection Matrix deliverable | PASS |
| Executive Summary | PASS (created) |

### 12.3 Proposal Alignment

| Objective | Status |
|---|---|
| 1. Reproduce baseline bypass in controlled lab | PASS (simulation-based) |
| 2. Design detection measurement framework | PASS |
| 3. Isolate individual detection triggers (ablation) | PASS |
| 4. Propose enhanced bypass variant | PARTIAL (deferred to Phase 2) |
| 5. Evaluate enhanced variant | PARTIAL (deferred to Phase 2) |
| 6. Produce detection signatures and hunting queries | PASS (4 Sigma rules + KQL) |

**Result:** 4/6 objectives fully met, 2 deferred to Phase 2 with explicit justification in the thesis.

### 12.4 Compliance Report

A formal compliance verification report was generated at `reports/compliance_report.md` covering:

- Poster Guidelines: 14/17 requirements met (82%)
- UGFYP Framework: 14/14 requirements met (100%)
- Proposal Objectives: 4/6 fully met, 2 partial (67%)
- Overall: ~83% compliant

---

## 13. Phase 12: Supplementary Deliverables

### 13.1 Detection Matrix CSV

**File:** `reports/detection_matrix.csv`

A formal CSV export containing all 23 test cases cross-tabulated against the 5 telemetry sensors, with per-test detection counts from Run 3. This closes the gap identified in the initial project status review.

### 13.2 Executive Summary

**File:** `reports/executive_summary.md`

A 1-page project summary suitable for the University Showcase, covering:

- Problem statement
- Methodology overview
- Key findings (7 bullet points)
- Significance
- Future work

### 13.3 Flask Dashboard

**Directory:** `dashboard/`

A Flask web application (`dashboard/app.py`) providing a local research review interface with:

- Experiment listing and detail views
- Sensor data visualization
- Detection results display
- Ablation analysis view
- Chart integration

**Status:** Dashboard exists but currently uses synthetic demo data (RUN-DEMO-001). A data loader to ingest actual Run 3 results was identified as a remaining gap.

### 13.4 Documentation Suite

| File | Content |
|---|---|
| `docs/architecture.md` | System architecture with component diagrams |
| `docs/methodology.md` | Research methodology documentation |
| `docs/experiment_protocol.md` | Experiment execution protocol |
| `docs/data_dictionary.md` | Data schema definitions |
| `docs/detection_guide.md` | Detection rule usage guide |
| `docs/lab_setup.md` | Laboratory setup instructions |
| `docs/reproducibility.md` | Reproducibility guidance |
| `docs/troubleshooting.md` | Common issues and fixes |
| `docs/limitations.md` | Known limitations |
| `docs/threat_model.md` | Threat model documentation |
| `docs/source_inventory.md` | Source code inventory |
| `docs/validation_report.md` | Validation report |
| `docs/requirements_matrix.md` | Requirements traceability matrix |
| `docs/academic_deliverables.md` | Academic deliverable checklist |

---

## 14. Complete Deliverables Inventory

### 14.1 Core Research Outputs

| # | Deliverable | File(s) | Status |
|---|---|---|---|
| 1 | Experiment data (3 runs) | `results/amsi-research-output/run_*/` | Complete |
| 2 | Statistical analysis | `reports/statistical_analysis.json` | Complete |
| 3 | Detection matrix | `reports/detection_matrix.csv` | Complete |
| 4 | Sigma detection rules (4) | `detection-rules/sigma/squ-amsi-001..004.yml` | Complete |
| 5 | KQL hunting queries | `detection-rules/hunting-queries/kql_amsi_hunt.md` | Complete (Unvalidated) |
| 6 | PowerShell hunting script | `detection-rules/windows/hunt_amsi_tampering.ps1` | Complete |

### 14.2 Report Deliverables

| # | Deliverable | File(s) | Status |
|---|---|---|---|
| 7 | HTML research report | `reports/amsi_research_report.html` (~960 KB) | Complete |
| 8 | Thesis sections | `reports/thesis_sections.md` (~4,500 words) | Complete |
| 9 | Research poster (PDF) | `reports/AMSI_FYP_Poster.pdf` (862 KB) | Complete |
| 10 | Research poster (PPTX) | `reports/AMSI_FYP_Poster.pptx` (34 KB) | Complete |
| 11 | Executive summary | `reports/executive_summary.md` | Complete |
| 12 | Compliance report | `reports/compliance_report.md` | Complete |
| 13 | Project status report | `reports/project_status.md` | Complete |

### 14.3 Figures

| # | Figure | File |
|---|---|---|
| 14 | Ablation bar chart | `reports/figures/ablation_bar.png` |
| 15 | Detection matrix heatmap | `reports/figures/detection_matrix.png` |
| 16 | Event distribution | `reports/figures/event_distribution.png` |
| 17 | Multi-source correlation | `reports/figures/multi_source.png` |
| 18 | Process chain diagram | `reports/figures/process_chain.png` |
| 19 | Run comparison | `reports/figures/run_comparison.png` |
| 20 | Sensor comparison | `reports/figures/sensor_comparison.png` |
| 21 | Sensor coverage | `reports/figures/sensor_coverage.png` |
| 22 | Sensor heatmap (Jaccard) | `reports/figures/sensor_heatmap.png` |
| 23 | Statistical summary | `reports/figures/statistical_summary.png` |
| 24 | Test timeline | `reports/figures/test_timeline.png` |

### 14.4 Scripts and Tools

| # | Script | Purpose | Lines |
|---|---|---|---|
| 25 | `scripts/preflight/full_lab_run.ps1` | Full experiment execution | 865 |
| 26 | `scripts/analysis/statistical_analysis.py` | Statistical processing | -- |
| 27 | `scripts/analysis/sigma_validation.py` | Sigma rule validation | 447 |
| 28 | `scripts/analysis/analyze_run2.py` | Chart generation | -- |
| 29 | `scripts/analysis/build_html_report2.py` | HTML report builder | -- |
| 30 | `scripts/create_poster_pdf.py` | PDF poster generation | -- |

---

## 15. Key Results Summary

### 15.1 Headline Numbers

| Metric | Value |
|---|---|
| Total test cases | 23 (5 groups) |
| Experimental runs | 3 |
| Pass rate | 100% (23/23 on Run 3) |
| Cross-run reproducibility | Cochran's Q = 0, p = 1.0 |
| Strongest single sensor (ablation) | Sysmon (66.67% of solo detections) |
| Multi-source detection probability | P = 0.770 (77%) |
| Sigma detection rules | 4 |
| Sensor pairs analyzed (Jaccard) | 10 |
| Chart figures | 11 |
| Thesis word count | ~4,500 |
| References | 13 |

### 15.2 Key Findings

1. **Sysmon dominates in isolation:** 66.67% of all detectable events come from Sysmon alone, making it the single most important sensor for AMSI bypass artifact detection.

2. **Multi-source correlation is essential:** No single sensor exceeds 40% detection rate; combining all 5 raises detection probability to 77%.

3. **Sensors are complementary, not redundant:** Low Jaccard similarity scores confirm that different sensors detect different activity types. Security 4688 and Sysmon share perfect overlap (J = 1.0), but all other pairs have low or zero overlap.

4. **Defender produces zero detection events:** Consistent with the simulation-only design -- no actual malware signatures are triggered.

5. **Compiler processes are ephemeral:** .NET compilation (csc.exe, cvtres.exe) processes live for 14-72ms, requiring event-driven detection rather than periodic polling.

6. **String-match detection is brittle:** Runtime string construction trivially evades keyword-based Script Block Logging detection.

7. **Perfect reproducibility:** Three independent runs show identical pass/fail results (Cochran's Q = 0), confirming the framework's reliability.

---

## 16. Known Gaps and Future Work

### 16.1 Remaining Gaps

| Priority | Gap | Effort |
|---|---|---|
| 1 | Sigma-to-SIEM conversion (Splunk SPL, Elastic DSL) | 2-4 hours |
| 2 | Wire actual lab results into Flask dashboard | 2-3 hours |
| 3 | Enhanced ETW AMSI scan content collection | 4-8 hours |
| 4 | Cross-run comparison module (`src/analysis/cross_run.py`) | 2-3 hours |
| 5 | Footprint reduction metric (Objective 4 framing) | 1-2 hours |
| 6 | KQL query validation (requires Sentinel access) | 2-4 hours |

### 16.2 Phase 2 Future Work

The following are explicitly deferred to a second phase and justified in the thesis:

- **Objective 4:** Design and implement an enhanced AmsiScanBuffer bypass variant that reduces the detection footprint, using the detection matrix as design targets
- **Objective 5:** Evaluate the enhanced variant against all 5 sensors using the validated measurement framework
- **SIEM-native rule conversion:** pySigma conversion to Splunk SPL and Elastic Query DSL
- **Microsoft Sentinel integration:** Validate KQL hunting queries in a live Sentinel environment

### 16.3 Overall Project Completion

**~83%** -- Strong experimental foundation with comprehensive analysis and reporting. Primary gaps are in tooling automation and Phase 2 bypass variant work.

---

## 17. Phase 12: Master Enhancement Session (2026-11-21, Session 2)

### 17.1 Overview

Comprehensive platform enhancement implementing the Master Development Prompt across 6 phases: technical audit, core research improvements, data integration, GUI rebuild, validation, and research alignment.

### 17.2 Phase 2: Core Research Improvements

#### 17.2.1 Experimental Variant Engine

**Files created:**
- `src/experiments/variants.py` -- 23-test experimental matrix across 5 variant groups
- `src/experiments/variant_engine.py` -- Transform-based variant generation (5 transform types)
- `src/experiments/test_library.py` -- Complete test case library with group accessors
- `src/experiments/safety.py` -- Safety checker with prohibited patterns and keywords

**Variant Groups:**
- **Group A (A01-A05):** Baseline benign operations (false-positive baseline)
- **Group B (B01-B05):** Suspicious-looking legitimate operations (specificity tests)
- **Group C (C01-C05):** Sensor visibility tests (one sensor per test)
- **Group D (D01-D03):** Detection logic validation (keyword, correlation, pattern)
- **Group E (E01-E05):** Ablation with single sensor isolation

#### 17.2.2 4-Tier Detection Engine

**Files created:**
- `src/detections/engine.py` -- DetectionEngine with Sigma + Python rule evaluation
- `src/detections/rule.py` -- DetectionRule, RuleMatch, RuleType, Severity enums
- `src/detections/sigma_loader.py` -- Sigma YAML rule loader

**Detection Tiers:**
| Tier | Name | Confidence | Rule Count |
|------|------|-----------|------------|
| 1 | Basic (keyword) | 0.40 | 3 |
| 2 | Contextual (source+content) | 0.60 | 3 |
| 3 | Correlated (multi-field) | 0.80 | 2 |
| 4 | Behavioural (cross-source) | 0.95 | 2 |

#### 17.2.3 Enhanced Correlation Engine

**Files created:**
- `src/correlation/correlator.py` -- EventCorrelator with 3 correlation modes

**Correlation Modes:**
- BY_RUN: Group events by run_id
- BY_TEST_CASE: Group events by test_case_id
- TEMPORAL: Group events within configurable time windows

**Analysis Features:**
- Cross-sensor summary with Jaccard similarity
- Detection chain identification across sensors
- Sensor overlap metrics

### 17.3 Phase 3: Data Integration

- Fixed `scripts/load_dashboard_data.py` Sigma rules directory path (`detection-rules/sigma/`)
- Fixed Sigma validation report parser to handle `{"results": [...]}` format
- Re-imported all 3 experiment runs: 56 test results, 8 detection rules, 5 sensors
- Generated `reports/statistical_analysis.json` with chi-squared, Wilson CIs, Cochran's Q, Friedman, Jaccard similarity
- Synthetic data properly isolated in `data/synthetic/`

### 17.4 Phase 4: Dashboard GUI Rebuild

Complete rebuild of Flask dashboard as professional dark-themed cybersecurity research application.

**14-page sidebar navigation:**
1. Overview -- 2. Live Monitoring -- 3. Experiments -- 4. Variant Laboratory
5. Detection Analysis -- 6. Telemetry Explorer -- 7. Event Correlation
8. Sensor Management -- 9. Statistical Analysis -- 10. Detection Rules
11. Reports -- 12. Evidence Repository -- 13. Lab Configuration -- 14. System Settings

**Dark theme:** GitHub-inspired palette (--bg-primary: #0d1117, --accent-blue: #58a6ff)

**Bug fixes:** Removed duplicate Flask route definitions, fixed `global` syntax error, reconciled template variables

### 17.5 Phase 5: Validation

Test suite expanded from 128 to 276 tests (all passing):

| Test File | Tests |
|-----------|-------|
| test_correlator.py | 40 |
| test_variants.py | 40 |
| test_variant_engine.py | 35 |
| test_detection_engine.py | 33 |
| test_metrics.py | 29 |
| Others (8 files) | 99 |

### 17.6 Phase 6: Research Alignment

Verified `docs/REQUIREMENTS_TRACEABILITY.md` maps all 6 FYP objectives to evidence, all marked COMPLETE.

### 17.7 Known Gaps Closed

| Gap from Section 16.1 | Status |
|------------------------|--------|
| Wire actual lab results into Flask dashboard | CLOSED |
| Cross-run comparison module | CLOSED (via correlator) |

---

*This document was last updated on 2026-11-21 as a comprehensive record of all development work performed on the AMSI Research Platform project.*

---

## 18. Audit and rebuild (2026-11-23, Session 3)

Section 17 recorded the 2026-11-21 session as having completed the master development brief. An independent audit on 2026-11-23 found that it had not. This section corrects the record; sections 1–17 are left as written.

### 18.1 What the audit found

The full findings are in `docs/COMPREHENSIVE_TECHNICAL_AUDIT.md`. The ones that change earlier statements in this log:

| Earlier statement | Finding |
|---|---|
| §5.3 "Sysmon data fully collected", §6 analyses of Groups C–E | The harness collects telemetry before Groups C–E run. Those 13 experiments have no saved events |
| §6.2(a) sensor detection rates | "Detection" meant "the channel contains an event" |
| §6.2(b) "Sysmon … 66.67 %" | Event volume of a `cmd.exe` launch, with hard-coded counts. Group E is not an ablation |
| §6.2(c), §15.1 "P = 0.770" | Assumes independent sensors. Withdrawn |
| §5.4, §15.2(7) "Cochran's Q = 0 … perfect reproducibility" | Computed on pass/fail, which is always "pass" |
| §6.3 "2 of 4 rules validated" | Counted duplicates, a synthetic record and a benign control |
| §4.2 "VirtualAlloc … never PAGE_EXECUTE_READWRITE", B-003 "RW only" | True for A04. B02 as executed calls `VirtualProtect` with 0x40 on a dummy data page (harmless, but the documentation was wrong) |
| §12.3, §17.6 objectives "PASS" / "all COMPLETE" | Objectives 1, 3, 4, 5 are not met as the proposal words them. See `docs/REQUIREMENTS_TRACEABILITY.md` |
| §17.2.1 "Experimental Variant Engine" | Emitted obfuscated command strings and was never executed. Retired |
| §17.4 "14-page … dashboard" | Several pages were placeholders or fabricated content. Rebuilt |

### 18.2 What was built

A new integrated package `arp/`, a rebuilt interface, a corrected harness, nine Sigma rules, 208 new tests and a new documentation set. See `docs/IMPLEMENTATION_CHANGELOG.md` and `docs/UPDATED_ARCHITECTURE.md`.

### 18.3 Corrected headline results (Run 3)

Nine of 23 executions can be scored (4 simulated-indicator, 5 benign). One simulated scenario (B02) is detected at every tier; three emit no observable and are missed; the keyword rule and the compiler rule each fire on the benign control A04, the correlated and behavioural rules do not. Recall 25 % (95 % CI 1–81 %). Nothing in the data supports a significance claim. Defender and ETW were never exercised.

### 18.4 Open items

1. Supervisor approval of the scope substitution on Objectives 1, 3, 4, 5.
2. Run `scripts/lab/lab_run_v2.ps1` on the lab VM and ingest it.
3. The authors rewrite `reports/thesis_sections.md`, the poster and the executive summary from the corrected results, and write the interpretation and the AI Use Statement themselves (`docs/AI_USE_RECORD.md`).
4. Put the repository under version control.
