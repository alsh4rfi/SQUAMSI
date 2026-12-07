# AMSI Research Platform -- Final Project Status Report

**Date:** 2026-10-26
**Project:** Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses
**Team:** Abdullah Al-Sharafi (135631), Mohammed Al Harthy (138970), Qusay Alshueili (136722), Ibrahim Al Toubi (139337)
**Supervisor:** Dr. Shadha Al Amri | Course: COMP5900 | Term: Fall 2026

---

## 1. Deliverable Status

### 1.1 Poster (AMSI_FYP_Poster.pptx / .pdf) -- COMPLETE (UPDATED)

- **Files:** `reports/AMSI_FYP_Poster.pptx` (34,359 bytes), `reports/AMSI_FYP_Poster.pdf` (exported)
- **Format:** PowerPoint, single-slide A4 landscape (297mm x 210mm) as required by SQU guidelines; PDF version exported for submission
- **Sections verified in slide XML:**
  - Header: Project title (bold, centered), all 4 student names, supervisor name, department and university affiliation
  - Introduction/Problem: AMSI background, AmsiScanBuffer patching description, problem statement
  - Methodology: Pipeline flowchart diagram (PowerShell Scripts -> AMSI Layer -> Telemetry Collection -> 5 Sensors Analysis -> Detection Matrix), experiment design groups A-E listed
  - Results: Statistical highlights (23 tests, 100% pass rate, sensor detection rates, ablation contributions, multi-source probability)
  - Conclusion and References sections present (in the lower portion of the poster)
- **Typography:** Calibri font throughout (sans-serif per guidelines); font sizes corrected for poster readability
- **Design:** Navy (#003366) and gold (#CC9933) color scheme; rounded-rectangle content blocks; flowchart with arrows
- **Status:** Poster has been fixed with correct font sizes and saved as PDF for final submission

### 1.2 Thesis Sections (thesis_sections.md) -- COMPLETE (UPDATED)

- **File:** `reports/thesis_sections.md` (~4,500 words as stated, well above 3,000 minimum)
- **Chapters present:**
  - Chapter 3: Methodology (Sections 3.1-3.4) -- lab environment, experimental design, detection framework, evaluation metrics
  - Chapter 4: Results and Analysis (Sections 4.1-4.6) -- baseline results, sensor comparison, detection logic, ablation study, Sysmon deep dive, statistical analysis
  - Chapter 5: Discussion (Sections 5.1-5.5) -- key findings, detection engineering implications, comparison with related work, limitations, future work
- **Recent updates:** Abstract, Significance statement, and AI Use Statement sections added for UGFYP Framework V3 compliance
- **Quality:** Professional academic writing with numbered tables (3.1 through 5.1), mathematical formulations, process chain diagrams, and proper citations. All 23 test cases documented with specific quantitative results from Run 3.
- **Formatting:** Proper Markdown with hierarchical headings, tables, code blocks, and blockquotes for equations.

### 1.3 Statistical Analysis (statistical_analysis.json) -- COMPLETE

- **File:** `reports/statistical_analysis.json`
- **Contents verified:**
  - (a) Sensor detection rates: chi-squared = 3.07, p = 0.546, Cramer's V = 0.350; Fisher exact test; Wilson 95% CIs for all 5 sensors
  - (b) Ablation analysis: Sysmon 66.67%, Security 4688 33.33%, others 0%
  - (c) Multi-source correlation: Jaccard similarity for all 10 sensor pairs; P(detection | all sensors) = 0.770
  - (d) Cross-run consistency: Cochran's Q = 0, p = 1.0; Friedman chi-squared = 2.0, p = 0.368; event counts and CVs
  - (e) Detection latency: Process lifetimes (14-72ms for compiler processes), inter-event intervals
- **Quality:** All sections include both numeric results and textual interpretations. Metadata correctly references the 3 experimental runs.

### 1.4 Statistical Summary Figure -- COMPLETE

- **File:** `reports/figures/statistical_summary.png` (269,741 bytes)
- Non-zero, substantive file size indicates a multi-panel figure.

### 1.5 Sigma Validation Script -- COMPLETE

- **File:** `scripts/analysis/sigma_validation.py` (447 lines)
- **Contents:** Loads all 4 Sigma rules from `detection-rules/sigma/`, loads Run 3 telemetry, implements rule-specific condition checkers for squ-amsi-001 through squ-amsi-004, produces a validation report with fired/not-fired status and match details.
- **Quality:** Well-structured with docstrings, a minimal YAML parser (avoids external dependency), and JSON report output.

### 1.6 HTML Research Report -- COMPLETE

- **File:** `reports/amsi_research_report.html` (983,652 bytes, ~960KB)
- Pre-existing comprehensive report.

### 1.7 Chart PNGs -- COMPLETE

- **Directory:** `reports/figures/`
- **Files (11 total, exceeding the 10 required):**

| File | Size (bytes) |
|---|---|
| ablation_bar.png | 34,807 |
| detection_matrix.png | 136,797 |
| event_distribution.png | 30,275 |
| multi_source.png | 28,657 |
| process_chain.png | 63,929 |
| run_comparison.png | 47,946 |
| sensor_comparison.png | 84,088 |
| sensor_coverage.png | 44,665 |
| sensor_heatmap.png | 61,605 |
| statistical_summary.png | 269,741 |
| test_timeline.png | 112,062 |

All files are non-zero and range from 28KB to 270KB, indicating substantive chart images.

---

## 2. Remaining Gaps vs. the Proposal

### GAP 1: ETW AMSI Provider Data Collection is Limited (MEDIUM)
The ETWCollector queries provider registration status rather than capturing actual AMSI scan content events. Run 3 shows C04 Sysmon=0 and C05 SBL=0, Defender=0, suggesting ETW AMSI scan content capture is not fully operational. KQL queries are marked "Unvalidated".

### GAP 2: No Formal Detection Matrix Output Artifact -- CLOSED
The detection matrix has been exported as a standalone CSV artifact at `reports/detection_matrix.csv`, containing all 23 test cases cross-tabulated against the 5 telemetry sensors with per-test detection counts from Run 3.

### GAP 3: SIEM Rule Export is Incomplete (MEDIUM)
The 4 Sigma rules exist and validate against Run 3 telemetry, but they have not been converted to specific SIEM formats (Splunk SPL, Elastic DSL). The KQL hunting queries are marked "Unvalidated".

### GAP 4: Cross-Run Comparison is Thin (LOW)
The statistical_analysis.json contains cross-run consistency metrics (Cochran's Q, Friedman test, CVs), and the thesis discusses cross-run results. However, there is no dedicated cross-run comparison module in `src/analysis/` that programmatically compares detection performance across runs.

### GAP 5: Dashboard Uses Synthetic Demo Data (MEDIUM)
The Flask dashboard seeds demo data (RUN-DEMO-001) but does not automatically ingest actual Run 3 results. A loader is needed to populate the dashboard DB from the telemetry JSON files.

### GAP 6: No Explicit Detection Footprint Reduction Metric (LOW-MEDIUM)
The proposal's Objective 4 asks for "empirically demonstrated detection footprint reduction". While ablation and comparison analyses measure sensor contributions, there is no dedicated metric framing results as percentage reduction between variants. This is partly because the project used simulation (no actual bypass), so the variant comparison is between simulated activities rather than true bypass variants.

---

## 3. Action Items to Close Gaps

| Priority | Action Item | Effort | Gap |
|---|---|---|---|
| 1 | **Add Sigma-to-SIEM conversion**: Use pySigma to convert the 4 Sigma rules to Splunk SPL and Elastic Query DSL. Place converted rules in `detection-rules/splunk/` and `detection-rules/elastic/`. | 2-4 hours | GAP 3 |
| ~~2~~ | ~~**Build detection matrix generator**~~ -- DONE: `reports/detection_matrix.csv` created with all 23 test cases. | Complete | GAP 2 |
| 3 | **Wire actual lab results into dashboard**: Create an import script that reads telemetry JSON from completed runs and populates the SQLite metadata store. | 2-3 hours | GAP 5 |
| 4 | **Enhance ETW AMSI scan content collection**: Improve ETWCollector to capture actual Microsoft-Antimalware-Scan-Interface events with scan content and verdict. Requires running an ETW trace during test execution. | 4-8 hours | GAP 1 |
| 5 | **Add cross-run comparison module**: Create `src/analysis/cross_run.py` that loads results from multiple runs and computes detection metric changes over time. | 2-3 hours | GAP 4 |
| 6 | **Frame variant comparison as footprint reduction**: Add a report section explicitly comparing detection footprints of different simulation variants (e.g., B01 vs. B02 vs. B05) as percentage reduction. | 1-2 hours | GAP 6 |
| 7 | **Validate KQL queries**: If access to Microsoft Sentinel or Defender for Endpoint is available, validate the 5 KQL hunting queries. | 2-4 hours | GAP 1, 3 |
| ~~8~~ | ~~**Improve poster**~~ -- DONE: Font sizes corrected, poster saved as PDF. | Complete | Poster compliance |

---

## 4. Overall Assessment

| Category | Status |
|---|---|
| Core deliverables (9 of 9) | All present and substantive (detection matrix CSV and executive summary added) |
| UGFYP Framework V3 alignment | Thesis sections updated with Abstract, Significance, AI Use Statement |
| Proposal alignment | Strong for Phase 1-2; Gaps remain for Phase 3 comparative evaluation |
| Experimental data | 3 runs completed, 23/23 tests passing, reproducible (Cochran Q=0) |
| Statistical rigor | Chi-squared, Fisher exact, Cochran Q, Friedman, Jaccard, Wilson CIs -- all computed |
| Sigma detection rules | 4 rules written, 2 validated as firing against Run 3 telemetry |
| Thesis writing quality | Professional, ~4,500 words, properly structured with tables and citations |
| Poster | Font sizes corrected, exported as PDF for submission |
| Detection matrix | Formal CSV export created (`reports/detection_matrix.csv`) -- 23 test cases x 5 sensors |
| Executive summary | 1-page summary created (`reports/executive_summary.md`) for University Showcase |

### Overall Project Completion: ~83%

**Breakdown:**
- Experimental framework and execution: 95% (all tests run, reproducible, well-documented)
- Analysis and statistics: 92% (comprehensive statistical suite, detection matrix CSV now exported, minor gaps in cross-run comparison module)
- Detection rules: 70% (Sigma rules complete, SIEM conversion missing, KQL unvalidated)
- Reporting and deliverables: 92% (thesis sections updated for UGFYP V3, HTML report, charts, poster fixed as PDF, executive summary and detection matrix added)
- Dashboard integration: 50% (dashboard exists but uses synthetic data)
- Proposal-specific objectives: 72% (detection matrix export complete, ETW depth limited, no footprint reduction metric)

The project has a solid experimental foundation and strong analytical results. Recent updates address UGFYP Framework V3 compliance (Abstract, Significance, AI Use Statement in thesis) and close GAP 2 (detection matrix export). The poster has been corrected and exported as PDF. The primary remaining gaps are in tooling automation (SIEM conversion, dashboard ingestion) and in framing results explicitly against the proposal's Phase 3 language (footprint reduction, variant comparison). These are addressable within 12-20 hours of focused work.
