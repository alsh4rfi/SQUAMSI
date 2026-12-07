# Comprehensive Technical Audit

**Date:** 2026-11-21
**Auditor:** Automated deep audit of the entire repository
**Project:** AMSI Research & Evaluation Platform
**Scope:** Every component, file, and integration point in the repository

---

## 1. Repository Structure Overview

```
amsi-research-platform/
├── config/                    # Experiment configuration (YAML)
├── dashboard/                 # Flask web dashboard
│   ├── app.py                 # 443 lines — main Flask application
│   ├── static/style.css       # 249 lines — light-theme CSS
│   └── templates/             # 9 Jinja2 templates
├── data/                      # SQLite database directory
├── detection-rules/           # 4 Sigma rules + sigma/ subdirectory
├── docs/                      # Architecture, lab setup, this audit
├── reports/                   # Generated reports, charts, thesis, poster
│   └── figures/               # 11 PNG chart images
├── results/amsi-research-output/  # 3 experiment runs
│   ├── run_20261026_051911/   # Run 1
│   ├── run_20261026_053512/   # Run 2
│   └── run_20261026_054313/   # Run 3
├── scripts/
│   ├── analysis/              # 8 analysis scripts (4,289 lines total)
│   ├── preflight/             # Lab preflight checks (PS1 + Python wrapper)
│   ├── load_dashboard_data.py # 377 lines — data import pipeline
│   └── create_poster_pdf.py   # Poster PDF generation
├── src/                       # Core Python library modules
│   ├── analysis/              # Metrics, comparison, ablation, charts
│   ├── collectors/            # Event log, ETW, Sysmon collectors
│   ├── correlation/           # Event correlation engine + timeline
│   ├── detections/            # Detection engine + Sigma loader
│   ├── discovery/             # Preflight checker + capability report
│   ├── experiments/           # Test runner, safety checker, test library
│   ├── normalisation/         # Event schema, normalizer, timestamps
│   ├── reporting/             # Report generator + evidence bundler
│   └── storage/               # Evidence store, metadata, exporters
└── tests/                     # 1,519 lines across 8 test files
    ├── unit/                  # 6 unit test files
    ├── integration/           # 1 pipeline integration test
    └── safety/                # 1 safety checker test
```

**Total codebase:** ~10,000+ lines of Python across src/, scripts/, dashboard/, and tests/.

---

## 2. Component-by-Component Audit

### 2.1 Flask Dashboard (`dashboard/`)

**Files:** `app.py` (443 lines), `static/style.css` (249 lines), 9 templates

#### Status: FUNCTIONAL BUT DISCONNECTED FROM REAL DATA

**Findings:**

| ID | Severity | Finding |
|----|----------|---------|
| D-01 | CRITICAL | Dashboard seeds SYNTHETIC demo data (`RUN-DEMO-001`) when tables are empty. The `_seed_demo()` function in `app.py` lines 55-130 creates fabricated test results with made-up sensor names that do not match actual Run 1-3 sensor names. |
| D-02 | HIGH | No automatic data import pipeline is wired into the dashboard startup. The `load_dashboard_data.py` script EXISTS (377 lines, well-written) but is never called by `app.py`. Users must manually run it. |
| D-03 | HIGH | Light theme only (`style.css` uses `#ffffff` background, `#1565C0` primary). No dark mode. Does not meet the dark-first requirement. |
| D-04 | MEDIUM | Charts page (`/charts`) serves images from `../results/figures/` via `url_for('static')` — this resolves incorrectly. The path should be `reports/figures/` or served differently. |
| D-05 | MEDIUM | Export route (`/export/<run_id>`) looks for `results/bundles/` directory which does not exist. Feature is non-functional. |
| D-06 | LOW | The `compare.html` template references `load_dashboard_data.py --clean` in its instructions, confirming the import script was designed but not integrated. |
| D-07 | LOW | Only 8 navigation routes. Missing pages for: Telemetry Explorer, Event Correlation, Evidence Repository, Laboratory Configuration, System Settings. |

**What Works Well:**
- Clean Flask architecture with proper route separation
- Good Jinja2 templating with badges, filters, empty states
- Proper SQLite schema with 4 normalized tables
- KPI calculations (TP/FP/FN/TN, coverage) are correct when data exists

---

### 2.2 Data Import Pipeline (`scripts/load_dashboard_data.py`)

**Status: WELL-IMPLEMENTED BUT NOT INTEGRATED**

| ID | Severity | Finding |
|----|----------|---------|
| L-01 | HIGH | Script exists and is correctly implemented (377 lines) but is never called by the dashboard or any automated pipeline. |
| L-02 | LOW | Uses `Path(__file__).resolve().parent.parent` for project root — correct and portable. |

**What Works Well:**
- Properly reads all 3 run directories from `results/amsi-research-output/`
- Correct ground-truth labeling per category (Group A = negative, B-E = positive)
- Handles per-sensor data from Groups C and E JSON output
- Loads sensors from file existence, detection rules from Sigma validation reports
- Supports `--clean` flag for full rebuild
- Idempotent: replaces existing runs on re-import

**Verdict:** This script is production-ready. It just needs to be called.

---

### 2.3 Statistical Analysis (`scripts/analysis/statistical_analysis.py`)

**Lines:** 738 | **Status: FUNCTIONAL WITH HARDCODED VALUES**

| ID | Severity | Finding |
|----|----------|---------|
| S-01 | CRITICAL | **Hardcoded project root path** (line ~18): `Path(r"C:\Users\Abdullah IT\Documents\Abdullah\Abdullah\Personal\SQU\amsi-research-platform")` — breaks on any other machine. |
| S-02 | CRITICAL | **Hardcoded ablation raw counts** (lines 240-245): `ablation_raw = {"ScriptBlock_4104": 0, "Module_4103": 0, "Security_4688": 2, "Sysmon": 4, "Defender": 0}` — these values are typed manually rather than computed from Run 3 Group E data. |
| S-03 | CRITICAL | **Cochran's Q hardcoded** (lines 408-409): The test statistic is set to `0.0` and p-value to `1.0` instead of being computed from the binary detection matrix across runs. |
| S-04 | MEDIUM | Friedman test uses `scipy.stats.friedmanchisquare` but only passes event counts per run, not the full detection-per-test-case matrix. The test is statistically valid but could be more granular. |
| S-05 | LOW | Wilson CI implementation is correct. Chi-squared, Fisher exact, Cramer's V, and Jaccard similarity implementations are all mathematically sound. |

**What Works Well:**
- Loads REAL data from all 3 runs via JSON files
- Comprehensive statistical suite: chi-squared, Fisher exact, Friedman, Wilson CIs, Cramer's V, Jaccard similarity
- Generates a 6-panel matplotlib summary figure
- Produces structured JSON output with both numeric results and textual interpretations
- Safe odds ratio implementation handles zero-cell cases

---

### 2.4 Analysis Scripts (`scripts/analysis/`)

**8 scripts, 4,289 lines total**

| Script | Lines | Status |
|--------|-------|--------|
| `analyze_run.py` | 416 | Generic run analyzer — well-structured |
| `analyze_run2.py` | 234 | Runs 1-2 chart generation — **hardcoded Sysmon=10 on lines 47, 73** |
| `analyze_run3.py` | 414 | All 3 runs, Groups A-E charts — uses real JSON data |
| `build_html_report.py` | 751 | Self-contained HTML report with base64 charts — **hardcoded Run 1 path** |
| `build_html_report2.py` | 385 | Runs 1-2 HTML report |
| `build_html_report3.py` | 529 | Latest report, all 3 runs and Groups A-E |
| `sigma_validation.py` | 447 | Sigma rule validation against Run 3 telemetry |
| `statistical_analysis.py` | 738 | Full statistical suite (see Section 2.3) |

| ID | Severity | Finding |
|----|----------|---------|
| A-01 | HIGH | `analyze_run2.py` hardcodes `sysmon_count = 10` (lines 47, 73) instead of reading from data. |
| A-02 | HIGH | `build_html_report.py` hardcodes Run 1 path: `RUN_DIR = ROOT / "results" / "amsi-research-output" / "run_20261026_051911"` |
| A-03 | MEDIUM | `sigma_validation.py` uses a custom minimal YAML parser (avoids PyYAML dependency) — works but fragile for complex YAML. |
| A-04 | MEDIUM | Multiple versioned scripts (`analyze_run`, `analyze_run2`, `analyze_run3`; `build_html_report`, `2`, `3`) suggest iterative development without consolidation. |
| A-05 | LOW | All scripts use `Path(__file__).resolve().parents[2]` for project root — correct. |

---

### 2.5 Core Library Modules (`src/`)

#### 2.5.1 Detection Engine (`src/detections/`)

**Files:** `engine.py` (197 lines), `rule.py`, `sigma_loader.py`

| ID | Severity | Finding |
|----|----------|---------|
| DE-01 | MEDIUM | `_evaluate_python_rule()` returns empty list (line 165) — Python rule type is declared but not implemented. |
| DE-02 | MEDIUM | Sigma condition parser (`_parse_sigma_conditions`) only handles simple `field: value` and `field: (val1 OR val2)` patterns. Does not support: nested `selection`/`filter` blocks, `1 of them`, `all of`, `not`, `near`, or `timeframe` operators. |
| DE-03 | LOW | Detection confidence is binary: 0.8 for unvalidated, 1.0 for validated. No tiered confidence model. |

**What Works Well:**
- Clean `DetectionEngine` class with proper separation of concerns
- Case-insensitive field matching with nested field traversal
- Wildcard pattern support in Sigma conditions
- Match history tracking and validation report generation

#### 2.5.2 Correlation Engine (`src/correlation/`)

**Files:** `engine.py` (212 lines), `timeline.py`

| ID | Severity | Finding |
|----|----------|---------|
| CE-01 | MEDIUM | `expected_sources` defaults to `{"eventlog", "powershell", "defender"}` — missing `sysmon` and `etw` which are actual sources in Run 3 data. |
| CE-02 | LOW | PID reuse detection is well-implemented but only warns; it does not flag correlated groups that may have incorrect process chains. |

**What Works Well:**
- Proper grouping by (run_id, test_case_id)
- PID reuse detection with time-gap analysis
- Process chain reconstruction from parent/child relationships
- Source gap detection (which sources are missing per group)
- Temporal proximity search

#### 2.5.3 Experiment Runner (`src/experiments/`)

**Files:** `runner.py`, `safety.py`, `test_case.py`, `test_library.py`

**Status: WELL-IMPLEMENTED**

- Safety checker properly blocks prohibited operations before execution
- Test cases loaded from YAML configuration
- Evidence saved with SHA-256 checksums
- Run summaries in structured JSON format

| ID | Severity | Finding |
|----|----------|---------|
| ER-01 | LOW | Runner depends on `yaml` (PyYAML) — the only external config dependency besides scipy/matplotlib. |

#### 2.5.4 Collectors (`src/collectors/`)

**Files:** `base.py`, `eventlog.py`, `etw.py`, `sysmon.py`, `manager.py`

| ID | Severity | Finding |
|----|----------|---------|
| CO-01 | MEDIUM | ETW collector queries provider registration status but does not capture live AMSI scan content events. Run 3 shows C04 Sysmon=0 and C05 SBL=0, Defender=0 for some tests. |
| CO-02 | LOW | All collectors follow a clean `BaseCollector` interface with `NormalizedEvent` output. |

#### 2.5.5 Normalisation (`src/normalisation/`)

**Files:** `schema.py`, `normalizer.py`, `timestamp.py`

**Status: SOLID** — Clean `NormalizedEvent` dataclass, proper timestamp parsing with multiple format support, field presence tracking.

#### 2.5.6 Storage (`src/storage/`)

**Files:** `evidence.py`, `metadata.py`, `export.py`

**Status: SOLID** — Immutable evidence store with SHA-256 checksums, SQLite metadata store, CSV/JSONL/bundle exporters.

#### 2.5.7 Reporting (`src/reporting/`)

**Files:** `report_generator.py`, `evidence_bundle.py`

**Status: FUNCTIONAL** — HTML and Markdown report generation, ZIP evidence bundles with manifests.

---

### 2.6 Detection Rules (`detection-rules/sigma/`)

**4 Sigma rules: squ-amsi-001 through squ-amsi-004**

| Rule | Description | Validated |
|------|-------------|-----------|
| squ-amsi-001 | AMSI bypass via memory patching | Yes (Run 3) |
| squ-amsi-002 | Suspicious PowerShell with AMSI indicators | Yes (Run 3) |
| squ-amsi-003 | AMSI provider registration anomaly | Partial |
| squ-amsi-004 | Multi-source AMSI bypass correlation | Partial |

| ID | Severity | Finding |
|----|----------|---------|
| DR-01 | MEDIUM | No SIEM-converted rules exist (no Splunk SPL, Elastic DSL). Only raw Sigma YAML. |
| DR-02 | LOW | KQL hunting queries mentioned in thesis are marked "Unvalidated". |

---

### 2.7 Experiment Configuration (`config/experiments.yaml`)

**Status: COMPLETE AND CORRECT**

- 23 test cases across 5 groups (A-E)
- Group A: 5 baseline benign tests
- Group B: 5 suspicious-pattern simulations
- Group C: 5 sensor visibility tests
- Group D: 5 detection method tests
- Group E: 3 ablation tests
- Well-structured YAML with test IDs, categories, descriptions, expected outcomes

---

### 2.8 Experiment Results (`results/amsi-research-output/`)

**3 runs, all with 23/23 tests passing**

| Run | Directory | Duration | Status |
|-----|-----------|----------|--------|
| Run 1 | `run_20261026_051911` | ~47s | Complete (23/23) |
| Run 2 | `run_20261026_053512` | ~47s | Complete (23/23) |
| Run 3 | `run_20261026_054313` | ~47s | Complete (23/23) |

**Files per run:** `run_summary.json`, `preflight.json`, `scriptblock_4104.json`, `module_4103.json`, `powershell_operational.json`, `powershell_classic.json`, `synthetic_events.json`, `charts/`, `analysis_report.md`

| ID | Severity | Finding |
|----|----------|---------|
| RD-01 | MEDIUM | No `security_4688.json`, `sysmon.json`, or `defender.json` files in Run 1 directory. These sensors may not have been captured in earlier runs. |
| RD-02 | LOW | `synthetic_events.json` exists in all runs — these are simulation-based events, not real bypass telemetry. This is correctly documented. |

---

### 2.9 Test Suite (`tests/`)

**1,519 lines across 8 test files**

| Test File | Lines | Coverage |
|-----------|-------|----------|
| `conftest.py` | 206 | Shared fixtures |
| `unit/test_correlation.py` | 131 | Correlation engine |
| `unit/test_detection_rules.py` | 133 | Detection rule matching |
| `unit/test_metrics.py` | 166 | Metrics calculations |
| `unit/test_normalisation.py` | 170 | Event normalisation |
| `unit/test_schema.py` | 144 | Schema validation |
| `unit/test_storage.py` | 136 | Storage operations |
| `unit/test_timestamp.py` | 108 | Timestamp parsing |
| `integration/test_pipeline.py` | 175 | Full pipeline test |
| `safety/test_safety_checker.py` | 150 | Safety boundary tests |

| ID | Severity | Finding |
|----|----------|---------|
| T-01 | MEDIUM | No tests for: dashboard routes, `load_dashboard_data.py`, any analysis scripts, chart generation, evidence bundler, Sigma loader. |
| T-02 | MEDIUM | No test for the statistical analysis calculations (chi-squared, Fisher, etc.). Hardcoded values in `statistical_analysis.py` could be caught by tests. |
| T-03 | LOW | Test coverage is focused on core library modules — appropriate for the src/ layer. |

---

### 2.10 Reports and Deliverables

| Deliverable | File | Status |
|-------------|------|--------|
| Thesis Sections | `reports/thesis_sections.md` | Complete (~4,500 words) |
| Statistical Analysis | `reports/statistical_analysis.json` | Complete but contains hardcoded values |
| HTML Research Report | `reports/amsi_research_report.html` | Complete (960KB) |
| Chart Figures | `reports/figures/` (11 PNGs) | Complete |
| Poster | `reports/AMSI_FYP_Poster.pptx` + PDF | Complete (font issues resolved) |
| Executive Summary | `reports/executive_summary.md` | Complete |
| Detection Matrix | `reports/detection_matrix.csv` | Complete |
| Compliance Report | `reports/compliance_report.md` | Complete |
| Project Status | `reports/project_status.md` | Complete |

---

## 3. Data Provenance Inventory

### 3.1 Source of Truth Map

| Data Item | Source | Provenance | Integrity |
|-----------|--------|------------|-----------|
| Test case definitions | `config/experiments.yaml` | Hand-authored | Verified: 23 cases, 5 groups |
| Run 1 results | `results/amsi-research-output/run_20261026_051911/run_summary.json` | Generated by `full_lab_run.ps1` | JSON, 23/23 passed |
| Run 2 results | `results/amsi-research-output/run_20261026_053512/run_summary.json` | Generated by `full_lab_run.ps1` | JSON, 23/23 passed |
| Run 3 results | `results/amsi-research-output/run_20261026_054313/run_summary.json` | Generated by `full_lab_run.ps1` | JSON, 23/23 passed |
| ScriptBlock 4104 events | `run_*/scriptblock_4104.json` | Collected from Windows Event Log | Real telemetry |
| Module 4103 events | `run_*/module_4103.json` | Collected from Windows Event Log | Real telemetry |
| PowerShell Operational | `run_*/powershell_operational.json` | Collected from Windows Event Log | Real telemetry |
| Synthetic events | `run_*/synthetic_events.json` | Generated by test framework | Simulation data (not real bypass) |
| Sigma rules | `detection-rules/sigma/squ-amsi-00[1-4].yml` | Hand-authored | 2/4 validated against Run 3 |
| Statistical results | `reports/statistical_analysis.json` | Generated by `statistical_analysis.py` | **PARTIAL**: some values hardcoded |
| Dashboard demo data | `dashboard/app.py:_seed_demo()` | Fabricated in code | **SYNTHETIC ONLY** |
| Chart images | `reports/figures/*.png` | Generated by analysis scripts | Derived from real run data |
| Preflight manifest | `run_*/preflight.json` | Generated by preflight checker | Real system state |

### 3.2 Data Flow Gaps

```
Real Run Data ──→ run_summary.json ──→ [MISSING LINK] ──→ Dashboard SQLite
                                        ↑
                              load_dashboard_data.py EXISTS
                              but is never called automatically

Dashboard currently uses: _seed_demo() ──→ Fabricated RUN-DEMO-001
```

**The critical gap:** Real experiment data exists in well-structured JSON files. A correct import script exists. But the dashboard never calls it, so the dashboard shows only fabricated data.

---

## 4. Claimed vs. Actual Implementation Status

| Claimed Feature | project_status.md Claim | Actual Status | Delta |
|----------------|------------------------|---------------|-------|
| Experiment framework | 95% | 90% — framework works, but runs are simulation-based, not real AMSI bypass | -5% |
| Statistical analysis | 92% | 75% — 3 critical hardcoded values undermine the computed results | -17% |
| Detection rules | 70% | 70% — accurate claim | 0% |
| Dashboard integration | 50% | 30% — dashboard exists but shows only synthetic data; import script exists but unused | -20% |
| Reporting | 92% | 90% — reports are comprehensive but some reference hardcoded statistics | -2% |
| Proposal objectives | 72% | 65% — Objectives 4 and 5 are more distant than claimed | -7% |

**Revised Overall Completion: ~72%** (down from claimed 83%)

---

## 5. Cross-Cutting Issues

### 5.1 Hardcoded Values (Priority: CRITICAL)

All hardcoded values that should be computed from data:

| Location | Line(s) | What's Hardcoded | Should Be |
|----------|---------|-------------------|-----------|
| `statistical_analysis.py` | ~18 | Absolute project root path | `Path(__file__).resolve().parents[2]` |
| `statistical_analysis.py` | 240-245 | Ablation raw counts | Computed from Run 3 Group E data |
| `statistical_analysis.py` | 408-409 | Cochran's Q = 0.0, p = 1.0 | Computed from binary detection matrix |
| `analyze_run2.py` | 47, 73 | `sysmon_count = 10` | Read from `sysmon.json` file |
| `build_html_report.py` | 7 | Run 1 directory path | Parameterized or auto-detected |

### 5.2 Synthetic vs. Real Data Confusion

The project has a confusing mix:
- **Real telemetry:** ScriptBlock 4104, Module 4103, PowerShell Operational logs are genuinely collected from Windows Event Log
- **Simulation data:** Test cases use `synthetic_events.json` — these simulate what AMSI bypass telemetry would look like, not actual bypass attempts
- **Fabricated dashboard data:** `_seed_demo()` creates completely made-up results unrelated to any run

**Recommendation:** Clearly label and separate these three data tiers.

### 5.3 Script Versioning

Multiple versioned scripts exist without consolidation:
- `analyze_run.py` → `analyze_run2.py` → `analyze_run3.py`
- `build_html_report.py` → `build_html_report2.py` → `build_html_report3.py`

Each later version supersedes the earlier ones. The earlier versions should be archived or removed.

---

## 6. Prioritized Implementation Plan

Based on this audit, here is the recommended implementation order:

### Phase 1: Fix Data Integrity (Estimated: 2-3 hours)
1. **Fix hardcoded values in `statistical_analysis.py`** — compute ablation counts from Group E data, compute Cochran's Q from binary matrix, use relative path for project root
2. **Fix `analyze_run2.py` hardcoded Sysmon count** — read from data
3. **Run `load_dashboard_data.py`** to populate dashboard with real Run 1-3 data
4. **Wire `load_dashboard_data.py` into dashboard startup** — call it from `app.py` on first launch or provide a management command

### Phase 2: Dashboard Overhaul (Estimated: 8-12 hours)
1. **Replace light theme with dark-first theme** — new `style.css` with dark background, accent colors
2. **Add sidebar navigation** — replace top nav with professional sidebar layout
3. **Build missing pages:** Telemetry Explorer, Event Correlation, Evidence Repository, Variant Laboratory, Laboratory Configuration, System Settings
4. **Fix charts page** — correct image serving path
5. **Fix export feature** — generate actual evidence bundles

### Phase 3: Core Engine Improvements (Estimated: 6-8 hours)
1. **Improve detection engine** — support more Sigma condition operators (not, near, timeframe, 1 of them)
2. **Add detection tiers** — Basic, Contextual, Correlated, Behavioural
3. **Fix correlation engine** — add sysmon and etw to expected_sources
4. **Build experimental variant engine** — 5 variant profiles as specified

### Phase 4: Statistical Rigor (Estimated: 3-4 hours)
1. **Recompute all statistics from raw data** — eliminate all hardcoded intermediates
2. **Add statistical validation tests** — verify chi-squared, Fisher, Cochran's Q against known inputs
3. **Consolidate analysis scripts** — merge versioned scripts into single parameterized versions

### Phase 5: Testing and Validation (Estimated: 4-6 hours)
1. **Add dashboard route tests**
2. **Add statistical calculation tests**
3. **Add data import pipeline tests**
4. **Run full pipeline validation**

### Phase 6: Research Alignment (Estimated: 2-3 hours)
1. **Requirements traceability matrix** — map each FYP objective to implemented code
2. **Update thesis sections** with corrected statistics
3. **Generate final evidence bundles** with SHA-256 checksums

**Total Estimated Effort: 25-36 hours**

---

## 7. Summary of Critical Findings

| # | Finding | Impact | Fix Effort |
|---|---------|--------|------------|
| 1 | Dashboard shows only fabricated demo data | Research credibility | Low — script exists, needs wiring |
| 2 | Ablation counts hardcoded in statistical analysis | Statistical validity | Medium — rewrite to compute from data |
| 3 | Cochran's Q hardcoded as 0.0/1.0 | Statistical validity | Medium — implement actual computation |
| 4 | Absolute path in statistical_analysis.py | Portability | Low — simple path fix |
| 5 | Sysmon count hardcoded in analyze_run2.py | Data accuracy | Low — read from JSON |
| 6 | Light-only theme | Requirement mismatch | High — full CSS rewrite needed |
| 7 | Detection engine missing Sigma operators | Detection coverage | Medium — extend parser |
| 8 | Correlation engine missing expected sources | Completeness warning | Low — add to defaults |
| 9 | No tests for dashboard, analysis scripts | Quality assurance | Medium — write test suites |
| 10 | Charts page broken image paths | Feature broken | Low — fix path resolution |

---

## 8. Additional Findings (Audit Update 2026-11-21)

### 8.1 Duplicate NormalizedEvent Class (SEVERITY: HIGH)

Two independent `NormalizedEvent` dataclasses exist in the codebase:

| Location | Fields | Features |
|----------|--------|----------|
| `src/normalisation/schema.py:39` | Full schema with `is_synthetic`, `FieldPresence` enum, `from_dict()`, `to_dict()`, validation | Canonical version |
| `src/collectors/base.py:22` | Simplified schema, missing `is_synthetic`, different defaults | Legacy version |

Both are imported via `try/except ImportError` fallbacks in `correlation/engine.py` and `storage/evidence.py`. This creates type confusion risk.

**Fix:** Delete `NormalizedEvent` from `collectors/base.py`, import from `normalisation.schema` everywhere.

### 8.2 Detection Config References Nonexistent File

`config/detection.yaml` line 56 references `data/synthetic/labelled_events.jsonl` for evaluation, but this file does not exist. Actual files are `baseline_events.jsonl` and `suspicious_events.jsonl`.

**Fix:** Create combined `labelled_events.jsonl` or update config path.

### 8.3 Test Suite Detail Assessment

**Unit tests (7 modules, ~80+ tests):** Substantive with real logic verification. Edge cases covered (zero denominators, malformed XML, tamper detection).

**Integration test:** Full pipeline with synthetic NormalizedEvent objects — solid.

**Safety tests:** 7 blocked patterns scanned across all source, 5 benign patterns verified, credential scanning across all file types. Two-layer safety architecture (SafetyChecker + test suite) is sound.

**Missing coverage:** No tests for `charts.py`, `comparison.py`, `ablation.py`, `report_generator.py`, `collectors/*`, `experiments/runner.py`, dashboard routes, statistical calculations.

### 8.4 Correlation Engine Default Sources

`src/correlation/engine.py:56` defaults `expected_sources` to `{"eventlog", "powershell", "defender"}` — missing `sysmon` and `etw` which appear in Run 3 data.

---

*End of Comprehensive Technical Audit — Updated 2026-11-21*
