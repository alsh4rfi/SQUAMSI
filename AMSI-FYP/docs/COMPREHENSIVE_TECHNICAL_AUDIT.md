# Comprehensive Technical Audit

**Project:** AMSI Research & Evaluation Platform (SQU COMP5900 FYP)
**Audit date:** 2026-11-23
**Scope:** every source file, configuration, dataset, database, report and document in the repository as it stood on 2026-11-21 23:23.
**Method:** each claim in `PROJECT_DEVELOPMENT_LOG.md` and in the 2026-11-21 audit was checked against the code and the raw run artefacts. Nothing was accepted because a log said it was done. The 2026-11-21 audit and the other documents from that session are preserved unchanged in `docs/archive/2026-11-21/`.

The "Status" field on each issue is updated as work proceeds; see `IMPLEMENTATION_CHANGELOG.md` for what changed and `SYSTEM_VALIDATION_REPORT.md` for how each fix was verified.

---

## 1. Summary

The repository contains real value: a safe lab harness, three genuine telemetry captures from a Windows 11 lab VM, four Sigma rules, and a tested library layer. But the conclusions drawn from the data, and the completion status recorded on 2026-11-21, do not survive inspection.

The five findings that matter most:

1. **No raw telemetry was ever collected for Groups C, D and E.** `full_lab_run.ps1` harvests the event logs *between* Group B and Group C. Every collected event in Run 3 is timestamped 12:43:28–12:43:36 UTC; Groups C–E ran 12:43:41–12:44:00. For 13 of the 23 experiments the only evidence is an integer count typed into the `output` field by the test itself.
2. **The "ablation study" is not an ablation.** E01–E05 each launch `cmd /c echo` and count events in one log channel. The headline result "Sysmon contributes 66.67 %" is 4 Sysmon events versus 2 Security events produced by starting `cmd.exe`. It measures event volume for a benign process launch, not detection of AMSI-related behaviour.
3. **"Detection" was defined as "the channel contains at least one event".** No rule was evaluated. A sensor that logs a benign `Get-Process` is scored as "detecting". Every statistic built on this (sensor detection rates, chi-squared, Fisher, Jaccard, the 77 % figure) inherits the problem.
4. **The headline "multi-source detection probability = 0.77" is invalid.** It is `1 − Π(1 − pᵢ)` over five sensors with n = 5 each, which assumes the sensors are independent, in the same report that finds two of them perfectly overlapping (Jaccard = 1.0).
5. **The dashboard rebuilt on 2026-11-21 is a thin shell.** Live Monitoring is an explicit placeholder; the Variant Laboratory fabricates test cases on every page load (`"Write-Host 'Test A01: checking AmsiScanBuffer'"`); there is no event table in the database, so Telemetry Explorer, Correlation and Detection Analysis cannot show an event, a process tree or a rule match. It labels itself "REAL DATA".

A further finding needs a decision from the supervisor rather than a code fix: the existing `variant_engine.py` generates Base64-, hex- and format-string-obfuscated command strings under an "EVASION_VARIANT" profile. That is outside the project's own stated boundary and is retired (§4, V-01).

Objectives 4 and 5 were recorded as "COMPLETE" on 2026-11-21. They were not: no variant had been executed or evaluated against anything.

---

## 2. What actually exists

### 2.1 Architecture as found

| Layer | Location | Lines | Real state |
|---|---|---|---|
| Lab harness | `scripts/preflight/full_lab_run.ps1` | 865 | Works; ran three times on the lab VM. Collection-window defect (R-01). |
| Raw results | `results/amsi-research-output/run_*/` | — | Genuine Windows telemetry for Groups A–B only. |
| Library | `src/` (9 sub-packages) | ~9,000 | Unit-tested in isolation; **never run against the lab data**. Not imported by the dashboard except the retired variant engine. |
| Analysis scripts | `scripts/analysis/` (8 files) | ~4,300 | The only code that reads the lab data. Three generations of the same script side by side. |
| Dashboard | `dashboard/app.py` + 20 templates | 920 | Server-rendered tables over a 4-table SQLite file. No charts, no events, no API beyond two endpoints. |
| Database | `data/metadata.sqlite` | 4 tables | 3 runs, 56 `test_results` rows, 8 rule rows (4 real + 4 filename duplicates), 5 sensors. |
| Tests | `tests/` | 276 tests | All pass. They test the `src/` library with hand-built objects; none touches lab data, the loader, the statistics script, or the dashboard. |

### 2.2 The three runs

| | Run 1 `…051911` | Run 2 `…053512` | Run 3 `…054313` |
|---|---|---|---|
| Experiments executed | 10 (A, B) | 10 (A, B) | 23 (A–E) |
| Sysmon on host | **not installed** | installed, running | installed, running |
| Security 4688 file | not collected | 6 events | 6 events |
| Sysmon file | — | **not collected** (harness did not yet query it) | 11 events |
| Defender file | none | none | none |
| ETW capture | none | none | none |
| Unique observed events | 9 | 14 | 26 |
| Count shown by old dashboard | 13 | 19 | 30 |

The old counts are inflated because `powershell_operational.json` re-contains every record that is also in `scriptblock_4104.json` and `module_4103.json` (same `RecordId`). The lab host changed between Run 1 and Run 2 (Sysmon was installed), so the runs are not replicates of one condition.

All three runs were taken within 25 minutes on one host on one day.

### 2.3 Three different definitions of "the 23 experiments"

| Source | IDs | Count | Was it executed? |
|---|---|---|---|
| `config/experiments.yaml` | `A-001`…`E-005` | **24** (B has six) | No. Never run by anything. |
| `src/experiments/test_library.py`, `variants.py` | `A01`…`E05` | 23 | No. Definitions only. |
| `full_lab_run.ps1` | `A01`…`E05` | 23 | **Yes** — this is the matrix that produced the data. |

The definitions disagree in substance. Example: planned `B-003` is "VirtualProtect on harmless memory (RW only)"; executed `B03` is "synthetic event written to a JSON file", and executed `B02` calls `VirtualProtect` with `0x40` (PAGE_EXECUTE_READWRITE) on a 4 KB dummy heap page. That call is harmless — the page holds one data byte, is never executed, and is unrelated to `amsi.dll` — but the documentation says "RW only", which is untrue for what ran. The platform now treats the executed matrix as the source of truth and records the planned ID alongside each experiment.

---

## 3. Issue register

Priority: **P0** invalidates a reported result · **P1** blocks a required capability · **P2** quality/reliability · **P3** housekeeping.

### 3.1 Research validity

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| R-01 | P0 | Telemetry harvested before Groups C–E run | `full_lab_run.ps1` "PHASE 5: TELEMETRY COLLECTION" sits between Group B and Group C | 13 of 23 experiments have no raw events. Rules cannot be evaluated on them; counts cannot be audited | New harness `scripts/lab/lab_run_v2.ps1` collects per-experiment windows after each test and once more at the end. Historical C–E outcomes are classified **unverified** (inline count only), never "not detected" | Fixed in harness (needs a lab run); historical data re-classified |
| R-02 | P0 | Inline counts are not attributable | C/D/E tests run `Get-WinEvent -StartTime $testStart` on a whole channel | Any process on the host that logs during the window is counted. `sysmon: 4` is a channel count, not evidence about the test's own process | Record as `basis = inline_count`; v2 harness filters by the test's PID and saves the events | Re-classified; fixed in v2 harness |
| R-03 | P0 | Presence of events equated with detection | `load_dashboard_data.py:177` `detected = 1 if count > 0`; `statistical_analysis.py:131` | A sensor logging benign activity is scored as a detection. There is no notion of a rule firing | Separate **observation** (did the sensor record anything) from **detection** (did a versioned rule match). All metrics use detections | Fixed |
| R-04 | P0 | Ground truth mislabelled | `load_dashboard_data.py:24` marks all of Groups C, D, E "positive" | C01–C04 and D02 are benign by the harness's own `safety` field. Precision/recall on the old dashboard are meaningless | Ground truth = the `safety` label written by the harness at execution time (`benign` → negative, `simulation` → positive); rationale stored per experiment | Fixed |
| R-05 | P0 | Group E is not an ablation | E01–E05: `Start-Process cmd /c echo`, then count one channel | Ablation means removing one input from a fixed detector and re-scoring. Nothing is removed and nothing is scored | Real ablation implemented in analysis: re-run the rule set on the same recorded events with each sensor withheld. E01–E05 retained as executed, labelled "single-channel visibility probe" | Fixed |
| R-06 | P0 | "P(detect) = 0.77" assumes independence | `statistical_analysis.py:324` | Sensors observe the same process events; independence is contradicted by the report's own Jaccard = 1.0. n = 5 per sensor | Removed. Combined coverage is counted directly (union of rule detections per execution) with an exact confidence interval | Fixed |
| R-07 | P0 | Inert-string experiments cannot produce a 4104 | B01, B05, C05, D01, D03, E01–E05 assign a string inside the already-running script | Script Block Logging records a block when it is compiled. The whole harness script — containing every keyword — was logged once at launch, *before* `$baselineTime`, and is therefore excluded from collection. "ScriptBlock logging did not see the keywords" is an artefact of the window, not a sensor property | Documented as a design limitation of the historical runs. v2 harness executes each keyword scenario as a separately compiled script block so the 4104 falls inside the test window | Documented; fixed in v2 harness |
| R-08 | P0 | `detection_matrix.csv` has unsupported cells | ScriptBlock = 1 for A01–B05 | Only two 4104 events exist in the A–B window (one preflight, one from A02's `{ $_ * 2 }`); the rest of the "1"s have no supporting record | Regenerated from the database with five explicit cell states. The original CSV is kept as a historical artefact | Fixed (new file versioned; old kept) |
| R-09 | P0 | Sigma "validation" is unsound | `sigma_validation.py` hand-codes a checker per rule; matches `ScriptBlockText` rules against 4103 `Message`; counts the same record twice (operational + module file); counts the synthetic event; counts A04 (benign) as a hit | "2 of 4 rules validated" includes a false positive on a benign control and a match against a fabricated event | Generic Sigma evaluator over normalised fields; de-duplicated events; synthetic matches reported separately; per-rule TP/FP/FN against ground truth | Fixed |
| R-10 | P1 | Cochran's Q and "100 % reproducibility" computed on pass/fail | `statistical_analysis.py:415` | "Passed" means the PowerShell block did not throw. It is not a detection outcome; Q = 0 is guaranteed | Cochran's Q now runs on the per-execution **detection outcome** across runs, on executions with complete telemetry, and reports when it is degenerate | Fixed |
| R-11 | P1 | Runs are not independent replicates | 3 runs, one host, 25 min; host configuration changed after Run 1 | Pooling executions across runs as if n tripled overstates precision | Per-run results are primary; pooled figures are labelled "repeated measures, not independent"; environment differences are shown beside every cross-run comparison | Fixed |
| R-12 | P1 | Detection latency is not measured | D03 reports `latency_ms = -1`; the "latency" table is Sysmon process lifetime | Process lifetime is not time-to-detect | MTTD defined as first supporting event timestamp minus execution start, reported only where a detection exists, with n | Fixed |
| R-13 | P1 | Defender "0 events" cannot be distinguished from a failed query | every query uses `-ErrorAction SilentlyContinue`; no file is written when empty | A permissions error and a genuine zero look identical | Classified **unverified** for A/B; v2 harness writes an explicit per-sensor query status | Re-classified; fixed in v2 harness |
| R-14 | P1 | ETW was never collected | Preflight checks `logman query providers`; nothing subscribes | Provider registration is reported as an available sensor | Sensor Management separates *registered / subscribed / events available / collection verified*. AMSI-ETW and Kernel-Audit are shown as "registered, never collected" | Fixed |
| R-15 | P2 | Messages truncated to 2,000 characters | `.Substring(0, 2000)` in every collector block | Long script blocks and 4688 command lines can be cut mid-indicator | v2 harness stores full `ToXml()`; truncation flagged per historical event | Flagged; fixed in v2 harness |
| R-16 | P2 | Timezone metadata inconsistent | `preflight.json` says `utc_offset: -08:00` while test timestamps carry `-07:00` (DST) | Naïve conversion using the manifest offset would shift every execution window by an hour | Ingestion uses the offset embedded in each timestamp and stores UTC; the discrepancy is recorded on the run | Fixed |

### 3.2 Experimental variant (Objectives 4 and 5)

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| V-01 | P0 | Variant engine emits obfuscated command strings | `src/experiments/variant_engine.py`: `enc_base64`, `enc_hex`, `evade_format_string`, `evade_replace`, `str_concat` | Out of scope by the project's own boundary ("do not generate stealth payloads"). It also produces nothing measurable — no variant was ever run | Retired to `legacy/` with its tests. Replaced by an observation-profile engine that never produces commands | Fixed |
| V-02 | P0 | No variant was ever evaluated | `variants.py` is a second static copy of the test matrix with "expected" outcomes typed in | Objectives 4–5 marked COMPLETE with no execution and no data | Profiles BASELINE and A–E are executed by replaying recorded lab telemetry through defined, logged transformations, then scored by the same detection engine | Fixed (emulation — see §5) |
| V-03 | P0 | Variant Laboratory page fabricates content | `dashboard/app.py:537` builds fake `TestCase` objects per request | Displays invented test cases beside a "REAL DATA" badge | Page reads stored profile executions only | Fixed |
| V-04 | P1 | No rule against scoring missing telemetry as evasion | — | Dropping a sensor would "improve" a variant's score | Outcomes are five-valued; a profile's missed detections are split into *not detected* and *could not be evaluated*; footprint comparison reports them separately | Fixed |

### 3.3 Detection and correlation

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| D-01 | P1 | Two detection engines, neither used on lab data | `src/detection/engine.py` (921 lines, hard-coded Python rules) and `src/detections/engine.py` (427 lines, Sigma-ish) | Duplicate, divergent, and untested against real events | One engine (`arp/detection.py`): Sigma evaluator + four tiers, rule versions, runs on stored events | Fixed (old engines kept as legacy library with their tests) |
| D-02 | P1 | Confidence constants presented as probabilities | `CONFIDENCE_TIER_1 = 0.40` … `0.95` | Numbers with no empirical basis read as detection probability | Confidence is a named class (low / medium / high / very high) defined by evidence type; measured rates are reported separately with CIs | Fixed |
| D-03 | P1 | Rules 002 and 003 cannot fire on any collected data | 002 needs Sysmon EID 10 `CallTrace` (not collected, and nothing touches `amsi.dll` by design); 003 needs System 7036 (collected only when non-empty; never present) | Reported as "partial"; in fact untestable with this dataset | Status shown as "no applicable telemetry in dataset"; testable only against labelled synthetic fixtures, reported as such | Fixed |
| D-04 | P1 | Two correlation engines; neither parses the lab events | `correlation/engine.py`, `correlation/correlator.py` operate on `NormalizedEvent` objects that nothing produces from the lab JSON | Process trees, PID-reuse checks and cross-sensor matching have never run on real data | `arp/correlation.py`: process tree from Sysmon 1/5 and Security 4688, PID-reuse detection, 4688↔Sysmon matching, sequence detection, gap identification | Fixed |
| D-05 | P1 | Sysmon and 4688 fields not parsed | Loader reads only counts. `ProcessId` in the Sysmon JSON is the Sysmon *service* PID; in 4688 it is `4` (System) | The actual process, parent and image are inside `Message` | Message parsers extract PID, parent PID, image, parent image, ProcessGuid, command line | Fixed |
| D-06 | P2 | No SIEM conversions | Sigma YAML and hand-written KQL only | Objective 6 asks for SIEM rules | pySigma conversion to Splunk SPL, Elastic Lucene and Microsoft KQL where the backend supports the rule; every output labelled "generated, not executed against a SIEM" | Fixed (conversion); SIEM execution remains untested |
| D-07 | P2 | Rules were written with the dataset in view | — | No held-out data; in-sample metrics overstate performance | Stated in every report and in `KNOWN_LIMITATIONS.md` | Documented |

### 3.4 Statistics

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| S-01 | P0 | Unit of analysis undefined and mixed | Sensor rates use 5 "activities"; ablation uses event counts; cross-run uses tests | Counts of different things are compared and summed | Unit = one **execution** (experiment × run × profile). Event-level figures are reported separately and never used as detection counts | Fixed |
| S-02 | P0 | Ablation counts hard-coded | `statistical_analysis.py:246` `ablation_raw = {… "Sysmon": 4 …}` | Not computed from data (the 2026-11-21 audit flagged this; it was not fixed) | Computed | Fixed |
| S-03 | P1 | Significance language on n = 5 | "No significant difference (p = 0.546)" with expected cell counts < 5 | Chi-squared approximation invalid; the test has no power | Every test reports its assumptions and whether they hold; under-powered tests return "insufficient data" with the minimum detectable effect | Fixed |
| S-04 | P1 | Friedman test on two sensors × three runs | — | 2 blocks; meaningless | Reported only when blocks ≥ 5, otherwise "insufficient data" | Fixed |
| S-05 | P1 | Accuracy shown as a headline KPI | Dashboard index | Misleading under class imbalance | Precision, recall and specificity with CIs lead; accuracy is shown last with the class balance | Fixed |
| S-06 | P2 | `src/analysis/statistics.py` duplicates the script and is used by nothing | — | Third implementation of Wilson/Cochran | Single module `arp/stats.py`, cross-checked against SciPy and hand-worked examples in tests | Fixed |

### 3.5 Data integrity and provenance

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| P-01 | P0 | Synthetic event counted with observed events | `synthetic_events.json` added to `events_collected`; matched by Sigma validation | A fabricated record contributes to a "detection" | `provenance` column on every event (`observed`, `synthetic`, `derived`); measured metrics use `observed` only | Fixed |
| P-02 | P0 | Duplicate events counted | Same `RecordId` in two files | Inflates totals 30–45 % | De-duplicated on (channel, RecordId); duplicates retained and linked | Fixed |
| P-03 | P1 | `--clean` reimport drops all tables | `load_dashboard_data.py:333`; exposed at `POST /api/reimport` with no confirmation | One click destroys the database; history is not immutable | Ingestion is idempotent and append-only; analyses are versioned and never overwritten | Fixed |
| P-04 | P1 | No checksums on historical runs | — | Tampering or accidental edits are undetectable | SHA-256 for every evidence file recorded at ingestion and re-verified on demand | Fixed |
| P-05 | P1 | Column `timestamp_utc` holds local time | values end `-07:00` | Sorting and joins against event times are wrong | All stored times are UTC ISO-8601; original string preserved | Fixed |
| P-06 | P2 | Detection rule table has 8 rows for 4 rules | Filename-derived IDs (`AMSI_LOGGING_GAP`) plus real IDs | Rule counts doubled | Rules keyed on Sigma `id` | Fixed |
| P-07 | P2 | `config/detection.yaml` points at a file that does not exist | `data/synthetic/labelled_events.jsonl` | Config cannot be honoured | Labelled fixtures created under `tests/fixtures/` and referenced | Fixed |

### 3.6 Application and UI

| ID | Pri | Description | Existing implementation | Why it is a problem | Recommended improvement | Status |
|---|---|---|---|---|---|---|
| U-01 | P1 | Live Monitoring is a placeholder | `live_monitoring()` docstring: "Placeholder page" | Required feature absent; nav item leads nowhere useful | Real collector (opt-in) reading local event channels; when off, page states that it shows historical data | Fixed |
| U-02 | P1 | No events in the database | 4 summary tables | Telemetry Explorer loads whole JSON files and shows the first 200 rows; no search, filter, paging, detail view or normalised view | `events` table with indexes; server-side search, filters, sort, paging; raw/normalised drawer | Fixed |
| U-03 | P1 | No charts | Static PNGs listed on a page | None of the eight required visualisations exists | Interactive heatmap, sensor contribution, timeline, process tree, correlation graph, profile comparison, CI plot, cross-run consistency | Fixed |
| U-04 | P1 | Experiments cannot be run, repeated or compared | List and detail tables only | No execution pipeline, no progress, no logs | Background job runner with ten recorded stages and a log | Fixed |
| U-05 | P1 | Evidence export is dead | `/export/<run_id>` looks in `results/bundles/`, which does not exist | 404 for every run | Evidence packages generated per run with manifest and checksums | Fixed |
| U-06 | P2 | "REAL DATA" badge from a string prefix | `_data_source()`: any `run_id` starting `run_` | Badge would say REAL for anything | Provenance computed per dataset and shown per view | Fixed |
| U-07 | P2 | Every request opens the DB, runs DDL, may shell out to the loader | `_ensure_tables`, `_auto_import` in route handlers | Slow, and a GET can trigger a destructive reimport | Schema created once at start; ingestion is explicit | Fixed |
| U-08 | P2 | No API layer | HTML routes query SQLite directly | No boundary between UI and analysis | JSON API (`/api/v1/*`); UI consumes only the API | Fixed |
| U-09 | P3 | Reports page lists files only | — | No report generation from data | HTML/PDF/CSV/JSON generated from the database with provenance sections | Fixed |

### 3.7 Code quality and housekeeping

| ID | Pri | Description | Recommended improvement | Status |
|---|---|---|---|---|
| Q-01 | P2 | Duplicate implementations: 2 detection engines, 2 correlators, 3 analysis-script generations, 3 report builders, 2 `NormalizedEvent` classes, 3 Wilson-CI functions | New integrated package `arp/`; `src/` kept as a frozen library layer with its tests; superseded scripts listed in `UPDATED_ARCHITECTURE.md` | Fixed (consolidated; originals retained) |
| Q-02 | P2 | `src/` only imports when `src/` is on `sys.path` (`from normalisation.schema import …`), with `try/except ImportError` fallbacks | New code uses one absolute package | Fixed for new code |
| Q-03 | P2 | Tests give false assurance | 276 tests pass while every headline number is wrong, because nothing tests the path lab data → result | Tests added that ingest the real runs and assert known counts; fixtures with known ground truth | Fixed |
| Q-04 | P3 | Absolute user path embedded in collected telemetry | `\\tsclient\C\Users\…` appears in event messages | Left intact in evidence (it is what was observed); noted for redaction before any public release | Documented |
| Q-05 | P3 | Not under version control | No git repository | Recommended; not done without the team's say-so | Open |
| Q-06 | P3 | The 2026-11-21 audit contains factual errors | States all three runs executed 23/23 in ~47 s and that Group E has three tests | Superseded by this document; original archived | Fixed |

---

## 4. Claimed versus verified status (2026-11-21 log)

| Claim | Verified? | Finding |
|---|---|---|
| "276 tests, all passing" | True | And uninformative about the research results (Q-03) |
| "Wire actual lab results into Flask dashboard — CLOSED" | Partly | Run summaries load; no events; labels wrong (R-03, R-04, U-02) |
| "Cross-run comparison module — CLOSED (via correlator)" | False | `correlator.py` is not called by any script or page |
| "4-tier detection engine" | Exists | Never executed on lab data (D-01) |
| "Experimental Variant Engine" | Exists | Out-of-scope transforms; never executed (V-01, V-02) |
| "14-page sidebar navigation" | Exists | Several pages are file listings or placeholders (U-01…U-05) |
| "All 6 objectives COMPLETE" | False | See §5 |
| "Synthetic data properly isolated" | False | Counted in totals and in rule validation (P-01) |

## 5. Honest objective status before this work

| Objective | 2026-11-21 claim | Verified status on 2026-11-23 |
|---|---|---|
| 1 Baseline behaviour characterised | Complete | Partial — safe simulations ran for Groups A–B with telemetry; nothing resembling the documented technique's memory-patch step was (or should be) executed |
| 2 Telemetry measurement framework | Complete | Partial — PowerShell logs, 4688 and Sysmon collected for A–B; Defender unverified; ETW never collected; C–E uncollected |
| 3 One-variable-at-a-time triggers | Complete | Not met — no controlled single-variable comparison; Group E is not an ablation |
| 4 Enhanced variant | Complete | Not started |
| 5 Variant evaluated | Complete | Not started |
| 6 Signatures, SIEM rules, hunting queries | Complete | Partial — 4 Sigma rules, KQL and a hunting script exist; validation unsound; no SIEM conversion |

**Scope note for the supervisor.** Objectives 4 and 5 as written in the proposal ask for an enhanced *bypass* variant with a reduced footprint. Building one is outside what this platform will do. They are addressed here by **behavioural emulation**: observation profiles derived from recorded telemetry and clearly labelled synthetic data, scored by the same detection framework. This answers "how does the detection footprint change when the observable evidence changes?" and does not answer "does a new bypass evade Defender?". That substitution should be approved explicitly by Dr. Shadha Al Amri and stated in the report.

---

## 6. Prioritised implementation plan

| Phase | Work | Addresses |
|---|---|---|
| 2a | Data model (`arp/db.py`), ingestion with parsing, de-duplication, provenance, checksums, five-state observations | R-02–R-04, R-13–R-16, P-01–P-06, D-05, U-02 |
| 2b | Detection engine (Sigma evaluator + four tiers), correlation engine | R-03, R-09, D-01–D-04 |
| 2c | Statistics module with assumption checks; real ablation | R-05, R-06, R-10–R-12, S-01–S-06 |
| 2d | Variant profile engine and comparison | V-01–V-04 |
| 2e | Evidence packages, reports, rule conversion, v2 lab harness | U-05, U-09, D-06, R-01, R-07 |
| 3 | Ingest Runs 1–3; verify counts against raw files | P-02, Q-03 |
| 4 | API and 14-page application | U-01–U-09 |
| 5 | Test suite over real data, API, UI | Q-03 |
| 6 | Traceability, limitations, validation report | §5 |

Architecture decision: keep Flask, SQLite and server-side Python; add a JSON API and a dependency-free ES-module front end with a locally vendored chart library. No Node toolchain is introduced — the team can run and modify the application with the Python environment it already has. The existing `src/` library is left in place and still tested; it is not extended.

---

## 7. Reference documents (added 2026-11-23)

The proposal, literature review and UGFYP Framework V3 were read in full after the first draft of this audit. They are stored in `docs/reference/`. Two findings follow from them; neither can be closed by code.

### 7.1 The approved proposal asks for more than this platform will deliver (P0, decision for the supervisor)

| Proposal text | What the platform does instead |
|---|---|
| Obj. 1: "Reproduce the baseline AmsiScanBuffer memory patching bypass" — methodology names the full chain ending in `Marshal.Copy` of the patch bytes | No patch is written. Safe simulations exercise harmless neighbouring behaviour (inert strings, `Add-Type`, `VirtualProtect` on a dummy data page) |
| Obj. 3: isolate triggers by "replacing VirtualProtect with direct syscalls, targeting alternative AMSI functions, or using indirect function resolution" | Not implemented. One-variable-at-a-time analysis is done on the *detector's inputs* (withhold one sensor or one evidence type and re-score) |
| Obj. 4: "implement an enhanced bypass variant … maintaining functional bypass capability" | Not implemented. Observation profiles emulate changed *evidence*, not a changed technique |
| Obj. 5: evaluate the enhanced variant against Defender, Sysmon, ETW, SBL (+ EDR) | Profiles are scored by the platform's own rules over recorded telemetry. Defender and ETW were not exercised |
| Obj. 6: signatures "for the enhanced variant" | Rules target the simulated indicator behaviours |

The master development brief for this work restates the objectives in softer, emulation-compatible wording. The proposal on file does not. The gap between them is a **formal change of scope** and must be agreed with Dr. Shadha Al Amri and recorded in the final report; the platform's traceability matrix states it on every objective it affects. The literature review's own hypothesis (§3.5: text-matching rules may be avoided by variants that keep logic out of PowerShell text) is testable within the emulation scope and is what Profile B examines.

### 7.2 UGFYP Framework V3, Appendix B/C: AI use (P0, action for the team)

The framework permits AI for debugging, explaining code and suggesting methods, and requires that "all AI-assisted content must be reviewed, verified, and understood by the student". It prohibits "generating full sections of the FYP without substantial revision", having AI interpret results ("You must conduct and justify all interpretations yourself"), "copy-pasting AI-generated code that you cannot explain", and "presenting AI-generated work as the student's own original contribution". Undisclosed use is treated as misconduct.

Consequences for this repository:

| Item | Risk | Handling |
|---|---|---|
| `reports/thesis_sections.md` (~4,500 words, written by an AI assistant on 2026-10-26, including Discussion and Conclusion) | Falls under "full sections" and "interpretation" unless substantially rewritten by the authors. It also reports the figures this audit shows to be invalid (77 %, 66.67 %, Q = 0) | Not edited here. Flagged; the authors must rewrite it from the corrected results |
| Poster, executive summary, HTML report | Carry the same invalid figures | Left as historical artefacts; superseded reports are generated from the database |
| The platform code (`arp/`, dashboard, tests) | Written largely by an AI assistant | Must be disclosed as such. `docs/AI_USE_RECORD.md` lists exactly what was AI-produced so the team's AI Use Statement can be accurate. Each student should be able to explain the module they present |
| Interpretation of results | Must be the students' | The application computes and displays facts with their sample sizes. Report "Interpretation" sections are author-entered text fields, empty by default, never machine-generated |
