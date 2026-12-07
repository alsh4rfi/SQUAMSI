# System Validation Report

**Date:** 2026-11-23 · **Platform:** 2.0.0 · **Host:** Windows 11, Python 3.12.10 · **Command:** `python -m pytest`

## 1. Result

**449 tests passed, 0 failed, 0 skipped** (84 s).

| Suite | Tests | Covers |
|---|---|---|
| `tests/platform/test_ingest_and_parsing.py` | 21 | Timestamp and message parsing; ingestion of Runs 1–3 against hand-counted totals; duplicates; synthetic labelling; missing-telemetry states; attribution; idempotency; immutability; harness-v2 format |
| `tests/platform/test_engines.py` | 55 | Sigma field/condition evaluation; 27 labelled fixture cases; correlation rules under both strategies; evaluability; process trees, PID reuse, cross-sensor matching, sequences; every statistic against SciPy or a hand calculation |
| `tests/platform/test_research_pipeline.py` | 32 | Scoring of the real runs; the missing-is-never-scored invariant; analysis versioning; ablation; cross-run; all five profiles; comparison; evidence build/verify/reproduce/tamper; reports in four formats; job pipeline |
| `tests/platform/test_api_and_safety.py` | 74 | Every GET endpoint returns strict JSON; all 14 routes; KPI values equal SQL; pagination, filters, sort, export; jobs; validation errors; download confinement; live collector off by default; 11 prohibited-operation scans; data preservation |
| `tests/platform/test_ui.py` | 26 | Chromium: every page renders with no console error; sidebar navigation; top bar; KPI and heatmap click-through; dataset switch; telemetry search/filter/sort/export and event drawer; a job run from the Experiments drawer and from the Variant Laboratory; statistics tabs; rule drawer and rule testing; correlation views and process tree; report generation; evidence reproduce and verify; narrow viewport |
| `tests/unit`, `tests/integration`, `tests/safety` (pre-existing) | 241 | The `src/` library layer, unchanged |

The 35 tests of the retired obfuscating variant engine were moved with it to `legacy/` and are not run.

## 2. The twelve required checks

| # | Required test | Where | Result |
|---|---|---|---|
| 1 | Historical dataset ingestion | `test_event_counts_match_the_raw_files[run1, run2]`, `test_counts_can_be_recomputed_from_raw_files_independently` | Pass |
| 2 | Run 3 data ingestion | `test_event_counts_match_the_raw_files[run3]`: 26 unique, 4 duplicate, 1 synthetic, 23 executions | Pass |
| 3 | Synthetic data identification | `test_synthetic_record_is_labelled_and_never_observed`, `test_synthetic_record_is_reported_but_excluded`, `test_emulated_events_are_never_labelled_observed` | Pass |
| 4 | Missing telemetry handling | `test_missing_telemetry_is_never_recorded_as_not_observed`, `test_missing_or_unverified_outcomes_are_never_scored`, `test_removed_sensor_yields_missing_never_not_detected` | Pass |
| 5 | Duplicate event handling | `test_event_counts_match_the_raw_files`, `test_deduplicate_keeps_first_record` | Pass |
| 6 | Detection rule matching | `test_labelled_fixture_events` (27 cases), `test_full_chain_fires_every_tier` | Pass |
| 7 | Cross-sensor correlation | `test_two_sensors_reporting_one_creation_merge_into_one_instance`, `test_standard_needs_sysmon_enhanced_accepts_4688`, `test_pid_reuse_is_detected_and_parents_resolved_by_time` | Pass |
| 8 | Statistical calculation accuracy | 10 tests in `test_engines.py` §statistics | Pass |
| 9 | Experiment execution | `test_pipeline_job_records_ten_stages`, `test_job_lifecycle_and_validation`, `test_experiment_drawer_runs_a_job_to_completion` | Pass (replay mode) |
| 10 | Evidence generation | `test_every_run_has_a_complete_verified_reproducible_package`, `test_tampered_package_fails_verification_and_reproduction` | Pass |
| 11 | Report generation | `test_reports_in_four_formats_from_stored_results`, `test_emulated_report_is_labelled_and_interpretation_is_author_text` | Pass |
| 12 | UI navigation and filtering | `test_sidebar_navigation_reaches_every_page_without_reload`, `test_telemetry_search_filter_sort_paging_and_event_drawer` | Pass |

## 3. Acceptance criteria

| Criterion | Status | Evidence |
|---|---|---|
| Existing research data preserved | **Met** | Raw runs byte-identical to the original folder (`test_original_lab_data_is_byte_identical…`); historical reports, old database, v1 rules and the 2026-11-21 documents kept (`test_historical_reports_and_legacy_database_are_preserved`) |
| Existing 23 experiments preserved | **Met** | `test_matrix_has_23_experiments_in_five_groups`; same IDs, groups and actions as the harness |
| All three historical runs reviewed | **Met** | Audit §2.2; all three ingested and scored |
| Real and synthetic telemetry clearly separated | **Met** | `provenance` on every event, run and detection; badges and banners in every view |
| Dashboard displays actual stored results | **Met** | `test_overview_kpis_equal_values_computed_from_the_database`, `test_changing_the_data_changes_the_dashboard` |
| No hardcoded research metrics | **Met** | `test_no_research_numbers_are_hard_coded_in_the_frontend` |
| Experimental profiles implemented | **Met** | BASELINE + VAR-A…E executed against Run 3 |
| Baseline and profiles comparable | **Met** | Same executions, same engine; `variants.compare` |
| Detection engine validated | **Met, in-sample** | Fixtures and lab telemetry; no held-out data (limitation L-03) |
| Sensor-specific results available | **Met** | `sensor:<id>` scopes; heatmaps |
| Missing telemetry handled correctly | **Met** | Check 4 |
| Statistical calculations independently tested | **Met** | Check 8 |
| Interactive detection heatmap | **Met** | Overview, Detection Analysis, Variant Laboratory; UI test clicks through |
| Interactive event timeline | **Met** | Telemetry Explorer, Event Correlation |
| Process tree visualisation | **Met** | Event Correlation, execution drawer; UI test |
| Cross-run comparison | **Met** | Statistical Analysis › Cross-run consistency |
| Evidence packages generated | **Met** | 8 packages; each verifies and reproduces |
| Reports generated from actual datasets | **Met** | Check 11 |
| All navigation and controls functional | **Met** | 26 browser tests, no console errors |
| Unit and integration tests passing | **Met** | 449 / 449 |
| Research limitations documented | **Met** | `KNOWN_LIMITATIONS.md` |
| All six objectives mapped to actual evidence | **Met as a mapping; objectives themselves only partly met** | `REQUIREMENTS_TRACEABILITY.md` — Objectives 1, 3, 4, 5 are addressed by emulation and need supervisor approval |

## 4. Not validated

| Item | Why |
|---|---|
| `scripts/lab/lab_run_v2.ps1` end to end | Parses cleanly (PowerShell parser, nothing executed) and its output format is ingested in a test from a constructed fixture. **It has never been run on the lab VM.** |
| Live collector against Sysmon, Security and Defender channels | Exercised on the development machine through the API only; the Security log needs elevation. Status reporting is tested; real multi-channel collection is not |
| SIEM queries | Generated by pySigma. Not executed in Splunk, Elastic or Microsoft Sentinel. KQL conversion fails for 7 of 9 rules (no table mapping for PowerShell logs in the XDR pipeline) |
| Defender and ETW behaviour | Never collected |
| Performance on large datasets | Largest dataset is 26 events per run. Pagination, indexes and export caps are in place and tested for correctness, not load |
| Browsers other than Chromium | Not tested |

## 5. How to repeat

```
python -m pytest                                 # everything
python -m pytest tests/platform -k "not ui"      # without a browser
python -m arp verify                             # re-hash every registered file
python -m arp reproduce results/platform/evidence/<run>/<analysis>
```
