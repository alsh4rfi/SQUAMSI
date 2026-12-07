# Implementation Changelog

## 2.0.0 — 2026-11-23

Work was done in a copy of the project (`AMSI-FYP/`). The original `amsi-research-platform/` folder is untouched and serves as the backup. The 2026-11-21 versions of these documents are in `docs/archive/2026-11-21/`.

### Major architectural changes

| Change | Why | Compatibility |
|---|---|---|
| New package `arp/` (15 modules, ~5,200 lines) | The existing engines had never been run on lab data and were duplicated | `src/` unchanged; its 241 tests still pass |
| New database `data/platform.sqlite` (20 tables) | The old 4-table file cannot hold events, provenance or versioned analyses | `data/metadata.sqlite` untouched and unused |
| Dashboard rebuilt as JSON API + ES-module client | No API boundary; placeholder pages; fabricated Variant Lab content | Old dashboard in `legacy/dashboard_v1/` |
| Variant engine replaced | The old one emitted obfuscated command strings and was never executed | Old engine and its tests in `legacy/variant_engine_v1/` |
| Sigma rules revised and extended (4 → 9) | v1 rules could not be evaluated as written; no tiers 3–4 | v1 files in `detection-rules/archive/v1/` |
| Harness v2 added | v1 collects before Groups C–E run | v1 kept; its runs remain the dataset |

### Added

- **Ingestion** (`arp/ingest.py`, `parsing.py`): message parsers for 4688, Sysmon, 4104, 4103, 800, 4100; UTC conversion; de-duplication; synthetic labelling; harness-event flagging; lineage-based attribution; five-state observations; per-sensor status; SHA-256 registration; idempotent, immutable runs.
- **Correlation** (`arp/correlation.py`): process instances and trees across two sensors, PID-reuse detection, cross-sensor matching, host sessions, ordered-sequence search, telemetry-gap identification.
- **Detection** (`arp/detection.py`): Sigma evaluator; four tiers; Sigma `temporal` / `temporal_ordered` correlation; standard and enhanced strategies; rule versioning with hash check; evaluability.
- **Statistics** (`arp/stats.py`): exact and Wilson intervals; chi-squared, Fisher, McNemar, Cochran's Q, Friedman, each with assumption checks and an `insufficient_data` verdict.
- **Analysis** (`arp/analysis.py`): five-state outcomes per scope; immutable, versioned analyses; real ablation; cross-run consistency; sensor comparison.
- **Variants** (`arp/variants.py`): six profiles; validated safe variables; deterministic immutable emulated runs; hypothesis evaluation; paired comparison with footprint statements.
- **Evidence** (`arp/evidence.py`): package build, verify and reproduce.
- **Reports** (`arp/reports.py`): HTML, PDF, CSV, JSON; author-entered interpretation.
- **Rule conversion** (`arp/rules_export.py`): pySigma to Splunk, Elastic, KQL, with failures recorded.
- **Pipeline** (`arp/pipeline.py`): background jobs with ten recorded stages.
- **Live collector** (`arp/live.py`): opt-in, read-only, five-fact sensor verification.
- **Interface**: 14 pages; heatmap, sensor contribution, timeline, process tree, correlation graph, profile comparison, CI plot, cross-run consistency; event, execution and detection drawers.
- **Rules**: 005 protection change to executable; 006 AMSI internals with reflection; 007 PowerShell → csc; 008 csc → cvtres; 009 ordered sequence.
- **Tests**: 208 new (`tests/platform/`), including 26 browser tests.
- **Fixtures**: `tests/fixtures/labelled_rule_events.json`.
- **Documents**: this set, plus `AI_USE_RECORD.md`.

### Changed

- Rule 001: evaluates Module Logging payload as well; level high → medium (it fires on a benign control).
- Rule 002: `GrantedAccess` condition removed (it compared page-protection constants with an access-rights mask); category corrected.
- Rule 004: rewritten as a Sigma temporal correlation of 005 and 007; level critical → high.
- All rules: Sigma `id` is now a UUID; `platform:` block carries reference, version, tier, confidence class, requirements, blind spots and change note.

### Corrected results

Earlier figures are preserved in `reports/` and are **not** regenerated. They are superseded as follows.

| Earlier | Corrected |
|---|---|
| Sensor detection rates 20 % / 20 % / 40 % / 40 % / 0 % | Not detection rates: channel-presence over five benign or inert activities. Replaced by rule outcomes per sensor |
| Multi-source detection probability 77 % | Withdrawn (independence assumption) |
| Sysmon contributes 66.67 % | Withdrawn (event volume of a `cmd.exe` launch; hard-coded). Replaced by computed ablation |
| Cochran's Q = 0, p = 1.0 | Was on pass/fail. On detection outcome the matrix is degenerate: no verdict |
| "2 of 4 rules validated" | Counted duplicates, a synthetic record and a benign control. Now per-rule TP/FP/TN/FN |
| 13 / 19 / 30 events per run | 9 / 15 / 26 unique observed, plus one synthetic each |
| Run 3 detection matrix with ScriptBlock = 1 for A01–B05 | Unsupported by collected events; regenerated with five states |
| All six objectives complete | See `REQUIREMENTS_TRACEABILITY.md` |

### Moved

| From | To |
|---|---|
| `dashboard/app.py`, `templates/`, `static/style.css` | `legacy/dashboard_v1/` |
| `src/experiments/variant_engine.py`, `tests/unit/test_variant_engine.py` | `legacy/variant_engine_v1/` |
| `detection-rules/sigma/amsi_*.yml` | `detection-rules/archive/v1/` |
| The ten 2026-11-21 documents | `docs/archive/2026-11-21/` |
| Proposal, literature review, framework (added 2026-11-23) | `docs/reference/` |

### Not changed

Raw run directories; `reports/`; `scripts/analysis/`; `scripts/preflight/`; `src/`; `config/`; `data/metadata.sqlite`; `PROJECT_DEVELOPMENT_LOG.md` sections 1–17 (a new section 18 is appended).

## Earlier history

See `PROJECT_DEVELOPMENT_LOG.md` and `docs/archive/2026-11-21/IMPLEMENTATION_CHANGELOG.md`.
