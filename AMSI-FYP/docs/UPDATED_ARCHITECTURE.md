# Updated Architecture

**Version:** platform 2.0.0 · analysis code 2.0.0 · database schema 2 · 2026-11-23

## 1. Overview

```
  Lab VM (administrator)                         Analysis host (this repository)
  ──────────────────────                         ───────────────────────────────────────────────
  scripts/lab/lab_run_v2.ps1                      results/amsi-research-output/run_*/   raw, read-only
  (v1: scripts/preflight/full_lab_run.ps1)  ───►          │
   safe experiments A01..E05                              ▼
   + event-log export                              arp.ingest ──► arp.parsing           normalise, de-duplicate,
                                                          │                              attribute, checksum
                                                          ▼
                                                   data/platform.sqlite                 events, observations, …
                                                          │
                        ┌──────────────┬──────────────────┼──────────────────┬─────────────────┐
                        ▼              ▼                  ▼                  ▼                 ▼
                 arp.correlation  arp.detection      arp.analysis       arp.variants      arp.live
                 process trees,   Sigma evaluator,   outcomes, metrics, profile           opt-in local
                 cross-sensor,    four tiers         ablation,          emulation,        channel reader
                 sequences                           cross-run          comparison
                        └──────────────┴──────────┬───────┴──────────────────┘
                                                  ▼
                                arp.pipeline (ten-stage jobs) · arp.evidence · arp.reports · arp.rules_export
                                                  ▼
                                        dashboard/api.py   JSON API  /api/v1/*
                                                  ▼
                                        dashboard/static   ES-module client, 14 pages
```

## 2. Decisions

| Decision | Reason | Alternative rejected |
|---|---|---|
| Keep Flask, SQLite, Python | Already in use; the team can run and change it with the environment they have | A separate SPA framework with a Node build: more tooling to maintain for no research benefit |
| New package `arp/`; `src/` left frozen | `src/` had two detection engines, two correlators and two event classes, none of which had ever been run on lab data, and it only imports with `src/` on `sys.path`. One coherent package was faster and safer than reconciling them | Extending `src/` in place |
| One HTML shell + JSON API + ES modules, no build step | A clean boundary between interface and analysis; nothing to compile | Server-rendered pages querying SQLite directly (the 2026-11-21 design) |
| ECharts vendored locally | The demonstration must work offline | CDN |
| Hand-built heatmap, CI plot and process tree | Five explicit states, whiskers and keyboard access are simpler to get right in HTML/SVG than in a chart library | Chart-library heatmap |
| New database `data/platform.sqlite` | The old 4-table file cannot hold events; it is left untouched | Migrating `data/metadata.sqlite` |
| Sigma correlation rules for Tiers 3–4 | Standard, convertible, and replaces hard-coded Python rules | Python-only rules |

## 3. Package `arp/`

| Module | Responsibility | Depends on |
|---|---|---|
| `paths` | Locations; `ARP_ROOT` override for tests | — |
| `db` | Schema, connection, write lock | paths |
| `catalog` | 5 groups, 23 experiments, 9 sensors, 6 profiles and their safe variables | db |
| `parsing` | Raw exported record → normalised fields; UTC conversion | — |
| `ingest` | Run directory → events, executions, observations, sensor status, checksums | parsing, catalog |
| `correlation` | Process instances and trees, PID reuse, cross-sensor matching, host sessions, sequences, telemetry gaps. Pure functions | parsing |
| `detection` | Sigma loader/evaluator, condition parser, correlation rules, evaluability | correlation |
| `stats` | Proportions, exact/Wilson intervals, chi-squared, Fisher, McNemar, Cochran's Q, Friedman, each with assumption checks | SciPy |
| `analysis` | Scoring, five-state outcomes, metrics, versioned analyses, ablation, cross-run | detection, stats |
| `variants` | Profile validation, transformation, emulated runs, hypothesis evaluation, comparison | analysis |
| `evidence` | Package build, verify, reproduce | analysis |
| `reports` | HTML / PDF / CSV / JSON | variants |
| `rules_export` | pySigma conversion | pySigma |
| `pipeline` | Background jobs with ten recorded stages; correlation persistence | all of the above |
| `live` | Opt-in `Get-WinEvent` polling; five-fact sensor verification | parsing, analysis |
| `__main__` | Command line | — |

## 4. Data model (`data/platform.sqlite`)

| Table | Holds | Notes |
|---|---|---|
| `experiment_groups`, `experiments` | The executed matrix with hypothesis, ground truth and rationale, variables, expected telemetry, planned ID | Definitions; refreshed idempotently |
| `profiles` | BASELINE and VAR-A…E | |
| `sensors` | Seven evaluated sensors plus two supplementary channels | |
| `runs` | `lab_collection`, `variant_emulation`, `live_session`; provenance; dataset SHA-256; parent run; parameters; data-quality notes | Lab and emulated runs are never updated |
| `environment_manifests` | Preflight manifest per lab run with its hash | |
| `config_versions` | Configuration snapshot of every job | |
| `executions` | One row per experiment × run; UTC window; harness output | Unit of analysis |
| `sensor_status` | Per run and sensor: registered, enabled, configured, attempted, events collected, state, evidence | |
| `events` | Normalised projection; `provenance`; `duplicate_of`; `is_harness`; `derived_from`; pointer to the raw record (`raw_file`, `raw_index`) | Raw payloads stay in files. Indexed on run+time, execution, sensor, code, PID, process, provenance |
| `observations` | Per execution × sensor: observed / not observed / not applicable / missing / unverified, with basis | |
| `detection_rules` | Rule id + version + file hash | An edited rule with an unchanged version is refused |
| `analyses` | Immutable results: kind, scope, code version, rule-set hash, input hash, parameters, results, `supersedes`, note, `is_current` | |
| `detections` | One row per rule match with indicators, sensors, supporting event ids, evidence provenance | |
| `outcomes` | Per analysis × execution × scope: outcome, classification, reason, latency | |
| `correlations` | Process tree, cross-sensor matches, host sessions, PID reuse, telemetry gaps | Recomputed per run |
| `evidence_files` | Registered files with SHA-256 and kind | |
| `jobs` | Pipeline jobs with stages and log | |
| `author_notes`, `settings` | Author-entered interpretation; preferences | |

## 5. API boundary

The interface calls only `/api/v1/*` (`dashboard/api.py`). Lists that can grow are paginated on the server (`/events`: at most 200 per page; exports capped at 5,000; the timeline at 2,000). Sort keys are whitelisted. Downloads are confined to `results/`, `detection-rules/`, `reports/`, `docs/` and `config/`. Long operations are jobs (`POST /jobs`, poll `GET /jobs/<id>`), run in a background thread with every stage persisted.

## 6. Superseded code (kept, not used)

| Kept | Superseded by |
|---|---|
| `src/detection/engine.py`, `src/detections/engine.py` | `arp/detection.py` |
| `src/correlation/engine.py`, `correlator.py` | `arp/correlation.py` |
| `src/analysis/statistics.py`, `scripts/analysis/statistical_analysis.py` | `arp/stats.py`, `arp/analysis.py` |
| `scripts/analysis/analyze_run*.py`, `build_html_report*.py`, `sigma_validation.py` | `arp/reports.py`, `arp/analysis.py` |
| `scripts/load_dashboard_data.py`, `data/metadata.sqlite` | `arp/ingest.py`, `data/platform.sqlite` |
| `legacy/dashboard_v1/`, `legacy/variant_engine_v1/` | `dashboard/`, `arp/variants.py` |

`src/` and its 241 tests are unchanged and still pass; they exercise a library layer the platform no longer calls.

## 7. Running

```
python -m arp bootstrap        # create the database, ingest, analyse, run profiles, build packages, convert rules
python -m arp serve            # http://127.0.0.1:5000   (same as: python -m dashboard.app)
python -m pytest               # 449 tests; browser tests need: python -m playwright install chromium
```

Dependencies beyond the original lock file: `pysigma`, `pysigma-backend-splunk`, `pysigma-backend-elasticsearch`, `pysigma-backend-kusto` (rule conversion; optional), `playwright` (browser tests; optional).
