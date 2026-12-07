# System Architecture

## Overview

The AMSI Research Platform is a modular, Python-based framework for collecting, normalising, correlating, and analysing Windows security telemetry in the context of AMSI bypass detection research. PowerShell scripts handle Windows-native collection; Python handles orchestration, analysis, and reporting.

## Component Diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                    AMSI Research Platform                         │
├──────────────┬──────────────┬──────────────┬─────────────────────┤
│  Discovery   │  Collectors  │  Experiments │    Dashboard        │
│  (preflight) │  (telemetry) │  (test runner│    (Flask/HTML)     │
│              │              │   & fixtures)│                     │
├──────────────┴──────┬───────┴──────────────┴─────────────────────┤
│                     │                                            │
│   Normalisation     │       Correlation Engine                   │
│   (event schema,    │       (process, time-window,               │
│    timestamps)      │        PID reuse, parent-child)            │
│                     │                                            │
├─────────────────────┴────────────────────────────────────────────┤
│                                                                  │
│   Detection Engine              Analysis Engine                  │
│   (Sigma rules, native rules,  (metrics, sensor comparison,     │
│    hunting queries)              ablation, chart generation)     │
│                                                                  │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│   Storage Layer                 Reporting                        │
│   (JSONL, SQLite,              (tables, figures,                 │
│    checksums, evidence)         CSV/JSON export)                 │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

## Data Flow

```
Windows VM                          Analysis Host
┌─────────────┐                     ┌──────────────────────┐
│ Event Logs  │──(PS collection)──▶ │ Raw evidence (JSONL) │
│ PowerShell  │                     │        │             │
│ Sysmon      │                     │        ▼             │
│ Defender    │                     │ Normalisation        │
│ ETW         │                     │        │             │
└─────────────┘                     │        ▼             │
                                    │ Correlation          │
                                    │        │             │
                                    │   ┌────┴────┐        │
                                    │   ▼         ▼        │
                                    │ Detection  Analysis  │
                                    │   │         │        │
                                    │   ▼         ▼        │
                                    │ Storage  Dashboard   │
                                    │           Reports    │
                                    └──────────────────────┘
```

## Component Details

### A. Discovery (`src/discovery/`)
- `preflight.py` — Environment inspection: OS version, Defender status, logging config, sensor availability
- `capabilities.py` — Capability matrix: what sensors exist, what is configured, what is missing
- Output: machine-readable environment manifest (JSON)

### B. Collectors (`src/collectors/`)
- `eventlog_collector.py` — Windows Event Log collection via PowerShell `Get-WinEvent`
- `powershell_collector.py` — PowerShell Script Block (4104) and Module Logging (4103)
- `sysmon_collector.py` — Sysmon events when available
- `defender_collector.py` — Defender operational events
- `etw_collector.py` — ETW trace collection from AMSI provider
- `base_collector.py` — Abstract base class; records collection failures

### C. Normalisation (`src/normalisation/`)
- `normaliser.py` — `NormalizedEvent` data class; XML/JSON → common schema
- `timestamps.py` — Timestamp parsing (ISO 8601, FILETIME, Sysmon format), UTC conversion, clock-skew detection

### D. Correlation (`src/correlation/`)
- `engine.py` — Process-based grouping, time-window correlation, PID reuse detection, parent-child tree building

### E. Experiments (`src/experiments/`)
- `runner.py` — Declarative test runner with safety checks, timeout enforcement, cleanup
- `test_cases.py` — Test case definitions (Groups A–E)
- `safety.py` — Safety checker: blocks prohibited patterns before execution

### F. Analysis (`src/analysis/`)
- `metrics.py` — `MetricsCalculator`: TP/FP/TN/FN, precision, recall, specificity, F1, accuracy
- `sensor_comparison.py` — Per-sensor and combined coverage analysis
- `ablation.py` — Ablation analysis: remove one signal at a time, measure impact
- `charts.py` — Chart generation (matplotlib): confusion matrices, coverage bars, timelines

### G. Detection (`src/detections/`)
- `rule_engine.py` — Sigma-style rule loader, evaluator, result model
- Rules stored in `detection-rules/sigma/`, `detection-rules/windows/`, `detection-rules/hunting-queries/`

### H. Storage (`src/storage/`)
- `evidence_store.py` — JSONL read/write, SQLite metadata DB, checksums, evidence file registry

### I. Dashboard (`dashboard/`)
- `app.py` — Flask application for local research dashboard
- Templates and static assets for experiment review

### J. Reporting (`src/reporting/`)
- `exporter.py` — CSV, JSON, and PDF report generation
- `figure_generator.py` — Publication-quality figures from analysis results

## Dependencies

- **Python 3.10+** — Core runtime
- **PyYAML** — Configuration files
- **matplotlib** — Chart generation
- **Flask** — Dashboard
- **pytest** — Testing
- **PowerShell 5.1+** — Windows-native collection scripts (on VM)

## Security Boundaries

- Collection scripts run on the Windows VM; they are read-only by default
- Analysis code runs on any Python-capable host
- No credentials are stored in code or configuration
- No bypass code is implemented; only safe simulations
- All synthetic data is labelled with `is_synthetic: true`
