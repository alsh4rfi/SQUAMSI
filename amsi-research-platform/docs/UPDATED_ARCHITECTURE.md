# Updated System Architecture

## Overview

The AMSI Research & Evaluation Platform is a Python-based research system for studying detection capabilities against AmsiScanBuffer memory patching bypass techniques. The platform collects Windows telemetry, normalizes events, applies detection rules, correlates multi-source data, and produces statistical analysis — all within a controlled simulation-based methodology.

## Architecture Diagram

```
                    ┌─────────────────────────────────────────────┐
                    │          AMSI Research Platform              │
                    └───────────────────┬─────────────────────────┘
                                        │
           ┌────────────────────────────┼────────────────────────────┐
           │                            │                            │
    ┌──────▼──────┐           ┌────────▼────────┐          ┌───────▼───────┐
    │  Experiment  │           │   Telemetry     │          │   Dashboard   │
    │   Runner     │           │   Collectors    │          │   (Flask)     │
    │              │           │                 │          │               │
    │ test_library │           │ eventlog.py     │          │ 14 sidebar    │
    │ safety.py    │           │ etw.py          │          │ sections      │
    │ variants.py  │──────────▶│ sysmon.py       │          │ dark theme    │
    │ runner.py    │           │ manager.py      │          │ real data     │
    └──────┬──────┘           └────────┬────────┘          └───────▲───────┘
           │                            │                            │
           │                   ┌────────▼────────┐                   │
           │                   │  Normalisation   │                   │
           │                   │                  │                   │
           │                   │ NormalizedEvent   │                   │
           │                   │ timestamp.py      │                   │
           │                   │ normalizer.py     │                   │
           │                   └────────┬────────┘                   │
           │                            │                            │
     ┌─────▼─────┐           ┌────────▼────────┐           ┌───────┴───────┐
     │  Storage   │◀──────── │   Correlation   │           │   Analysis    │
     │            │           │                 │           │               │
     │ evidence   │           │ engine.py       │──────────▶│ metrics.py    │
     │ metadata   │           │ timeline.py     │           │ statistics.py │
     │ export     │           │ PID reuse       │           │ ablation.py   │
     └─────┬─────┘           └────────┬────────┘           │ comparison.py │
           │                            │                   │ charts.py     │
           │                   ┌────────▼────────┐          └───────┬───────┘
           │                   │   Detections    │                   │
           │                   │                 │           ┌───────▼───────┐
           │                   │ engine.py       │           │   Reporting   │
           │                   │ sigma_loader    │           │               │
           │                   │ rule.py         │           │ HTML/PDF/CSV  │
           │                   └─────────────────┘           │ report_gen    │
           │                                                 │ evidence_bndl │
           ▼                                                 └───────────────┘
    ┌─────────────┐
    │  SQLite DB   │
    │              │
    │ experiments  │
    │ test_results │
    │ det_rules    │
    │ sensors      │
    └─────────────┘
```

## Module Descriptions

### Core Pipeline

| Module | Location | Purpose |
|--------|----------|---------|
| **Normalisation** | `src/normalisation/` | Canonical `NormalizedEvent` dataclass, timestamp parsing (8 formats), event normalization |
| **Collectors** | `src/collectors/` | Windows EventLog, ETW, Sysmon, Defender telemetry collection via `BaseCollector` ABC |
| **Correlation** | `src/correlation/` | Event grouping by run/test/process, temporal proximity, PID reuse detection |
| **Detections** | `src/detections/` | Sigma rule loading, multi-type evaluation engine (sigma, python), validation reports |
| **Storage** | `src/storage/` | Immutable JSONL evidence store with SHA-256 checksums, SQLite metadata store |

### Research Engine

| Module | Location | Purpose |
|--------|----------|---------|
| **Experiments** | `src/experiments/` | Test runner, 23-case test library (Groups A-E), safety checker, **variant engine** |
| **Analysis** | `src/analysis/` | Confusion matrix metrics, **statistical engine** (chi-squared, Fisher, Cochran's Q, etc.), ablation, charts |
| **Reporting** | `src/reporting/` | HTML/Markdown report generation, evidence bundle packaging |

### Presentation

| Module | Location | Purpose |
|--------|----------|---------|
| **Dashboard** | `dashboard/` | Flask web UI with 14 sidebar sections, dark professional theme, real data integration |
| **Scripts** | `scripts/` | Data loader, statistical analysis, Sigma validation, poster generation |

## Data Flow

```
1. Experiment Configuration (config/experiments.yaml, variants.py)
        │
2. Test Execution (runner.py + safety.py)
        │
3. Telemetry Collection (collectors/ → EventLog, ETW, Sysmon)
        │
4. Event Normalization (normalisation/ → NormalizedEvent)
        │
5. Evidence Storage (storage/ → JSONL + SHA-256)
        │
6. Detection Evaluation (detections/ → Sigma rules)
        │
7. Correlation Analysis (correlation/ → groups, timelines)
        │
8. Statistical Analysis (analysis/ → metrics, statistics.py)
        │
9. Reporting (reporting/ + scripts/ → HTML, PDF, CSV, JSON)
        │
10. Dashboard Display (dashboard/ → Flask + SQLite)
```

## Key Design Decisions

1. **Single NormalizedEvent class** in `src/normalisation/schema.py` — all modules import from this canonical location
2. **Simulation-based testing** — no actual bypass code; all test cases use inert string references and benign operations
3. **Variant engine** — 5 behavioral profiles (A-E) with controlled variables for systematic comparison
4. **Computed statistics** — all statistical values derived from raw data via `StatisticalEngine`, never hardcoded
5. **Evidence integrity** — SHA-256 checksums on all evidence files, immutable append-only storage
6. **Safety architecture** — dual-layer: `SafetyChecker` class + independent safety test suite scanning for blocked patterns
