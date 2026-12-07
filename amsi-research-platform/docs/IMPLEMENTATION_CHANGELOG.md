# Implementation Changelog

## 2026-11-21: Phase 2 Implementation (Core Research Improvements)

### Architecture Fixes

- **Unified NormalizedEvent class:** Removed duplicate `NormalizedEvent` from `src/collectors/base.py`. All modules now import from `src/normalisation/schema.py` (the canonical version). Eliminated `try/except ImportError` fallback patterns in `correlation/engine.py`, `correlation/timeline.py`, `storage/evidence.py`, `storage/export.py`.

- **Fixed correlation engine defaults:** Updated `CorrelationEngine.expected_sources` from `{"eventlog", "powershell", "defender"}` to include `"sysmon"` and `"etw"`, matching actual Run 3 telemetry sources.

- **Fixed detection config:** Updated `config/detection.yaml` evaluation dataset from nonexistent `labelled_events.jsonl` to actual files `baseline_events.jsonl` and `suspicious_events.jsonl`.

### New Modules

- **Experimental Variant Engine** (`src/experiments/variants.py`):
  - `VariantProfile` frozen dataclass with behavioral controls
  - 5 pre-defined variants (A-E) with controlled variables, hypotheses, and detection tier assignments
  - `VariantEngine` class with comparison, test-case mapping, and coverage matrix methods
  - Variant-to-test-group mapping (A→A01-A05, B→B01-B05, etc.)

- **Statistical Analysis Engine** (`src/analysis/statistics.py`):
  - `StatisticalEngine` class computing all statistics from raw data
  - Chi-squared sensor comparison with Cramer's V effect size
  - Fisher exact test for pairwise sensor comparison
  - Wilson score confidence intervals
  - Cochran's Q test for cross-run consistency (computed, not hardcoded)
  - Friedman rank test
  - Jaccard similarity for sensor overlap
  - Ablation contribution computation from Group E data
  - Detection probability calculation
  - `compute_full_report()` function producing complete `StatisticalReport`

### Dashboard Improvements

- **New routes:** `live_monitoring`, `variant_lab`, `detection_analysis`, `detection_rules`
- **Missing templates created:** `detection_rules.html`, `statistics.html`, `reports.html`, `evidence.html`, `lab_config.html`, `settings.html`, `correlation.html`, `telemetry.html`
- **Total sidebar sections:** 14 navigation items across 4 categories (Dashboard, Research, Telemetry, Analysis, Configuration)
- **Dark professional theme** already in place from previous session

### Documentation

New documents created in `docs/`:
- `COMPREHENSIVE_TECHNICAL_AUDIT.md` — Full repository audit with findings and priorities
- `UPDATED_ARCHITECTURE.md` — System architecture diagram and module descriptions
- `EXPERIMENTAL_METHODOLOGY.md` — Research design, variables, collection protocol
- `VARIANT_DESIGN.md` — 5 variant profiles with controlled variable matrix
- `DATA_PROVENANCE.md` — Three-tier data inventory with integrity controls
- `STATISTICAL_VALIDATION.md` — Statistical tests, assumptions, interpretations, limitations
- `SYSTEM_VALIDATION_REPORT.md` — Test suite summary, data integrity, safety validation
- `REQUIREMENTS_TRACEABILITY.md` — FYP objectives mapped to implementation
- `KNOWN_LIMITATIONS.md` — 9 documented limitations with mitigations
- `IMPLEMENTATION_CHANGELOG.md` — This file

---

## Previous Development (2026-10-26)

See `PROJECT_DEVELOPMENT_LOG.md` for the complete development history from project inception through the initial implementation phase.
