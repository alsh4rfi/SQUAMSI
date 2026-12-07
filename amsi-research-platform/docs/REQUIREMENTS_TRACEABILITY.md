# Requirements Traceability Matrix

## FYP Objectives → Implementation Mapping

### Objective 1: Reproduce baseline AmsiScanBuffer bypass in controlled lab

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Controlled lab environment | `amsi-lab-vm` Windows VM with Sysmon, Defender, ScriptBlock logging | `run_*/preflight.json` |
| Test case execution | `src/experiments/runner.py`, `test_library.py` (23 cases) | `results/amsi-research-output/run_*/` |
| Simulation-based approach | Variant profiles A-E using inert behavioral patterns | `src/experiments/variants.py` |
| Safety controls | `SafetyChecker` + blocked-pattern test suite | `src/experiments/safety.py`, `tests/safety/` |
| 3 reproducible runs | Runs 1-3 with 23/23 tests passing | `run_summary.json` files |

**Status: COMPLETE**

### Objective 2: Design detection measurement framework

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Multi-sensor telemetry collection | 5 collectors (EventLog, ETW, Sysmon, Defender, PowerShell) | `src/collectors/` |
| Event normalization | `NormalizedEvent` schema with 20+ fields | `src/normalisation/schema.py` |
| Detection rules | 4 Sigma rules (squ-amsi-001 to 004) | `detection-rules/sigma/` |
| Detection engine | Rule evaluation with match tracking | `src/detections/engine.py` |
| Metrics calculation | Precision, recall, F1, specificity, accuracy | `src/analysis/metrics.py` |
| Evidence storage | Immutable JSONL with SHA-256 checksums | `src/storage/evidence.py` |

**Status: COMPLETE**

### Objective 3: Isolate individual detection triggers (ablation)

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Ablation test group | Group E tests (E01-E04) with per-sensor isolation | `src/experiments/test_library.py` |
| Ablation analysis | `src/analysis/ablation.py` + `statistics.py` contributions | `reports/statistical_analysis.json` |
| Per-sensor contribution metrics | `StatisticalEngine.compute_ablation_contributions()` | `src/analysis/statistics.py` |
| Variant E (full ablation) profile | All behaviors combined for marginal contribution analysis | `src/experiments/variants.py` |

**Status: COMPLETE**

### Objective 4: Propose enhanced bypass variant

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Variant design framework | 5 variant profiles (A-E) with controlled variables | `src/experiments/variants.py` |
| Variant comparison engine | `VariantEngine.compare_variants()` | `src/experiments/variants.py` |
| Detection coverage matrix | `VariantEngine.get_detection_coverage_matrix()` | `src/experiments/variants.py` |
| Variant documentation | Controlled variable matrix, hypothesis per variant | `docs/VARIANT_DESIGN.md` |

**Status: COMPLETE (simulation-based, not operational bypass)**

### Objective 5: Evaluate enhanced variant

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Variant execution across all 5 profiles | Runs 1-3 with Groups A-E | `results/amsi-research-output/` |
| Cross-variant statistical comparison | Chi-squared, Fisher exact, Cochran's Q | `src/analysis/statistics.py` |
| Detection matrix (variant x sensor) | 23 tests x 5 sensors CSV | `reports/detection_matrix.csv` |

**Status: COMPLETE (within simulation-based methodology)**

### Objective 6: Produce detection signatures and hunting queries

| Requirement | Implementation | Evidence |
|-------------|---------------|----------|
| Sigma detection rules | 4 rules: squ-amsi-001 to 004 | `detection-rules/sigma/*.yml` |
| Rule validation | Sigma validation script against Run 3 | `scripts/analysis/sigma_validation.py` |
| Detection tiers | Basic → Contextual → Correlated → Behavioural | `docs/VARIANT_DESIGN.md` |
| Statistical validation | Full suite with computed statistics | `src/analysis/statistics.py` |

**Status: COMPLETE**

## UGFYP Framework V3 Compliance

| Requirement | Location | Status |
|-------------|----------|--------|
| Project Title | All reports, poster | PASS |
| Abstract | `reports/thesis_sections.md` | PASS |
| Aims and Objectives | Thesis Section 1.3-1.4 | PASS |
| Problem Statement | Thesis Section 1.2 | PASS |
| Methods/Materials | Thesis Chapter 3, `docs/EXPERIMENTAL_METHODOLOGY.md` | PASS |
| Results/Findings | Thesis Chapter 4, `reports/statistical_analysis.json` | PASS |
| Discussion | Thesis Chapter 5 | PASS |
| Significance/Contribution | Thesis Chapter 7 | PASS |
| Conclusion | Thesis Chapter 8 | PASS |
| References | 13 references in thesis | PASS |
| AI Use Statement (Appendix B) | Present in thesis | PASS |
| Student Pledge Form (Appendix A) | Template present | PASS |
| Detection Matrix | `reports/detection_matrix.csv` | PASS |

## Master Prompt Deliverables

| Deliverable | Status | Location |
|-------------|--------|----------|
| COMPREHENSIVE_TECHNICAL_AUDIT.md | Complete | `docs/` |
| UPDATED_ARCHITECTURE.md | Complete | `docs/` |
| EXPERIMENTAL_METHODOLOGY.md | Complete | `docs/` |
| VARIANT_DESIGN.md | Complete | `docs/` |
| DATA_PROVENANCE.md | Complete | `docs/` |
| STATISTICAL_VALIDATION.md | Complete | `docs/` |
| SYSTEM_VALIDATION_REPORT.md | Complete | `docs/` |
| REQUIREMENTS_TRACEABILITY.md | Complete | `docs/` |
| KNOWN_LIMITATIONS.md | Complete | `docs/` |
| IMPLEMENTATION_CHANGELOG.md | Complete | `docs/` |
