# Requirements Matrix

## Project Aim

Systematically evaluate existing AmsiScanBuffer memory patching bypass techniques against current-generation Windows defenses, identify specific detection triggers, and provide detection guidance for defenders.

## Objective-to-Implementation Mapping

| Objective | Description | Experiment Groups | Evidence Required | Implementation Module | Status |
|-----------|-------------|-------------------|-------------------|-----------------------|--------|
| **Obj 1** | Controlled Windows 11 laboratory | N/A (infrastructure) | Environment inventory, preflight report | `src/discovery/`, `scripts/preflight/` | Implemented (pending VM validation) |
| **Obj 2** | Multi-layer telemetry measurement | Group A (baseline), Group C (source comparison) | Collected events from EventLog, PowerShell 4104/4103, ETW, Sysmon, Defender | `src/collectors/`, `src/normalisation/` | Implemented (synthetic); pending live collection |
| **Obj 3** | Isolate detection triggers | Group B (simulations), Group E (ablation) | One-variable-at-a-time test results, per-dimension telemetry | `src/experiments/`, `config/experiments.yaml` | Implemented (safe simulations only) |
| **Obj 4** | Improve defensive visibility | Group D (detection logic comparison) | Baseline vs. enriched vs. multi-source rule results | `src/detections/`, `detection-rules/` | Implemented (rules created; validation pending live data) |
| **Obj 5** | Evaluate across defensive layers | Group C + Group D | Per-sensor detection matrix, combined coverage | `src/analysis/` | Implemented (synthetic); pending live comparison |
| **Obj 6** | Deliver defensive detection guidance | N/A (deliverable) | Detection rules, hunting queries, investigation procedures, mitigation recs | `detection-rules/`, `docs/detection_guide.md` | Implemented |

## Research Questions

| RQ# | Question | Maps to Objective | Experiment | Expected Evidence |
|-----|----------|-------------------|------------|-------------------|
| RQ1 | What telemetry does each available sensor produce for a benign workload vs. a suspicious-behaviour simulation? | Obj 2, 3 | Groups A, B | Event counts by source and type |
| RQ2 | Which specific operations in the AMSI patching workflow produce detectable events? | Obj 3 | Group B | Per-operation detection/non-detection records |
| RQ3 | How does detection coverage change when individual telemetry sources are absent? | Obj 5 | Group E (ablation) | Coverage with/without each source |
| RQ4 | Does a multi-source correlation rule outperform single-source rules? | Obj 4 | Group D | Precision, recall, F1 comparison |
| RQ5 | What are the false-positive rates for each detection approach? | Obj 4, 5 | Groups A, D | FP counts and rates per rule |
| RQ6 | What actionable detection guidance can be provided for defenders? | Obj 6 | All groups | Validated rules, hunting queries, response procedures |

## Institutional Requirements (from UGFYP Framework V3)

| Requirement | Source | Status |
|-------------|--------|--------|
| 3–8 credit hours (COMP5900) | Framework §Introduction | Confirmed in proposal |
| A–F grading scale | Framework §Introduction | N/A (assessment) |
| Student Pledge Form (Appendix A) | Framework §Appendix A | Template prepared; team must sign |
| AI Use Regulations (Appendix B) | Framework §Appendix B | AI-use disclosure template created |
| Quality assurance via ADRI cycle | Framework §13 | Documented in methodology |
| Publication target: 20% of FYPs | Framework §2.4 | Team decision; not a hard requirement for this project |

## Missing Information

- `report_Intoduction.docx` — not found; needed for cross-referencing introduction text
- `Poster Guidelines.docx` — not found; poster outline based on master prompt description
- Commercial EDR access — not confirmed; optional telemetry source
- VM snapshot capability — unverified on the VPS provider
