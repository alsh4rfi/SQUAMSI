# Compliance Verification Report

**Date:** 2026-10-26
**Project:** Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

---

## 1. Poster Guidelines Compliance

| Requirement | Status | Details |
|---|---|---|
| Orientation: Landscape | PASS | `landscape(A4)` in script |
| Size: A4 (29.7 x 21.0 cm) | PASS | Standard A4 landscape dimensions used |
| Margins: 1cm safe zone | PASS | `M = 1.0 * cm` on line 27 |
| Header: Title, Students, Supervisor, Logo | PASS | All present (lines 72-140) |
| Introduction section | PASS | Present in Column 1 (lines 155-172) |
| Methodology with flowchart | PASS | Flowchart present (lines 183-208) |
| Results (hero section) | PASS | Largest column with table, metrics, ablation chart (lines 219-365) |
| Conclusion section | PASS | Present in Column 3 (lines 374-388) |
| References (3-5 citations) | PASS | 5 citations present (lines 410-416) |
| Title font: 36-44pt | PASS | 36pt (line 72) |
| **Section headers: 24-28pt** | **FAIL** | **18pt used (lines 156, 176, 224, 375, 393, 404) -- must be 24-28pt** |
| **Body text: 12-14pt** | **FAIL** | **10pt used (lines 53-58) -- below 12pt minimum** |
| **No text below 10pt** | **FAIL** | **8.5pt references (line 59), 8.5pt dept line (line 138), 7pt footer (line 145)** |
| Font: Sans-serif | PASS | Helvetica used throughout |
| Colors: 2-3 primary | PASS | Navy #003366, Gold #CC9933, White |
| Flow: Top-Left to Bottom-Right | PASS | 3-column layout, left to right |
| PDF output exists | PASS | AMSI_FYP_Poster.pdf, 862 KB |

**Poster Result: FAIL (3 critical typography violations)**

---

## 2. UGFYP Framework V3 Compliance

| Requirement | Status | Details |
|---|---|---|
| Project Title | PASS | Present and consistent across documents |
| Abstract | PASS | Comprehensive abstract in thesis_sections.md |
| Aims and Objectives | PASS | Section 1.3 (Aim) and 1.4 (Objectives 1-6) |
| Problem Statement | PASS | Section 1.2 |
| Methods/Materials | PASS | Chapter 4 with detailed methodology |
| Results/Findings | PASS | Chapter 5 with tables, statistical analysis |
| Discussion | PASS | Chapter 6 with key findings, limitations |
| Significance/Contribution | PASS | Chapter 7 with 6 subsections |
| Conclusion and Recommendations | PASS | Chapter 8 with objective summary table |
| References | PASS | 13 references in standard format |
| AI Use Statement (Appendix B) | PASS | Detailed table with tool, version, purpose, verification |
| Student Pledge Form (Appendix A) | PASS | Template present (requires physical signatures) |
| Detection Matrix deliverable | PASS | detection_matrix.csv exists (1,234 bytes) |
| Executive Summary | PASS | executive_summary.md exists |

**UGFYP Framework Result: PASS (all requirements met)**

---

## 3. Proposal Alignment

| Objective | Status | Evidence |
|---|---|---|
| 1. Reproduce baseline AmsiScanBuffer bypass in controlled lab | PASS | Lab configured, 23 tests across 3 runs (simulation-based) |
| 2. Design detection measurement framework | PASS | Three-stage pipeline with 5 telemetry sources |
| 3. Isolate individual detection triggers (ablation) | PASS | Group E ablation study, Table 5.3 |
| 4. Propose enhanced bypass variant | PARTIAL | Deferred to Phase 2; detection matrix provides design targets |
| 5. Evaluate enhanced variant | PARTIAL | Deferred to Phase 2; framework validated and ready |
| 6. Produce detection signatures and hunting queries | PASS | 4 Sigma rules (squ-amsi-001 to 004) plus KQL queries |

**Proposal Result: PARTIAL (4/6 complete, 2 deferred to Phase 2 with justification)**

---

## 4. Overall Compliance

- Poster Guidelines: 14/17 requirements met (82%)
- UGFYP Framework: 14/14 requirements met (100%)
- Proposal Objectives: 4/6 fully met, 2 partial (67%)
- **Overall: ~83% compliant**

---

## 5. Remaining Gaps

1. **CRITICAL -- Poster section headers must be 24-28pt** (currently 18pt in create_poster_pdf.py, all `setFont("Helvetica-Bold", 18)` calls for section headers)
2. **CRITICAL -- Poster body text must be 12-14pt** (currently 10pt in styles S10, S10B, S10G, S10C)
3. **CRITICAL -- Poster has text below 10pt absolute minimum** (8.5pt in S8/department line, 7pt footer)
4. **Phase 2 -- Proposal Objectives 4 and 5** (enhanced bypass variant design and evaluation) are deferred; justified in thesis Section 6.5 but not yet delivered
