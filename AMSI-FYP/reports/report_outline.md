# Final Report Outline

## Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

Sultan Qaboos University — Department of Computer Science — COMP5900

---

## 1. Title Page
- Official project title
- Student names and IDs: Abdullah Al-Sharafi (135631), Mohammed Sultan Salim Al Harthy (138970), Qusay Amur Ali Alshueili (136722), Ibrahim Ahmed Ibrahim Al Toubi (139337)
- Supervisor: Dr. Shadha Al Amri
- Date of submission
- **Evidence required:** None
- **Responsible:** All members

## 2. Abstract
- **Purpose:** Summarise the project aim, methodology, key results, and conclusions in 250-300 words
- **Required evidence:** Final experimental results summary
- **Figures/tables:** None
- **Responsible:** Abdullah Al-Sharafi (draft), all (review)

## 3. Acknowledgements
- Supervisor, department, SQU, VPS provider if applicable
- **Responsible:** All members

## 4. Table of Contents
- Auto-generated

## 5. List of Figures and Tables
- Auto-generated

## 6. Introduction (Objective 1-6)
- **Purpose:** Establish context, motivation, problem statement, aim, objectives, scope
- **Required evidence:** Literature citations, project proposal alignment
- **Claims requiring citations:** AMSI's role in Windows security, prevalence of memory-patching bypasses, existing detection gaps
- **Figures:** Fig 1 — AMSI architecture overview diagram
- **Outstanding questions:** Verify "most commonly deployed" claim needs softer wording per literature review gap analysis
- **Responsible:** Mohammed Al Harthy (draft), Abdullah (review)

## 7. Background and Theoretical Foundations (Objective 1, 2)
- 7.1 Windows Security Architecture
- 7.2 AMSI Architecture: Consumers, Middleware, Providers
- 7.3 AmsiScanBuffer Contract and Behaviour
- 7.4 Memory Patching Concepts (high-level, no working code)
- 7.5 Windows Defensive Telemetry Layers
  - 7.5.1 PowerShell Script Block Logging (Event 4104)
  - 7.5.2 PowerShell Module Logging (Event 4103)
  - 7.5.3 Windows Defender Events
  - 7.5.4 ETW Providers
  - 7.5.5 Sysmon
- 7.6 Behaviour-Based Detection and Correlation
- **Required evidence:** Microsoft documentation, literature review references [1-13]
- **Figures:** Fig 2 — AMSI architecture diagram, Fig 3 — Telemetry layer stack
- **Tables:** Table 1 — AMSI consumers and supported content types
- **Claims requiring citations:** All vendor-specific capabilities, event ID descriptions
- **Responsible:** Qusay Alshueili (draft), Ibrahim (review)

## 8. Literature Review (Objective 1-6)
- 8.1 Prior Work on AMSI Bypass Techniques
- 8.2 Detection Approaches in Existing Research
- 8.3 Identified Research Gaps
- 8.4 Positioning of This Project
- **Required evidence:** Literature evidence matrix (docs/academic_deliverables.md)
- **Tables:** Table 2 — Literature evidence matrix (13 references)
- **Claims requiring citations:** All technique descriptions, detection capabilities
- **Note:** Use the supplied FYP Literature Review as the authoritative base
- **Responsible:** Ibrahim Al Toubi (draft), Mohammed (review)

## 9. Methodology and Experimental Design (Objective 1-5)
- 9.1 Research Approach and Design
- 9.2 Laboratory Environment Setup
- 9.3 Telemetry Collection Framework
- 9.4 Experiment Groups
  - 9.4.1 Group A — Baseline Controls
  - 9.4.2 Group B — Suspicious-Behaviour Simulations
  - 9.4.3 Group C — Telemetry-Source Comparisons
  - 9.4.4 Group D — Detection Logic Comparisons
  - 9.4.5 Group E — Ablation Analysis
- 9.5 Safety Controls and Ethical Considerations
- 9.6 Statistical Methods and Metrics
- 9.7 Repeatability and Reproducibility
- **Required evidence:** Environment inventory, experiment matrix, safety checker output
- **Figures:** Fig 4 — Laboratory architecture, Fig 5 — Experimental workflow, Fig 6 — Experiment coverage matrix
- **Tables:** Table 3 — Experiment matrix (23 test cases), Table 4 — Metric definitions
- **Responsible:** Abdullah Al-Sharafi (draft), Qusay (review)

## 10. Implementation (Objective 1-5)
- 10.1 Platform Architecture
- 10.2 Environment Discovery Module
- 10.3 Telemetry Collection Module
- 10.4 Event Normalisation and Correlation
- 10.5 Experiment Runner
- 10.6 Detection Engineering Module
- 10.7 Analysis Engine
- 10.8 Research Dashboard
- 10.9 Testing and Quality Assurance
- **Required evidence:** Architecture diagrams, code structure, test results
- **Figures:** Fig 7 — Software architecture diagram, Fig 8 — Data flow pipeline
- **Tables:** Table 5 — Module summary and line counts
- **Responsible:** All members (one section each)

## 11. Experimental Results (Objective 2-5)
- 11.1 Laboratory Readiness Results
  - Environment inventory summary
  - Available vs unavailable sensors
- 11.2 Baseline Telemetry (Group A)
  - Events collected per source for benign workloads
- 11.3 Suspicious-Behaviour Simulation Results (Group B)
  - Detection outcomes per test case
- 11.4 Sensor Comparison Results (Group C)
  - Per-sensor detection coverage
  - Overlap analysis
- 11.5 Detection Logic Comparison Results (Group D)
  - Baseline vs context-enriched vs multi-source rules
- 11.6 Ablation Analysis Results (Group E)
  - Impact of removing each signal
- **Required evidence:** PENDING EXPERIMENTATION — all results require lab execution
- **Figures:** Fig 9-16 — [Placeholder: coverage charts, confusion matrices, latency, ablation, timelines]
- **Tables:** Table 6-12 — [Placeholder: per-test results, sensor comparison, rule evaluation]
- **Responsible:** All members (collect results jointly, analyse in pairs)

## 12. Statistical Analysis (Objective 2-5)
- 12.1 Confusion Matrices
- 12.2 Precision, Recall, F1 Scores
- 12.3 Detection Latency Analysis
- 12.4 Collection Completeness
- 12.5 Confidence Intervals (where justified)
- **Required evidence:** PENDING EXPERIMENTATION
- **Tables:** Table 13-15 — Metrics summary tables
- **Responsible:** Abdullah Al-Sharafi (primary analyst)

## 13. Discussion (Objective 1-6)
- 13.1 Interpretation of Results
- 13.2 Comparison with Prior Work
- 13.3 Implications for Defenders
- 13.4 Unexpected Findings
- **Required evidence:** Completed results sections
- **Claims requiring citations:** Any comparison to published detection rates
- **Responsible:** Mohammed Al Harthy (draft), all (review)

## 14. Limitations and Threats to Validity (Objective 1-6)
- 14.1 Internal Validity
- 14.2 External Validity
- 14.3 Construct Validity
- 14.4 Limitations of Synthetic Experiments
- 14.5 Sensor Coverage Gaps
- **Required evidence:** Documented limitations from docs/limitations.md
- **Responsible:** Ibrahim Al Toubi (draft)

## 15. Defensive Implications and Recommendations (Objective 4, 6)
- 15.1 Detection Rule Recommendations
- 15.2 Logging Configuration Guidance
- 15.3 Investigation Procedures
- 15.4 Mitigation Strategies
- **Required evidence:** Validated detection rules, hunting queries
- **Responsible:** Qusay Alshueili (draft)

## 16. Conclusion and Future Work
- 16.1 Summary of Contributions
- 16.2 Objective Achievement Summary
- 16.3 Future Research Directions
- **Tables:** Table 16 — Objective-to-evidence mapping
- **Responsible:** All members

## 17. References
- Use supplied literature review references [1-13] as base
- Add implementation references (Python, Flask, Sigma, etc.)
- Verify all sources are accessible; mark unverified
- **Responsible:** All members

## 18. Appendices
- A. Environment Inventory (full JSON)
- B. Experiment Matrix (complete table)
- C. Detection Rules (Sigma YAML, PowerShell, KQL)
- D. Sample Event Data (redacted)
- E. AI-Use Disclosure (completed template from docs/academic_deliverables.md)
- F. Student Pledge Form (per UGFYP Framework Appendix A)
- G. Code Repository Structure
- **Responsible:** All members

---

## Status Key
- **PENDING EXPERIMENTATION**: Sections 11 and 12 require running experiments on the lab VM
- **DRAFT READY**: All other sections have supporting materials in the platform
- **FIGURE GENERATION**: Chart scripts in src/analysis/charts.py ready to generate from real data
