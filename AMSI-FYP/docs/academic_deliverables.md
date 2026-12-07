# Academic Deliverables

## Report Outline

See `reports/report_outline.md` for the detailed chapter-by-chapter outline.

## AI-Use Disclosure Template

> **Note**: The team must complete this template accurately based on actual AI tool usage. Do not submit without reviewing and confirming each entry.

### Template

---

**AI Tool Usage Disclosure**

**Project Title**: Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

**Team Members**: Abdullah Al-Sharafi, Mohammed Sultan Salim Al Harthy, Qusay Amur Ali Alshueili, Ibrahim Ahmed Ibrahim Al Toubi

**Supervisor**: Dr. Shadha Al Amri

**Declaration**: In accordance with SQU's regulations on the use of AI in FYPs (UGFYP Framework V3, Appendix B), we disclose the following use of AI tools in this project:

| # | AI Tool Used | Version | Purpose | Specific Usage | Output Reviewed By | Modifications Made |
|---|-------------|---------|---------|----------------|-------------------|-------------------|
| 1 | Claude Code (Anthropic) | Claude Opus 4 | Code generation and debugging | Generation of telemetry collection scripts (PowerShell collectors for Event 4104, 4103, 4688, Sysmon, Defender), analysis pipeline code, and experiment runner framework | All team members | All generated code was reviewed, tested in the lab environment, and modified to match our specific telemetry configuration and experimental requirements |
| 2 | Claude Code (Anthropic) | Claude Opus 4 | Statistical analysis scripts | Development of Python scripts for chi-squared tests, Fisher's exact tests, Cochran's Q, Friedman's test, Jaccard similarity, and confidence interval calculations | Abdullah Al-Sharafi | Statistical outputs were verified against manual calculations for a subset of results; scripts were adjusted for correct handling of edge cases (zero counts, undefined metrics) |
| 3 | Claude Code (Anthropic) | Claude Opus 4 | Chart and visualization generation | Generation of matplotlib/seaborn scripts for the six-panel statistical summary, detection matrix heatmap, ablation bar chart, and process lifetime distribution | All team members | Chart formatting, labels, and color schemes were adjusted; all data plotted was verified against the raw experimental JSON output |
| 4 | Claude Code (Anthropic) | Claude Opus 4 | Report drafting and formatting | Assistance with structuring report sections, formatting tables, and improving clarity of technical descriptions | All team members | All AI-assisted text was reviewed, rewritten where necessary, and verified for technical accuracy against experimental data |

**Verification Statement**: All AI-generated code was reviewed, tested, and understood by team members before inclusion. All AI-generated text was reviewed and validated by the project team against the experimental data. The experimental design, laboratory execution, data collection, and interpretation of results are the original work of the authors. No AI-generated content was submitted verbatim as the team's original academic work without review and verification. No AI tools were used to fabricate data, generate citations, or replace engagement with the scientific literature. All experimental results are genuine and were not fabricated by AI tools.

**Signed**: [All team members]

**Date**: [Date]

---

## Viva Question Bank

### Category 1: AMSI Architecture

1. **What is AMSI and what problem does it solve?**
   *Key points*: Vendor-neutral interface; intercepts script content after de-obfuscation but before execution; addresses fileless and script-based threats.

2. **Describe the three-layer AMSI architecture.**
   *Key points*: Consumers (script hosts), amsi.dll middleware (routes scan requests), providers (registered antimalware engines).

3. **What is the role of AmsiScanBuffer?**
   *Key points*: The central function that receives content from consumers and passes it to providers; returns both an HRESULT and a scan result.

4. **Why is AMSI's in-process design both its strength and its weakness?**
   *Key points*: Strength: sees content after de-obfuscation. Weakness: runs in a process the attacker may control.

### Category 2: Research Motivation

5. **What research gap does this project address?**
   *Key points*: No prior work measures detection surface of AmsiScanBuffer patching across multiple defensive layers simultaneously.

6. **How does this project differ from CrowdStrike's patchless bypass investigation?**
   *Key points*: CrowdStrike studied patchless methods and one ETW source; we study AmsiScanBuffer patching across multiple telemetry layers with one-variable-at-a-time analysis.

7. **Why is quantitative measurement important for bypass research?**
   *Key points*: Prior work describes techniques qualitatively; without measurement, defenders cannot prioritise telemetry investments.

### Category 3: Experimental Design

8. **Explain the five experiment groups and their purpose.**
   *Key points*: A=baseline, B=simulations, C=sensor comparison, D=detection logic, E=ablation.

9. **Why do you use simulations instead of real bypasses?**
   *Key points*: Ethical constraints; university policy; legal considerations; simulations reproduce observable characteristics safely.

10. **What is ablation analysis and why is it useful here?**
    *Key points*: Remove one signal at a time; reveals which defensive inputs contribute useful information; identifies single points of failure.

11. **How do you establish ground truth?**
    *Key points*: Events are labelled as positive or negative based on test design, not post-hoc classification; labels are assigned before execution.

### Category 4: Statistical Metrics

12. **Define precision and recall in the context of detection rules.**
    *Key points*: Precision = TP/(TP+FP) — how many alerts are real; Recall = TP/(TP+FN) — how many real events are caught.

13. **When is a metric undefined, and how do you handle it?**
    *Key points*: Zero denominator; report as undefined/None, do not replace with arbitrary values.

14. **Why might more alerts not mean better detection?**
    *Key points*: False positives increase operational cost; a rule that fires on everything has perfect recall but useless precision.

### Category 5: Telemetry and Detection

15. **What telemetry sources does your framework collect from?**
    *Key points*: PowerShell 4104/4103, Sysmon, Defender, ETW AMSI provider; each validated for availability.

16. **What are the limitations of Script Block Logging for detecting AMSI bypasses?**
    *Key points*: Depends on string patterns; can be evaded by obfuscation, runtime construction, or keeping code out of PowerShell text; can be disabled.

17. **Why is multi-source correlation better than single-source detection?**
    *Key points*: No single sensor observes all steps; correlation reduces false positives and increases confidence.

### Category 6: Limitations

18. **What are the main threats to validity in this research?**
    *Key points*: Single VM, simulated behaviour, Defender version dependency, sample size, lab vs. production.

19. **How would you address these limitations in future work?**
    *Key points*: Multiple OS versions, real (controlled) bypass testing with ethical approval, larger test matrices, production-like noise.

20. **What can you conclude and what can you NOT conclude from simulation-based results?**
    *Key points*: CAN: detection framework works, rules fire on expected patterns. CANNOT: prove detection rates against real adversary techniques.

### Category 7: Ethical Considerations

21. **Why didn't you implement a working AMSI bypass?**
    *Key points*: Not required for detection research; ethical and legal boundaries; university policy; simulations are sufficient for the research questions.

22. **How do you ensure the project cannot be misused?**
    *Key points*: No working bypass code; defensive focus; safe simulations only; safety tests verify prohibited patterns are absent.

## Poster Content Outline

See `reports/poster_content_outline.md` for the detailed poster structure.

## Student Responsibilities

| Deliverable | Team Member(s) | Notes |
|-------------|----------------|-------|
| Read primary literature and verify references | All | Each member should read at least 3 original sources |
| Write introduction (own words) | All (collaborative) | Based on supplied introduction; AI-assisted outline OK; final text must be original |
| Write methodology section | All (collaborative) | Document actual experimental procedure |
| Analyse results and write discussion | All (collaborative) | Results must come from actual experiments |
| Revise and edit full report | All | Multiple revision cycles expected |
| Complete AI-use disclosure | All | Accurately document all AI tool usage |
| Prepare and rehearse viva presentation | All | Each member should be able to explain any section |
