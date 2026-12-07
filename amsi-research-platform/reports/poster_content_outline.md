# Poster Content Outline

## Format (from Poster Guidelines.docx)
- **Software**: Microsoft PowerPoint
- **Orientation**: Landscape
- **Size**: Standard A4 (29.7 cm x 21.0 cm)
- **Margins**: At least 1 cm safe zone around all edges
- **Final export**: Save as PDF to lock formatting

## Typography (from Poster Guidelines.docx)
- **Main Title**: 36--44 pt, bold
- **Section Headers**: 24--28 pt
- **Body Text**: 12--14 pt (never below 10 pt)
- **Font Choice**: Clean, professional sans-serif fonts (Arial, Calibri, or Helvetica)

## Visual Design (from Poster Guidelines.docx)
- **40-20-40 Rule**: 40% Graphics, 20% White Space, 40% Text
- **Color Palette**: 2--3 primary colors; use SQU official colors for professional look
- **Alignment**: Use PowerPoint's Align and Distribute tools for straight boxes and images
- **Resolution**: All images and charts must be high-quality (300 DPI minimum for print)

## Layout

### Header Bar
- **SQU/Department Logo**: Sultan Qaboos University, College of Science, Department of Computer Science [must include logo; verify SQU logo usage permissions]
- **Project Title** (36--44 pt, bold): Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses
- **Students**: Abdullah Al-Sharafi, Mohammed Sultan Salim Al Harthy, Qusay Amur Ali Alshueili, Ibrahim Ahmed Ibrahim Al Toubi
- **Supervisor**: Dr. Shadha Al Amri

### Section 1: Introduction / Problem Statement (24--28 pt header, 12--14 pt body)
- AMSI is Windows' key defence against fileless script threats
- AmsiScanBuffer memory patching is a widely studied bypass
- Prior work lacks quantitative, multi-layer detection measurement
- Research gap: no systematic evaluation across multiple telemetry sources simultaneously
- **Keep text brief** -- 3-4 bullet points maximum

### Section 2: Methodology (24--28 pt header, 12--14 pt body)
- **Diagram**: Experimental workflow flowchart (simplified, high-resolution) -- AVOID long paragraphs
- Controlled Windows 11 lab environment with 5 telemetry sources
- 23 test cases in 5 experiment groups: baseline, simulation, sensor comparison, detection logic, ablation
- Safe simulations only -- no working bypass code
- Metrics: detection rate, sensor coverage, multi-source correlation, detection latency

### Section 3: Results (24--28 pt header, 12--14 pt body) -- "Hero" section
- **Figure 1**: Detection matrix heatmap (`reports/figures/detection_matrix.png`) -- high resolution, embedded
- **Figure 2**: Ablation bar chart (`reports/figures/ablation_bar.png`) -- high resolution, embedded
- **Key numbers** (prominent, large font):
  - 23 tests executed, 100% pass rate across 3 runs
  - Sysmon: 66.7% of detectable events in isolation (strongest single sensor)
  - Multi-source correlation: 77% detection probability vs. 40% single-sensor max
  - Perfect reproducibility: Cochran's Q = 0 (p = 1.0)
  - 4 Sigma detection rules produced
- String-match detection trivially evaded; behavioral detection essential

### Section 4: Conclusion and Future Work (24--28 pt header, 12--14 pt body)
- Multi-source monitoring is essential -- no single sensor exceeds 40%
- Sysmon is the highest-value single sensor for .NET compilation detection
- Detection rules and hunting queries delivered for community use
- Future: enhanced bypass variant (Phase 2), SIEM rule conversion, EDR comparison
- **Keep brief** -- 3-4 bullet points maximum

### Section 5: Key References (small font, 3--5 citations)
1. Microsoft Corporation. (2024). Antimalware Scan Interface (AMSI) -- Overview.
2. Duggan, D. (2021). Memory Patching AMSI Bypass.
3. Korkos, M. (2022). AMSI Unchained. Black Hat Asia 2022.
4. CrowdStrike. (2025). Patchless AMSI Bypass Attacks.
5. Red Canary. (2024). Better Know a Data Source: AMSI.

## Information Flow
- Top-Left to Bottom-Right reading order
- Header bar spans full width at top
- Content sections arranged in logical columns below
- Charts and figures placed centrally as visual anchors

## Pre-Export Checklist (from Poster Guidelines.docx)
- [ ] Project title is identical to the one in the report
- [ ] SQU/Department logo is included
- [ ] Proofread for typos
- [ ] Information flow goes from Top-Left to Bottom-Right
- [ ] All charts are high-resolution (not pixelated)
- [ ] Title is 36--44 pt
- [ ] Body text is at least 12--14 pt
- [ ] Text density follows 40-20-40 rule (40% graphics, 20% whitespace, 40% text)
- [ ] detection_matrix.png and ablation_bar.png are embedded at high resolution
- [ ] Final PDF export saved
