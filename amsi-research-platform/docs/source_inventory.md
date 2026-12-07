# Source Inventory

## Supplied Documents

| # | Document | Purpose | Key Requirements | Limitations |
|---|----------|---------|------------------|-------------|
| 1 | `FYP Literature Review AmsiScanBuffer Bypass Evaluation.docx` | Literature review covering 13 references across 4 themes: AMSI architecture, AmsiScanBuffer memory patching, alternatives to patching, and defensive detection | Identifies 4 research gaps; provides reference numbering and evidence matrix basis | No peer-reviewed papers among the 13 sources; all are practitioner/vendor sources; one source (Deep Instinct white paper [6]) body text could not be retrieved |
| 2 | `UGFYP Framework_V3_17.12.25 (1).pdf` | SQU institutional framework for undergraduate final year projects (Version 3, December 2025) | 3–8 credit hours; A–F grading; ADRI quality cycle; AI use regulations (Appendix B/C); publication target of 20% FYPs; student pledge form (Appendix A) | Framework is institutional guidance; college-specific FYP manual may add local requirements not captured here |
| 3 | `FYP_Proposal_1 (1).pdf` | FYP proposal for COMP5900 (Fall 2026): project title, team, supervisor, background, objectives | Official project title confirmed; 4 students listed with IDs; 6 objectives defined; supervisor: Dr. Shadha Al Amri | Proposal states patching is "the most commonly deployed" method — literature review notes this claim needs a prevalence source or softer wording |
| 4 | `report_Intoduction.docx` | **NOT FOUND** in the working directory | Listed in the master prompt as a mandatory review document | Must be obtained from the team before the introduction section can be cross-referenced |
| 5 | `Poster Guidelines.docx` | **NOT FOUND** in the working directory | Listed in the master prompt; specifies poster format (PowerPoint, landscape, A4, margins, typography) | Must be obtained from the team before the poster deliverable can be finalised |

## Repository State

- **Working directory**: `C:\Users\...\SQU`
- **Git repository**: Not initialised at time of audit
- **Existing source code**: None found; project is being built from scratch
- **RDP file**: `amsi-lab-vm.rdp` — points to VM at `172.172.193.151:3389`, username `qusay_ad`

## References Extracted from Literature Review

The literature review covers 13 references, grouped into four themes:

### Theme 1: AMSI Architecture (References 1, 2, 3, 12)
- Microsoft official documentation on AMSI overview, scanning mechanism, AmsiScanBuffer API, and Defender integration

### Theme 2: AmsiScanBuffer Memory Patching (References 4, 11)
- Rasta Mouse (Duggan, 2021): canonical memory patching description
- Fluid Attacks (Roldan, 2021): independent debugger-based confirmation

### Theme 3: Alternatives to Patching (References 5, 6, 7, 8)
- Korkos (Black Hat Asia 2022): provider patching taxonomy
- Deep Instinct (2022): white paper (body not retrievable)
- Onofri & Sonawane (Black Hat MEA 2023): VEH patchless bypass
- CrowdStrike (2025): patchless AMSI bypass investigation

### Theme 4: Defensive Detection (References 9, 10, 13)
- Trend Micro (2022): detection techniques overview
- Red Canary (Astle & Graeber, 2022): AMSI data source guide
- Elastic Security (2026): prebuilt Sigma-style detection rule

## Research Gaps Identified

1. **Technique without measurement**: References [4], [5], [11] describe bypasses without recording which telemetry they generate
2. **Detection without variants**: References [9], [10], [13] describe rules without testing against modified forms
3. **No ablation**: No source tests one component at a time and records effect on each telemetry layer
4. **Unquantified prevalence**: No source measures how often patching is used vs. other bypasses
