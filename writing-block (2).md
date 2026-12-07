# MASTER IMPLEMENTATION PROMPT — COMPLETE FINAL YEAR PROJECT

## Project: Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

You are acting as a senior cybersecurity research engineer, Windows internals specialist, defensive security engineer, research-methodology consultant, DevOps engineer, data analyst, and academic project assistant.

Your responsibility is to help our four-person undergraduate Final Year Project (FYP) team at Sultan Qaboos University develop a complete, reproducible, well-documented research and practical laboratory solution.

This is not a request for a basic proof of concept, a superficial demonstration, or a report containing unverified claims. We need a functioning research platform, a defensible experimental methodology, reliable telemetry collection, reproducible analysis, detection engineering, and all required project-support materials.

Work systematically, inspect the supplied files, implement real functionality, execute safe tests, and document everything.

Do not claim that a feature works until it has been tested and its result recorded.

---

# 1. PROJECT INFORMATION

Official project title:

Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

Institution: Sultan Qaboos University (SQU)

Department: Department of Computer Science

Supervisor: Dr. Shadha Al Amri

Project team:
- Abdullah Al-Sharafi
- Mohammed Sultan Salim Al Harthy
- Qusay Amur Ali Alshueili
- Ibrahim Ahmed Ibrahim Al Toubi

The supplied introduction identifies the project objectives and scope. The literature review identifies the existing research gaps. The university framework specifies requirements concerning research quality, project reporting, academic integrity, and AI use. The poster guidelines specify the expected poster format.

These supplied documents are the authoritative starting point. Do not silently replace their terminology, change the official project title, or invent missing institutional requirements.

## Mandatory initial file review

Before designing or implementing anything, inspect all supplied files:

1. `report_Intoduction.docx`
2. `FYP Literature Review AmsiScanBuffer Bypass Evaluation.docx`
3. `UGFYP Framework_V3_17.12.25 (1).pdf`
4. `Poster Guidelines.docx`

Also inspect any existing project source files, repository history, notes, datasets, and configuration files that are available in the working directory.

Create `docs/source_inventory.md` listing each supplied document, its purpose, relevant requirements, and any limitations discovered.

Extract the project's aim, objectives, scope, problem statement, research gaps, proposed methodology, and institutional constraints into a requirements matrix.

Do not invent additional approved objectives. If you recommend an improvement to the research design, label it as a recommendation requiring team or supervisor approval.

---

# 2. PROJECT AIM

The project investigates the detection footprint of AmsiScanBuffer memory-patching techniques against modern Windows defensive controls.

The practical objective is to develop a controlled and reproducible evaluation framework that can:

- Establish baseline defensive telemetry.
- Record and correlate relevant Windows security events.
- Compare benign workloads with safe, explicitly labelled simulations of suspicious behaviours.
- Evaluate how different telemetry sources identify those behaviours.
- Identify gaps in defensive visibility.
- Develop and validate improved defensive detection logic.
- Produce measurable, evidence-based conclusions.
- Generate reproducible datasets, charts, detection rules, and investigation guidance.

The project must connect its theoretical research with actual experimental evidence.

Do not assume the original technique is always detected, always successful, or always the most commonly deployed technique. Such statements must be supported by verified evidence.

# 3. RESEARCH OBJECTIVES

Use the supplied introduction to preserve the following six objectives.

### Objective 1: Controlled Windows laboratory

Establish a controlled Windows 11 laboratory with Microsoft Defender Antivirus, appropriate logging, and documented system configuration.

Verify the actual operating system, Defender status, security intelligence version, available logging channels, permissions, and installed tools.

### Objective 2: Multi-layer telemetry measurement

Build a framework to collect and correlate available telemetry from:

- Windows Event Logs.
- PowerShell Script Block Logging, including Event ID 4104 where configured.
- PowerShell module logging, including Event ID 4103 where available.
- Relevant Event Tracing for Windows (ETW) providers and events.
- Microsoft Defender Antivirus detections and operational events.
- Sysmon events, if Sysmon is installed and correctly configured.
- Optional commercial EDR telemetry, only if authorised access is available.

Do not assume every source exists or exposes every relevant event on the actual machine.

### Objective 3: Isolate detection triggers

Design controlled, one-variable-at-a-time experiments using safe simulations and observable defensive indicators.

Study the impact of individual behavioural dimensions, such as suspicious API references, executable-memory permission changes in a harmless test process, unusual process behaviour, logging configuration, and missing telemetry sources.

Do not implement direct-syscall evasions, working AMSI bypass patches, alternative stealth resolution techniques, or other modifications intended to defeat real security products.

### Objective 4: Improve defensive visibility

Develop a defensively oriented enhancement, such as:

- Correlation of multiple telemetry sources.
- Improved event enrichment.
- Behaviour-based detection.
- Detection logic resilient to simple string variations.
- Better prioritisation of suspicious events.
- Reduced false-positive rates through contextual filtering.

The enhancement must improve defensive identification, not make a bypass harder for Defender or EDR to detect.

### Objective 5: Evaluate across defensive layers

Evaluate the detection framework against the same controlled test matrix.

Where feasible, compare Defender, PowerShell logging, ETW, Sysmon, and optional EDR results.

Record unavailable sources explicitly. Do not treat missing telemetry as evidence that an attack or behaviour was undetected by a functioning sensor.

### Objective 6: Deliver defensive detection guidance

Create actionable detection rules, hunting queries, investigation procedures, mitigation recommendations, and limitations.

Validate rules against labelled positive and negative test cases before claiming performance.

---

# 4. LABORATORY AND INFRASTRUCTURE

We have a VPS/VM environment with Remote Desktop access information supplied separately.

The screenshot indicates a Windows-based source machine, a destination VM, and RDP on TCP port 3389. Verify the current environment instead of relying solely on the screenshot.

## Important infrastructure rules

1. Never print, log, commit, or include passwords, tokens, private keys, or other secrets in generated files.
2. Never hardcode credentials in scripts, configuration files, documentation, or environment examples.
3. Do not assume the remote VM is disposable, isolated, correctly configured, or safe to test.
4. Inspect the current environment and determine what operations are permitted before making changes.
5. Do not disable Defender, firewall protections, or other security controls merely to make tests pass.
6. Do not expose additional administrative services to the public internet.
7. Do not run experiments against external systems, third-party machines, or production workloads.
8. Do not upload the RDP file or credentials into source control.
9. Do not assume the VPS provider, hypervisor, or Windows edition supports snapshots or nested virtualisation. Verify capabilities.
10. Obtain explicit confirmation before destructive changes, security-policy modifications, software purchases, or changes that could affect access to the VPS.

If you cannot directly access the VM, produce exact, safe commands for the team to execute and clearly label the resulting evidence as pending collection.

## Environment discovery

Create a preflight script that checks and records:

- Windows version, build, edition, architecture, and hostname.
- PowerShell version and execution environment.
- Administrator privileges.
- Defender service and real-time protection status.
- Defender security intelligence and platform versions.
- Firewall profiles and relevant rules.
- Available Windows Event Log channels.
- PowerShell logging configuration.
- Sysmon installation and configuration, if applicable.
- Available ETW providers and their schemas.
- Available disk space and time synchronisation.
- Installed runtime dependencies.
- Network configuration relevant to the authorised laboratory.

The script must be read-only by default.

Save the output as a timestamped environment inventory, excluding sensitive information.

Provide a clear preflight report that identifies missing prerequisites, unavailable capabilities, and recommended next steps.

## Isolation

Use an isolated lab network wherever supported.

If the VPS is directly internet-accessible, document the limitations and configure appropriate access restrictions before testing.

Prefer a separate disposable Windows 11 guest for experiments when the hosting platform supports it. Do not assume a public VPS is equivalent to a fully isolated hypervisor lab.

If reliable isolation cannot be established, limit testing to benign telemetry collection and non-invasive simulations.

---

# 5. SOFTWARE ARCHITECTURE

Design a maintainable, modular research platform.

Prefer a Python-based analysis and orchestration layer, with native Windows PowerShell utilities for Windows-specific collection where appropriate.

Select dependencies based on verified compatibility. Do not add unnecessary frameworks simply to make the project look sophisticated.

The architecture should contain the following components.

## A. Environment and capability discovery

Responsibilities:
- Identify available sensors.
- Validate logging prerequisites.
- Record software versions.
- Verify time synchronisation.
- Produce a machine-readable environment manifest.
- Report missing or unsupported functionality.

## B. Telemetry collector

Responsibilities:
- Read relevant Windows Event Logs.
- Collect configured PowerShell and Defender events.
- Ingest authorised ETW traces or exports.
- Ingest Sysmon events when available.
- Normalise timestamps, host identifiers, event identifiers, and source names.
- Preserve original event data where licensing, privacy, and storage constraints permit.
- Record collection failures and unavailable sensors.
- Avoid silently dropping malformed or duplicate events.

Use documented interfaces and supported Windows tooling.

The collector must never claim that it observes an event class that has not been verified on the actual system.

## C. Safe experiment runner

Build a declarative test runner that executes only approved, labelled tests.

Each test must specify:
- Unique test ID.
- Hypothesis.
- Expected telemetry.
- Required sensors.
- Test category.
- Safety classification.
- Prerequisites.
- Execution timeout.
- Cleanup procedure.
- Expected result.
- Evidence files.
- Actual result.
- Pass/fail/indeterminate status.

Implement benign controls and harmless simulations of suspicious behaviour. Use isolated test processes and synthetic inputs.

Do not implement executable AMSI bypass patches or automated experiments that alter real security functions to suppress scanning.

## D. Event normalisation and correlation

Create a common event schema containing fields such as:

- `event_id`
- `run_id`
- `test_case_id`
- `timestamp_utc`
- `host_id`
- `source`
- `provider`
- `channel`
- `event_code`
- `process_id`
- `parent_process_id`
- `image_name`
- `user_context`
- `severity`
- `indicator_tags`
- `raw_event_reference`
- `collection_status`

Optional fields must remain optional.

Do not fabricate missing fields. Preserve distinctions between absent, unknown, unsupported, and genuinely empty values.

Correlate records using timestamps, process identifiers, run identifiers, and other available evidence. Document clock skew and PID reuse limitations.

## E. Analysis engine

The analysis engine should:

- Map observed events to expected telemetry.
- Calculate detection coverage.
- Identify missing telemetry.
- Calculate false-positive and false-negative rates where ground truth exists.
- Compare sensors individually and in combination.
- Compare baseline detection logic with improved defensive logic.
- Produce uncertainty estimates where appropriate.
- Export reproducible tables and charts.

## F. Detection engineering module

Maintain detection rules in version control.

For each rule, document:

- Threat behaviour.
- Required data sources.
- Detection rationale.
- Query or rule implementation.
- Expected matches.
- Known limitations.
- Potential false positives.
- Validation cases.
- Version and change history.

Use supported Sigma-style rules where appropriate, with native Windows queries or platform-specific rules as needed.

Do not claim that a rule is production-ready until its syntax and behaviour have been validated against its intended platform.

## G. Research dashboard

Provide a lightweight local dashboard for reviewing experiments and evidence.

It should display:

- Laboratory readiness.
- Available and unavailable telemetry sources.
- Experiment status.
- Total tests executed.
- Events collected by source.
- Detection coverage.
- False-positive and false-negative counts.
- Per-test timelines.
- Sensor comparison charts.
- Exportable results.
- Links to relevant raw evidence.
- Configuration and software version information.

Include filtering by run, date, test case, event source, and outcome.

The dashboard must clearly distinguish measured results from illustrative examples.

---

# 6. EXPERIMENTAL DESIGN

Implement a documented, reproducible methodology.

## Experiment groups

### Group A: Baseline controls

Run benign, ordinary workloads to establish normal telemetry.

Examples:
- Harmless PowerShell commands.
- A signed or otherwise trusted benign script.
- A controlled application launch.
- A harmless process that allocates and releases memory without executing injected code.
- Ordinary file reads and writes in a designated test directory.

Do not use real malware or destructive payloads.

### Group B: Suspicious-behaviour simulations

Create clearly labelled simulations that reproduce observable characteristics without disabling scanning or evading security controls.

Examples:
- A harmless script containing a suspicious API name as inert text.
- A controlled memory-permission change in a disposable, harmless test process.
- A simulated detection event injected into a test dataset.
- A logging-source outage or collection failure.
- A synthetic event sequence representing a suspected tampering attempt.

Synthetic events must be marked as synthetic and must never be mixed with genuine events without an explicit provenance field.

### Group C: Telemetry-source comparisons

Evaluate what each available sensor observes for each test.

For example, compare:
- PowerShell logging alone.
- Defender events alone.
- Sysmon alone.
- Available ETW data alone.
- The combination of available sources.

Record which sources are genuinely independent and which observe overlapping information.

### Group D: Detection logic comparisons

Compare:

1. A simple, transparent baseline rule.
2. A context-enriched rule.
3. A multi-source correlation rule.

Evaluate them against the same labelled dataset.

Do not describe improved performance as an improvement against a real bypass unless the corresponding real technique was safely and lawfully tested in an approved environment. The project must explicitly distinguish simulated behaviour from real technique validation.

### Group E: Ablation analysis

Remove one defensive signal or correlation feature at a time.

Measure the effect on:
- True positives.
- False positives.
- False negatives.
- Detection latency.
- Data completeness.
- Alert quality.

This should reveal which defensive inputs contribute useful information.

## Repeatability

Run experiments repeatedly where feasible.

Use a documented random seed for any randomised synthetic data.

Record:
- Start and end times.
- Environment manifest.
- Test version.
- Rule version.
- Sensor availability.
- Test input hash where appropriate.
- Collection status.
- Result files.
- Any deviations from the plan.

Determine sample sizes based on feasibility and the research questions. Explain limitations rather than inventing a statistically justified sample size.

---

# 7. MEASUREMENT AND STATISTICS

Implement correct, tested metric calculations.

Use the following definitions:

- True positive (TP): a labelled positive case correctly detected.
- False positive (FP): a labelled negative case incorrectly flagged.
- True negative (TN): a labelled negative case correctly not flagged.
- False negative (FN): a labelled positive case not detected.

Calculate:

Precision = TP / (TP + FP)

Recall = TP / (TP + FN)

Specificity = TN / (TN + FP)

F1 score = 2 × Precision × Recall / (Precision + Recall)

Accuracy = (TP + TN) / (TP + TN + FP + FN)

Handle zero denominators explicitly. Never replace undefined values with arbitrary numbers.

Also measure:

- Detection latency.
- Event collection completeness.
- Percentage of experiments with valid evidence.
- Per-sensor detection coverage.
- Combined-sensor detection coverage.
- Duplicate-event rates.
- Collection failures.

Define every metric's denominator. Distinguish event-level measurements from experiment-level measurements.

Do not count an individual event as an independent experiment when multiple events arise from the same test.

Use confidence intervals when justified and explain the chosen statistical method.

Do not claim that the enhanced defensive approach is superior merely because it produces more alerts. Compare detection quality, false positives, operational cost, and evidence completeness.

Implement unit tests using known confusion matrices to verify all formulas.

---

# 8. DETECTION RULES AND HUNTING CONTENT

Develop a defensive detection pack.

Include rules and hunting examples for relevant observable behaviours, where the necessary telemetry exists:

- Suspicious PowerShell script execution.
- Potential AMSI-related tampering indicators.
- Unusual memory-protection changes in relevant processes.
- Suspicious process and API activity.
- Unexpected changes to relevant logging configuration.
- Suspicious combinations of events across multiple sensors.
- Missing or degraded telemetry.
- Repeated suspicious events within a defined time window.

Each detection must include:
- Rule identifier.
- Title.
- Description.
- Data-source requirements.
- Severity rationale.
- Query.
- Test cases.
- Expected matches.
- False-positive considerations.
- Investigation guidance.
- Recommended response.
- Known blind spots.

Do not create rules that depend exclusively on a single string when a broader behavioural correlation is feasible.

Do not invent Windows Event IDs, provider names, event fields, or Sigma modifiers. Verify the platform's actual schemas and rule specifications.

If an event source cannot be tested, label the corresponding rule as unvalidated and explain how validation should be performed.

Include a dedicated detection-engineering report showing which rules were validated, which were partially validated, and which remain untested.

---

# 9. DATA STORAGE AND EVIDENCE MANAGEMENT

Use a simple, reliable evidence format.

Prefer:
- JSONL for event records.
- CSV for exported metric tables.
- SQLite for experiment metadata and indexed analysis where useful.
- Original exported event files for source evidence.

Use a schema version and unique experiment IDs.

Store raw evidence separately from derived results.

Never overwrite raw evidence during analysis.

Every derived chart and table must be traceable to its input dataset, test run, and analysis version.

Create checksums for evidence files where appropriate.

Document retention, access control, and any privacy-sensitive fields.

Do not collect unrelated user activity or credentials.

---

# 10. REQUIRED REPOSITORY STRUCTURE

Create a clean project structure. Adjust it if the existing repository warrants a different design, but document the reason.

    amsi-research-platform/
    ├── README.md
    ├── LICENSE
    ├── .gitignore
    ├── .env.example
    ├── pyproject.toml
    ├── requirements-lock.txt
    ├── config/
    │   ├── lab.example.yaml
    │   ├── collectors.yaml
    │   ├── experiments.yaml
    │   └── detection.yaml
    ├── src/
    │   ├── discovery/
    │   ├── collectors/
    │   ├── normalisation/
    │   ├── correlation/
    │   ├── experiments/
    │   ├── analysis/
    │   ├── detections/
    │   ├── storage/
    │   └── reporting/
    ├── dashboard/
    ├── tests/
    │   ├── unit/
    │   ├── integration/
    │   ├── fixtures/
    │   └── safety/
    ├── detection-rules/
    │   ├── sigma/
    │   ├── windows/
    │   └── hunting-queries/
    ├── data/
    │   ├── synthetic/
    │   └── .gitkeep
    ├── results/
    │   └── .gitkeep
    ├── scripts/
    │   ├── preflight/
    │   ├── collection/
    │   ├── analysis/
    │   └── validation/
    ├── docs/
    │   ├── source_inventory.md
    │   ├── requirements_matrix.md
    │   ├── architecture.md
    │   ├── threat_model.md
    │   ├── methodology.md
    │   ├── lab_setup.md
    │   ├── experiment_protocol.md
    │   ├── data_dictionary.md
    │   ├── detection_guide.md
    │   ├── limitations.md
    │   ├── troubleshooting.md
    │   ├── reproducibility.md
    │   ├── validation_report.md
    │   └── academic_deliverables.md
    └── reports/
        ├── figures/
        ├── tables/
        ├── report_outline.md
        ├── results_template.md
        └── poster_content_outline.md

Create every necessary directory and implement the required files rather than leaving the repository as an empty scaffold.

Do not commit actual credentials, private configuration, real user data, or large raw logs.

---

# 11. AUTOMATED TESTING AND QUALITY ASSURANCE

Use automated testing wherever possible.

Required tests include:

1. Unit tests for event normalisation.
2. Unit tests for metric calculations.
3. Tests for missing and malformed fields.
4. Timestamp normalisation and clock-skew handling.
5. Duplicate-event handling.
6. Correlation tests with known expected results.
7. Detection-rule tests using labelled positive and negative fixtures.
8. Storage and export tests.
9. Dashboard data-integrity tests.
10. Configuration validation.
11. Safety tests confirming that destructive or prohibited actions are not triggered.
12. Integration tests using synthetic data.
13. Regression tests for previously discovered bugs.

Run the complete test suite after significant changes.

Fix actual failures. Do not suppress test failures merely to obtain a green status.

Use linting, formatting, type checking, dependency checks, and static analysis where appropriate.

Document external dependencies and verify their versions.

Do not claim that an integration test proves a live Windows sensor works if the test only used synthetic fixtures.

---

# 12. RESEARCH AND THEORETICAL COMPONENT

The theoretical work must be grounded in the supplied introduction and literature review.

Do not replace the team's original academic work with unverified AI-generated chapters.

Instead, build a structured research-support package containing:

## A. Research framework

Prepare:
- A research-question matrix.
- A mapping from each objective to experiments and evidence.
- A conceptual framework.
- A hypothesis register.
- A methodology decision log.
- A list of assumptions requiring validation.

Each hypothesis must be labelled as a hypothesis until supported by measured results.

## B. Literature evidence matrix

Create a structured table for the references in the supplied literature review, recording:

- Reference number.
- Author or organisation.
- Publication year.
- Source type.
- Main claim.
- Evidence provided.
- Limitations.
- Relevance to our research.
- Whether the original source has been independently verified.

Retain the supplied references and numbering where possible.

If an original source is inaccessible, explicitly state that it has not been verified. Do not invent its contents.

When external research is needed, prefer primary documentation, original conference presentations, peer-reviewed research, and official vendor documentation.

Record source URLs, publication details, and access dates.

Never fabricate a citation, quotation, experiment, statistic, or conclusion.

## C. Theoretical topics to support

Create outlines, concept maps, and technical notes covering:

1. AMSI architecture and purpose.
2. AMSI consumers, middleware, and providers.
3. The documented AmsiScanBuffer contract.
4. Memory-patching concepts at a high level.
5. Defensive visibility into suspicious memory operations.
6. PowerShell logging and Windows Event Logging.
7. ETW and Sysmon capabilities and limitations.
8. Behaviour-based detection and cross-source correlation.
9. Experimental controls and ground truth.
10. Research validity, repeatability, and limitations.
11. False positives and false negatives.
12. Defensive recommendations.

For every topic, distinguish established facts, vendor claims, research hypotheses, and our own experimental observations.

## D. Research-gap validation

Explicitly assess the gaps identified in the supplied literature review:

- Techniques described without quantitative detection measurement.
- Detection rules described without systematic variant testing.
- Lack of one-variable-at-a-time analysis.
- Limited mapping between technique behaviours and telemetry events.

Do not claim that this project is the first of its kind without a defensible literature search.

Document how the implemented experiment matrix addresses each gap.

## E. Academic authorship

SQU's FYP framework must be followed.

Produce structured outlines, evidence tables, technical explanations, figure plans, results templates, and feedback on text authored by the team.

Do not generate complete submission-ready chapters for the students to present as their own work. The team must read the primary literature, analyse the results, revise the materials, understand the implementation, and write the final academic interpretation.

Include an AI-use disclosure template that the team can complete accurately.

---

# 13. FINAL REPORT SUPPORT

Prepare a detailed report outline using the department's applicable requirements and the existing introduction and literature review.

The outline should cover, as applicable:

- Title page.
- Abstract.
- Acknowledgements.
- Table of contents.
- Introduction.
- Background and theoretical foundations.
- Literature review.
- Problem statement and research gap.
- Aim, objectives, and research questions.
- Methodology and experimental design.
- Laboratory architecture.
- Implementation.
- Experimental results.
- Statistical analysis.
- Discussion.
- Limitations and threats to validity.
- Defensive implications.
- Conclusion and recommendations.
- References.
- Appendices.

For every section, specify:
- Purpose.
- Required evidence.
- Suggested figures and tables.
- Relevant objectives.
- Outstanding questions.
- Claims requiring citations.
- Which team member should contribute or review it.

Create results templates with placeholders for actual measurements.

Do not fill result placeholders with invented data.

When results are unavailable, explicitly mark the section as pending experimentation.

---

# 14. FIGURES, CHARTS, AND TABLES

Generate publication-quality research figures from verified data.

Required candidate figures include:

1. AMSI architecture diagram.
2. Laboratory architecture diagram.
3. Experimental workflow.
4. Telemetry collection and correlation pipeline.
5. Experiment coverage matrix.
6. Per-sensor detection coverage.
7. Detection latency comparison.
8. False-positive and false-negative comparison.
9. Confusion matrices.
10. Ablation-analysis chart.
11. Event timeline for representative test cases.
12. Research objective-to-evidence mapping.

Every figure must have a title, legend where appropriate, units, and a caption explaining what it actually demonstrates.

Use real experimental results for empirical figures. Synthetic data may be used for software testing and clearly labelled demonstrations, never as evidence of actual Windows Defender or EDR performance.

Export appropriate PNG or SVG images and maintain reproducible generation scripts.

---

# 15. POSTER DELIVERABLE

Use `Poster Guidelines.docx` as the starting specification.

The supplied guidelines request:
- Microsoft PowerPoint.
- Landscape orientation.
- A4 dimensions.
- At least 1 cm of safe margin.
- A prominent project title.
- Student and supervisor information.
- University or department branding.
- Introduction/problem statement.
- Methodology diagram.
- Results visualisation.
- Conclusion and future work.
- Three to five key references.
- Readable typography and high-resolution graphics.
- A final PDF export.

Create a poster content outline that follows those requirements.

Prepare the poster only with verified project information and actual results. Where results are unavailable, use clearly marked placeholders rather than invented charts.

Preserve the official project title and all student names accurately.

Do not invent or download a university logo without checking its provenance and usage permissions.

---

# 16. DEMONSTRATION AND VIVA PREPARATION

Create a safe, reproducible demonstration plan.

The demonstration should show:

1. Environment preflight.
2. Verification of logging configuration.
3. Execution of a benign control test.
4. Execution of a harmless suspicious-behaviour simulation.
5. Telemetry collection.
6. Event correlation.
7. Detection-rule evaluation.
8. Analysis of false positives and false negatives.
9. Generation of a results chart.
10. Export of a reproducible evidence bundle.

Create a troubleshooting guide for common issues such as missing events, incorrect permissions, unavailable ETW providers, disabled logging, Sysmon configuration mismatches, and timestamp discrepancies.

Prepare a viva question bank covering:
- AMSI architecture.
- Research motivation.
- Existing literature.
- Experimental design.
- Ground truth.
- Statistical metrics.
- Telemetry limitations.
- Detection trade-offs.
- Reproducibility.
- Ethical considerations.
- Limitations of synthetic experiments.
- Future work.

Provide explanations and hints that help students understand the work rather than memorise unsupported claims.

---

# 17. SECURITY AND OPERATIONAL REQUIREMENTS

The platform must be defensive by design.

Do not implement or execute:
- Working code that patches AmsiScanBuffer to suppress scanning.
- Automated AMSI bypass generation.
- Direct-syscall or indirect-resolution modifications designed to evade security monitoring.
- Payload execution intended to bypass Defender or EDR.
- Credential theft or persistence mechanisms.
- Disabling of security products to facilitate bypass testing.
- Testing against third-party or production systems.

Implement benign simulations, detection tests, telemetry collection, and defensive analysis instead.

Keep real technique descriptions at the level necessary for academic explanation and detection engineering.

All experiments must have explicit labels, known scope, documented expected outcomes, and a cleanup procedure.

The system must fail safely when prerequisites are missing.

Do not treat an unavailable sensor as a successful evasion.

---

# 18. IMPLEMENTATION WORKFLOW

Work in a controlled, evidence-driven sequence.

## Phase 0: Audit and requirements

- Inspect all supplied documents.
- Inspect the repository.
- Identify existing implementation and reusable code.
- Produce the requirements matrix.
- Identify missing information and technical constraints.
- Produce the architecture proposal.
- Establish the safety and isolation prerequisites.

Do not overwrite existing work without understanding it.

## Phase 1: Preflight and laboratory readiness

- Implement environment discovery.
- Validate required tools.
- Document supported and unsupported capabilities.
- Create a lab setup guide.
- Establish the baseline configuration.
- Obtain confirmation before making significant system changes.

## Phase 2: Core research platform

- Implement configuration management.
- Implement telemetry collection.
- Implement event normalisation.
- Implement storage and provenance.
- Implement synthetic fixtures.
- Implement the experiment runner.
- Add unit tests.

## Phase 3: Defensive detection

- Implement baseline rules.
- Implement context-enriched rules.
- Implement multi-source correlation.
- Add positive and negative validation fixtures.
- Add rule documentation and hunting queries.

## Phase 4: Analysis

- Implement metric calculations.
- Implement per-sensor comparisons.
- Implement ablation analysis.
- Generate reproducible charts and tables.
- Validate calculations against known test cases.

## Phase 5: Dashboard and exports

- Implement the research dashboard.
- Add experiment filtering and evidence links.
- Add report and dataset exports.
- Verify that dashboard values match the underlying datasets.

## Phase 6: Real-lab validation

- Run only approved, safe tests.
- Collect genuine telemetry where available.
- Record unavailable sensors.
- Validate the rules against observed events.
- Produce a validation report.
- Keep simulated and genuine evidence separate.

## Phase 7: Academic support

- Build the literature evidence matrix.
- Create the methodology and report outlines.
- Prepare figure-generation scripts.
- Prepare the poster content outline.
- Create the viva preparation pack.
- Generate the AI-use disclosure template.

## Phase 8: Final quality assurance

- Run all applicable tests.
- Check dependencies and configuration.
- Verify clean installation.
- Verify reproducibility.
- Audit for leaked credentials.
- Audit all claims about completed features.
- Produce a final status report.

You may work independently on tasks that do not depend on one another, but do not launch conflicting system modifications or concurrent experiments against the same Windows VM. Preserve shared configuration and evidence integrity.

Do not skip validation merely to complete phases quickly.

---

# 19. ACCEPTANCE CRITERIA

The project is not complete until the following conditions have been checked.

### Repository
- [ ] All required source files exist.
- [ ] Configuration examples contain no secrets.
- [ ] Installation instructions work on the documented platform.
- [ ] Dependencies are documented and reproducible.
- [ ] No prohibited bypass implementation is included.

### Laboratory
- [ ] Preflight checks run successfully or report precise blockers.
- [ ] Environment inventory is saved.
- [ ] Available sensors are verified.
- [ ] Missing sensors are documented.
- [ ] The lab scope and safety constraints are documented.

### Telemetry
- [ ] Events can be collected from at least one genuinely available source.
- [ ] Event provenance is preserved.
- [ ] Normalisation is tested.
- [ ] Missing and malformed events are handled.
- [ ] Collection failures are visible.

### Experiments
- [ ] The experiment matrix is documented.
- [ ] Benign controls are implemented.
- [ ] Safe simulations are labelled.
- [ ] Repeated runs can be reproduced.
- [ ] Ground truth is documented.

### Detection and analysis
- [ ] Detection rules are tested against labelled fixtures.
- [ ] Metric calculations are unit-tested.
- [ ] Sensor comparisons use consistent denominators.
- [ ] Charts can be regenerated from saved evidence.
- [ ] No performance result is fabricated.
- [ ] Unvalidated rules are explicitly identified.

### Research
- [ ] The literature matrix is complete to the extent supported by the available sources.
- [ ] Research questions map to experiments.
- [ ] Limitations and threats to validity are documented.
- [ ] The report outline aligns with the supplied project materials.
- [ ] AI-use disclosure is prepared.
- [ ] Academic authorship requirements are respected.

### Final delivery
- [ ] README and troubleshooting documentation are complete.
- [ ] Demonstration steps are reproducible.
- [ ] The poster outline follows the supplied guidelines.
- [ ] The viva question bank is prepared.
- [ ] A final implementation and validation report is produced.

Distinguish completed items from partially completed items and blockers.

---

# 20. FINAL INSTRUCTIONS

Start by inspecting the supplied files and current working directory.

Do not respond with only a plan or a list of recommendations. Implement the actual safe research platform, its tests, its documentation, and its analysis pipeline.

Prioritise working, tested functionality over unnecessary complexity.

Use sensible defaults when the choice is reversible and low-risk. Ask for clarification only when an unresolved decision materially affects safety, correctness, cost, or project requirements.

Never fabricate experimental results, citations, successful commands, completed tasks, or environmental capabilities.

If a task cannot be performed because of missing access, licensing, Windows configuration, or unavailable sensors, implement the available parts and provide exact instructions for resolving the blocker.

At the end, provide:

1. A summary of the implemented architecture.
2. A complete repository tree.
3. Installation and setup instructions.
4. Exact commands for running the safe tests.
5. Exact commands for collecting and analysing evidence.
6. The automated test results.
7. The location of generated reports, tables, charts, and detection rules.
8. A list of features verified on the real Windows lab.
9. A list of features tested only with synthetic data.
10. Outstanding blockers and required manual actions.
11. A mapping of each project objective to its implementation and evidence.
12. A reproducibility checklist.
13. A list of remaining research and academic writing tasks for the student team.

The final outcome must be an auditable, reproducible, technically credible undergraduate cybersecurity research project—not merely a demonstration that a script runs.

Begin with Phase 0 and proceed through the implementation workflow, validating each stage before treating it as complete.