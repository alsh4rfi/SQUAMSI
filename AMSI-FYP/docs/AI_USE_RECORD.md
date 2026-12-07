# AI Use Record

A factual record of what an AI assistant produced in this repository, to support the **AI Use Statement** the UGFYP Framework V3 requires (Appendix B §3). It is not the statement itself: the statement must be written by the students, who are responsible for its accuracy.

## What the framework requires

- Disclose **which tools** were used, **for what purpose**, and **how the accuracy of outputs was verified**. Undisclosed use is treated as misconduct.
- "All AI-assisted content must be reviewed, verified, and understood by the student before inclusion in the FYP."
- Not permitted: generating full sections of the FYP without substantial revision and verification; having AI interpret results ("You must conduct and justify all interpretations yourself"); "copy-pasting AI-generated code that you cannot explain"; presenting AI-generated work as the student's own original contribution.

## Session of 2026-11-23

**Tool:** Claude Code (Anthropic), model Claude Mythos 5.2, working in this repository at the request of a team member.

### Produced by the assistant

| Item | Extent |
|---|---|
| `arp/` — all 15 modules | Written in full |
| `dashboard/app.py`, `api.py`, `templates/shell.html`, `static/css/app.css`, `static/js/**` | Written in full |
| `scripts/lab/lab_run_v2.ps1` | Written in full; **not run on the lab VM** |
| `detection-rules/sigma/squ_amsi_*.yml` | Rules 001–004 revised from the team's v1 files; 005–009 new |
| `tests/platform/**`, `tests/fixtures/labelled_rule_events.json` | Written in full |
| `docs/` — the audit, architecture, methodology, variant design, provenance, statistical validation, validation report, traceability, limitations, changelog, this record | Written in full |
| Experiment catalogue text (hypotheses, descriptions, design notes, expected telemetry) | Written from reading `full_lab_run.ps1`, after data collection |
| Analysis design decisions: unit of analysis, five-state outcomes, exclusion rules, choice of tests and intervals, profile definitions and hypothesis criteria | Proposed and implemented by the assistant |

### Not produced or altered by the assistant in this session

Raw lab telemetry; `full_lab_run.ps1`; `reports/` (thesis draft, poster, earlier figures); `src/`; `scripts/analysis/`. The lab experiments were run by the team on 2026-10-26.

### How outputs were verified in the session

- 449 automated tests, including statistics checked against SciPy and hand calculations, ingestion checked against totals counted from the raw files, and 26 browser tests.
- Every evidence package re-scored from its own contents and compared with its stored outcomes.
- Raw data confirmed byte-identical to the original folder.

This is machine verification. **It is not the students' review**, which the framework requires separately.

### Earlier sessions (from `PROJECT_DEVELOPMENT_LOG.md`)

The log records AI assistance on 2026-10-26 and 2026-11-21 for: the original codebase, the lab harness, analysis scripts, figures, the HTML report, `thesis_sections.md` (~4,500 words including Discussion and Conclusion), the poster, the executive summary, and a "6-agent alignment workflow". The team should confirm which tools and versions were used then.

## What the team needs to do

1. **Read and be able to explain the code you present.** At minimum each student should be able to walk through, for their part: how an event becomes a normalised row (`parsing.py`, `ingest.py`); how a rule match becomes an outcome and a classification (`detection.py`, `analysis.py::score`); why missing telemetry is excluded; what a profile transformation does (`variants.py::transform`); and what each statistical test assumes (`stats.py`).
2. **Re-derive at least one headline number by hand** from the raw JSON — for example the Run 3 confusion matrix (TP 1, FP 1, TN 4, FN 3) — and confirm it matches.
3. **Write the interpretation yourselves.** The application leaves it empty on purpose. Decide what the results mean, what they do not show, and say so in your own words.
4. **Rewrite `reports/thesis_sections.md`** from the corrected results. As it stands it is an AI-assisted draft built on figures the audit found invalid; submitting it would breach both the "full sections" and the "interpret results" rules.
5. **Agree the change of scope with Dr. Shadha Al Amri** (Objectives 1, 3, 4, 5).
6. **Write the AI Use Statement** honestly. An accurate statement for this project is not "grammar refinement and debugging": AI wrote most of the software and documentation. If unsure what is acceptable, the framework says to ask your supervisor (Appendix B §4).

## Suggested wording to adapt (the students must verify every clause before using it)

> AI tools (Claude Code, Anthropic; model and dates as listed in Appendix B) were used to audit the project repository, to design and implement the analysis platform (`arp/`, `dashboard/`), the revised detection rules, the automated tests and the technical documentation, and earlier to draft the lab harness and analysis scripts. The lab experiments were executed by the authors. Outputs were verified by an automated test suite (449 tests, including independent checks of every statistical calculation), by reproducing each analysis from its evidence package, and by the authors' own review: [describe what each author read, re-derived and tested]. The interpretation of results, the discussion and the conclusions in this report were written by the authors.
