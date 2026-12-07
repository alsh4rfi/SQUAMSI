# Known Limitations

Ordered by how much each limits what the project can claim.

## A. Scope

| ID | Limitation | Consequence |
|---|---|---|
| L-01 | ~~No AMSI bypass was executed.~~ **Resolved (2026-11-23).** A live campaign of 39 runs executed real bypasses on the lab VM. Results in `results/live/`. | Superseded by the live campaign data |
| L-02 | **Objectives 1, 3, 4 and 5 of the approved proposal are addressed by substitution**, not as written (see `REQUIREMENTS_TRACEABILITY.md`) | Needs explicit supervisor approval and a scope statement in the final report |
| L-03 | **Rules were written with the dataset in view.** No held-out data | Every rate is in-sample and optimistic. Rule 005's regular expression in particular was shaped by the B02 payload |
| L-04 | **Emulation profiles are not variants of a technique.** They change the detector's inputs | A profile result is not evidence about evasion of any product |

## B. Data

| ID | Limitation | Consequence |
|---|---|---|
| L-05 | **Groups C, D and E have no saved events** (harness v1 collected before they ran) | 13 of 23 experiments cannot be scored; their outcomes are *unverified* |
| L-06 | **Sample size.** Run 3 has 9 evaluable executions at the combined scope: 4 positive, 5 negative | Recall 25 % has a 95 % interval of 1–81 %. No significance test can reach α = 0.05 |
| L-07 | **Three of the four evaluable positives emit no observable** (B01, B05: keywords never reach a logged script block; B04: nothing happens) | The measured recall reflects experiment design more than rule quality. Effectively one positive scenario (B02) and one matched control (A04) carry the findings |
| L-08 | **One host, one session, 25 minutes.** Host configuration changed after Run 1 | Runs are repeated measures; agreement between them shows the harness is deterministic, not that a result generalises |
| L-08b | ~~**Session reuse.** All 39 runs of the 2026-11-23 campaign shared one PowerShell process. `Add-Type` cached the compiled class after the first modified run, so runs 2-30 reused stale AMSI state and skipped compilation (4-12 ms instead of 460 ms). `Get-MpThreatDetection` returned all historical alerts without filtering.~~ **Fixed (2026-12-07).** `Run-AllTests.ps1` now launches each run in a separate `powershell.exe` process, and the harness filters `Get-MpThreatDetection` by `$runStartTime`. | The 2026-11-23 results remain affected. A new campaign must be run with the fixed harness to produce valid per-variant ablation data |
| L-09 | **Defender was never verified.** No output file; errors suppressed | Every Defender outcome is *unverified*. The project cannot say whether Defender would alert |
| L-10 | **ETW was never collected.** Provider registration only | AMSI-ETW and Kernel-Audit outcomes are *missing* throughout |
| L-11 | **Messages truncated at 2,000 characters** by harness v1 | Three events are flagged; an indicator past the cut would be invisible |
| L-12 | **Security 4688 has no command line** (auditing option off on the lab host) | Process rules can use image and parent only |
| L-13 | **Attribution by time window.** Events are assigned to the experiment whose window contains them; two experiments in Run 3 share a start timestamp | Process events are additionally checked for descent from the harness; content events are not |
| L-14 | **Experiment hypotheses and expected telemetry were written after collection** | They are not pre-registered predictions |

## C. Detection content

| ID | Limitation | Consequence |
|---|---|---|
| L-15 | Rules 002 and 003 have never been evaluated on collected telemetry | Validated on fabricated fixtures only |
| L-16 | Rule 006 has never fired on collected telemetry | As above |
| L-17 | **SIEM queries are generated, not tested.** Splunk 8 of 9, Elastic 7 of 9, KQL 2 of 9 convert | Nothing has been run in Splunk, Elastic or Sentinel. The hand-written KQL file is also unvalidated |
| L-18 | The Sigma evaluator supports the subset the rule set uses (`contains`, `startswith`, `endswith`, `re`, `all`, lists, `and`/`or`/`not`, `1 of`/`all of`, `temporal`, `temporal_ordered`) | Not a general Sigma engine |
| L-19 | Correlation groups evidence by one PowerShell host process | Activity split across processes would not correlate |

## D. Platform

| ID | Limitation | Consequence |
|---|---|---|
| L-20 | **Harness v2.1 fixes session reuse and stale alerts.** Needs to be run on the lab VM to produce valid results | Its fixes for L-08b are code-verified. A new campaign run is required |
| L-21 | **"Run experiment" is replay.** The application re-processes recorded telemetry; it does not execute experiments on a host | New measurements require running the harness on the lab VM and ingesting the result |
| L-22 | Live collector tested on the development machine only; the Security log needs elevation; ETW is not subscribed | Live monitoring demonstrates collection and honest status reporting, not lab-grade coverage |
| L-23 | Not load-tested. Largest run: 26 events | Pagination, indexes and caps exist; behaviour at 10⁵ events is unmeasured |
| L-24 | Single user, local only, no authentication. Binds to 127.0.0.1 | Not for deployment on a shared network |
| L-25 | Browser-tested in Chromium only | |
| L-26 | Three generations of code remain in the repository (`src/`, `scripts/analysis/`, `legacy/`) | Kept for the record; `arp/` is the only code the platform runs |
| L-27 | The repository is not under version control | Recommended before further work |

## E. Academic integrity

| ID | Limitation | Consequence |
|---|---|---|
| L-28 | **The platform code and these documents were produced with substantial AI assistance** (see `AI_USE_RECORD.md`) | Must be disclosed in the AI Use Statement. Each student must be able to explain what they present |
| L-29 | `reports/thesis_sections.md`, the poster and the executive summary are AI-assisted drafts stating figures this audit found invalid | Must be rewritten by the authors from the corrected results before submission |
| L-30 | Reports generated by the platform leave the Interpretation section empty | By design: the framework requires interpretation to be the students' own |

## What would most improve the study

1. Run `scripts/lab/lab_run_v2.ps1` on the lab VM (fixes L-05, L-07, L-09, L-11) and ingest it.
2. Repeat in at least five independent sessions, ideally on more than one host (L-06, L-08).
3. Enable process command-line auditing and Sysmon ProcessAccess logging (L-12, L-15).
4. Add an ETW trace session for the AMSI provider and a parser for it (L-10).
5. Freeze the rules, then collect new data to test them on (L-03).
6. Run the converted queries in a SIEM trial instance (L-17).
