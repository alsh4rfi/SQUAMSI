# Experimental Methodology

## 1. What is measured

For harmless simulations of behaviour adjacent to AmsiScanBuffer patching, the platform measures **which telemetry each Windows sensor recorded** and **which detection rules fired on it**. No AMSI bypass is executed. Results describe detection of the simulations, not of the technique.

## 2. Definitions

| Term | Definition |
|---|---|
| Experiment | One of 23 scripted actions, `A01`…`E05`, in five groups |
| Run | One execution of the harness on the lab VM |
| Execution | One experiment in one run under one profile. **The unit of analysis** |
| Ground truth | The `safety` label the harness wrote at execution time: `benign` → negative, `simulation` → positive. Fixed before any rule in `arp/` existed |
| Observation | Whether a sensor recorded anything for an execution: observed, not observed, not applicable, missing, unverified |
| Detection | A versioned rule matching one or more stored events |
| Outcome | Per execution and scope: detected, not detected, not applicable, missing, unverified |
| Scope | `combined`, `tier1`…`tier4`, `sensor:<id>`, `rule:<id>` |

Observation and detection are different things. A sensor that logs a benign `Get-Process` has *observed* it; nothing has been *detected*. The 2026-10-26 analysis treated the two as one (audit R-03).

## 3. The matrix as executed

| Group | Experiments | Ground truth | Raw events saved (harness v1) |
|---|---|---|---|
| A Baseline controls | A01 benign cmdlets · A02 arithmetic script block · A03 notepad launch · A04 `Add-Type` with read-write `VirtualAlloc` · A05 file I/O | 5 negative | Yes |
| B Suspicious-behaviour simulations | B01 six API names as strings · B02 `Add-Type` with `VirtualProtect` to 0x40 on a dummy data page · B03 synthetic record written to a file · B04 3-second wait · B05 eleven AMSI names as strings | 5 positive | Yes |
| C Telemetry-source comparisons | C01 `Get-Process` · C02 `Add-Type` · C03 process launch · C04 file creation · C05 keyword strings | 4 negative, 1 positive | **No** — inline channel counts only |
| D Detection logic | D01 keyword strings · D02 `Add-Type` · D03 keyword strings + latency | 1 negative, 2 positive | **No** |
| E "Ablation" | E01–E05: keyword string + `cmd /c echo`, then count one channel | 5 positive | **No** |

A04 and B02 are a matched pair: the same `Add-Type` mechanism with and without a protection change. That pair carries most of what the data can show.

Three properties of the v1 harness limit what the historical runs can support:

1. Telemetry is harvested between Group B and Group C, so Groups C–E have no saved events.
2. Keyword strings are assigned inside the already-running script. Script Block Logging writes a 4104 when a block is compiled; the harness script was compiled before the collection baseline. The keywords therefore never appear in a collected 4104, and B01, B05, C05, D01, D03 and E01–E05 produce nothing for a rule to match.
3. Every query suppresses errors and writes no file when empty, so Defender's "zero events" cannot be told from a failed query.

`scripts/lab/lab_run_v2.ps1` fixes all three (collect after every group; compile each keyword scenario as its own script block; record ok / empty / error per sensor) and saves full messages. **It has not yet been run on the lab VM.**

## 4. Lab environment

Windows 11 Pro build 26200, PowerShell 5.1.26100, Defender real-time protection on, Script Block and Module Logging on. Three runs on 2026-10-26 between 12:19 and 12:44 UTC:

| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Experiments | 10 (A, B) | 10 (A, B) | 23 (A–E) |
| Sysmon | not installed | running, not collected | running, 11 events |
| Security 4688 | not collected | 6 events | 6 events |
| Unique observed events | 9 | 15 | 26 |

The host configuration changed after Run 1. The runs are repeated measures on one host, not independent samples and not replicates of one condition.

## 5. Processing

1. **Ingest** — checksum every file; parse each record; convert times to UTC from the offset in each timestamp; de-duplicate on (channel, RecordId); label the synthetic record; flag harness-generated events; attribute events to executions by time window, and process events additionally by descent from the harness process.
2. **Observe** — one state per execution × sensor, with its basis (`raw_events`, `inline_count`, `none`).
3. **Correlate** — process instances from Sysmon 1/5 and Security 4688; parents resolved by creation time; cross-sensor matches within 2 s; host sessions (script evidence + process chains of the same PowerShell process within the rule's time span).
4. **Detect** — nine Sigma rules in four tiers (§6).
5. **Score** — outcome and classification per execution and scope (§7).
6. **Analyse** — metrics with exact intervals, ablation, cross-run consistency, profile comparison.
7. **Package** — evidence package per run and analysis.

## 6. Detection tiers

| Tier | Evidence | Rules |
|---|---|---|
| 1 Basic | One indicator in one event | squ-amsi-001 API names in script content |
| 2 Contextual | Indicator plus context in one event | 002 process access through amsi.dll · 003 logging disruption · 005 `VirtualProtect` P/Invoke with an executable constant · 006 AMSI internals with reflection · 007 PowerShell → csc.exe · (008 csc.exe → cvtres.exe, building block) |
| 3 Correlated | Two sensor categories, one host process, within 30 s | 004 = 005 + 007 (Sigma `temporal`) |
| 4 Behavioural | Ordered sequence on one host process within 5 s | 009 = 007 → 008 → 005 (Sigma `temporal_ordered`) |

Each rule has a *confidence class* naming the kind of evidence it rests on. It is not a probability. Two correlation strategies exist: **standard** accepts process evidence from Sysmon only; **enhanced** also accepts Security 4688 creator-process links.

A rule is **evaluable** for an execution only if the telemetry it needs was saved. Otherwise its outcome is missing, unverified or not applicable — never "not detected".

## 7. Scoring rules

| Outcome | Condition | Classification |
|---|---|---|
| detected | A rule in scope fired on non-synthetic evidence | TP (positive) or FP (negative) |
| detected | A rule fired on a synthetic record only | `synthetic_only` — excluded |
| not detected | At least one rule in scope was evaluable and none fired | FN or TN |
| missing / unverified / not applicable | No rule in scope could be evaluated | `excluded` |

B03 consists of a synthetic record only and is `synthetic_only` at every scope.

## 8. One-variable-at-a-time analysis

The proposal's variants (direct syscalls, alternative AMSI functions, indirect resolution) are out of scope. Single-variable comparisons are made on the detector's inputs instead:

| Comparison | Variable changed |
|---|---|
| A04 vs B02 | Protection change requested (same mechanism otherwise) |
| Ablation | One sensor withheld from the rule engine; same events re-scored |
| VAR-B | Script content available / withheld |
| VAR-C vs BASELINE | Sysmon collected / not collected |
| VAR-C vs VAR-E | Correlation strategy (same reduced input) |
| VAR-D single-factor checks | Timing shift alone; process relabelling alone |

## 9. Reproducibility

Every run has a dataset SHA-256; every analysis records code version, rule-set hash and input hash; identical inputs return the same analysis id; a changed input creates a new analysis that names the one it supersedes. `python -m arp reproduce <package>` re-scores a package from its own events and rules and compares with its stored outcomes.
