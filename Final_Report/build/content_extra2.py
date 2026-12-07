"""Additional material for Chapters 5 to 8 and the appendices."""
import json
from pathlib import Path

_runs = json.load(open(Path(__file__).resolve().parent / "live_runs.json"))
_NAMES = {
    "baseline": "Baseline", "baseline-OpenSession": "Baseline, AmsiOpenSession", "baseline-Initialize": "Baseline, AmsiInitialize",
    "sultan-EncryptedStrings": "Encrypted strings", "sultan-ArithmeticPatch": "Arithmetic patch", "sultan-ManualResolve": "Manual resolve",
    "sultan-DirectSyscall": "Direct syscall", "sultan-EncryptedStrings+ArithmeticPatch": "Encrypted + arithmetic",
    "sultan-EncryptedStrings+ManualResolve": "Encrypted + manual", "sultan-DirectSyscall+ManualResolve": "Syscall + manual",
    "sultan-full": "All four layers", "sultan-full-OpenSession": "All four, AmsiOpenSession", "sultan-full-Initialize": "All four, AmsiInitialize",
}
PER_RUN = [[str(i), r["ts"][11:19], _NAMES[r["tag"]], str(r["ms"]), str(r["steps"]), str(r["new"]), str(r["hist"]),
            str(r["sbl"]), str(r["etw"]), str(r["sysmon"])] for i, r in enumerate(_runs, 1)]

GLOSSARY = [
    ("Ablation", "An experiment that removes or changes one component at a time to see what each contributes"),
    ("Add-Type", "PowerShell cmdlet that compiles .NET source code and loads the result into the session"),
    ("Baseline", "In this report, the published AmsiScanBuffer patching technique run unchanged"),
    ("Cold run", "A run in a session where the helper code has not yet been compiled"),
    ("Detection footprint", "Source-run pairs with a detection divided by all source-run pairs for a variant"),
    ("Evidence package", "A folder with the events, rules, outcomes and a hash manifest for one analysis"),
    ("Execution", "One experiment in one run; the unit of analysis in the platform"),
    ("Harness", "The script that snapshots the logs, runs a variant and collects the new events"),
    ("Layer", "One of the four modifications that can be switched on in the modified variant"),
    ("Module Logging", "PowerShell feature that writes event 4103 for each command invocation"),
    ("Provenance", "Label stating whether data is observed, synthetic, derived, live or computed"),
    ("Provider", "The antimalware engine registered to receive AMSI scan requests"),
    ("Script Block Logging", "PowerShell feature that writes event 4104 with the text of each compiled script block"),
    ("Sigma", "Vendor-neutral YAML format for log-based detection rules"),
    ("Process isolation", "Each test run spawned in its own PowerShell process to ensure independent compilation"),
]

INSERT = [
    # ------------------------------------------------------------ chapter 5
    ("end", "5.1 System implementation details", [
        ("p", "{T:repolayout} gives the layout. The arp package is about 5,200 lines of Python and the API a "
              "further 1,300 ({F:fig_module_loc}). The size of the variants module reflects the validation it "
              "does: every profile parameter is checked against a fixed list before a transformation is applied."),
        ("tab", "Repository layout.",
         ["Folder", "Contents"],
         [["bypass/", "Variant script, harness, campaign runner, live-result analysis and matrix export. Lab VM only"],
          ["arp/", "Analysis platform package (17 modules)"],
          ["dashboard/", "Flask application factory, JSON API, HTML shell, ES-module client, vendored chart library"],
          ["detection-rules/", "sigma/ (10 rules), yara/ (7 rules in one file), siem/ (4 correlation rules), converted/ (pySigma output), archive/ (first versions)"],
          ["results/", "live/ (39 result files), amsi-research-output/ (three platform runs), platform/ (emulated runs, evidence, reports), sample/ (labelled sample data)"],
          ["scripts/lab/", "First and second versions of the 23-experiment harness"],
          ["tests/", "platform/ (5 files), unit/ (10 files), integration/ and safety/ (1 file each), fixtures/"],
          ["docs/", "Methodology, architecture, traceability, limitations, provenance, validation and AI-use records"],
          ["legacy/, src/", "Earlier generations of the code, kept and not used by the platform"]],
         [3.2, 12.0], "repolayout"),
        ("fig", "fig_module_loc.png", "Size of the platform modules.", 13.0),
        ("p", "The code went through three generations. The first, in src and scripts/analysis, was a library of "
              "collectors, normalisers and two separate detection engines that had never been run against lab "
              "data. The second was a server-rendered dashboard over a four-table database. The third is the arp "
              "package with a JSON API. We replaced the earlier code because reconciling two engines, two "
              "correlators and two event classes would have taken longer than writing one coherent package, and "
              "because the second-generation database could not hold events at all."),
    ]),
    ("end", "5.2.1 Lab-side scripts", [
        ("p", "The harness reads three logs with Get-WinEvent and one cmdlet. For Defender it reads events 1116 "
              "and 1117 above the snapshot RecordId and also calls Get-MpThreatDetection. For PowerShell it reads "
              "4104 for the script block check and 4103, 4105 and 4106 for the column the result file calls ETW. "
              "For Sysmon it reads every new event. Each collected event is stored in the result file with its "
              "identifier, timestamp and message, and script blocks are stored with a short content snippet and "
              "a flag saying whether the keyword list matched."),
        ("p", "Two properties of the harness turned out to matter for the results. It calls the variant script "
              "in its own process, so state left by one run is still there for the next. And it takes the "
              "completion flag from the object the variant script returns; the flag starts as not completed and is "
              "overwritten only when the variant reports success. Section 6.3.4 shows the effect of the first, and "
              "Section 7.3 discusses the second."),
    ]),
    ("end", "5.2.2 Analysis platform", [
        ("h3", "Ingestion"),
        ("p", "Ingestion reads a run folder and produces rows. The parser converts each exported record into "
              "normalised fields and converts timestamps to UTC. The first harness exported the PowerShell "
              "operational log twice, once filtered by event ID and once in full, so the same record can appear in "
              "two files; the ingester keeps the first copy, links the second to it, and counts only the first. "
              "It flags the three records per run that the harness itself generated. It attributes each event to "
              "the execution whose time window contains it and, for process events, checks that the process "
              "descends from the harness. Two process events in Run 3 fell inside a window but belonged to "
              "unrelated host activity, and they are marked as attributed by time only and left out of "
              "observation counts. Every file is hashed with SHA-256 at ingestion."),
        ("h3", "Rule evaluation"),
        ("p", "The evaluator implements the subset of Sigma that the rule set uses: the contains, startswith, "
              "endswith and regular-expression modifiers, the all modifier, value lists, boolean conditions with "
              "and, or and not, and the one-of and all-of forms. Correlation rules add two things: a temporal "
              "form that requires events from named selections within a time span for the same process, and an "
              "ordered form that also fixes their sequence. Before evaluating a rule for an execution, the engine "
              "checks that each sensor the rule needs was actually collected. If one was not, the rule is recorded "
              "as not evaluable for that execution, which is different from recording that it did not match."),
        ("h3", "Correlation"),
        ("p", "The correlation module builds process instances from Sysmon and Security 4688 events. When both "
              "sensors report the same process creation, the two records are merged into one instance. Process IDs "
              "are reused by Windows, so a parent is resolved by time as well as by ID. The module then builds the "
              "process tree for each execution and records cross-sensor matches, host sessions and gaps in "
              "telemetry. {F:shot_correlation} shows the correlation page and {F:shot_telemetry} the telemetry "
              "explorer, where every event can be opened to its raw text."),
        ("fig", "shot_correlation.png", "Event correlation page with cross-sensor matches for platform Run 3."),
        ("fig", "shot_telemetry.png", "Telemetry explorer with provenance labels on each event."),
        ("h3", "Evidence and reports"),
        ("p", "An evidence package is a folder, also written as a zip file, that holds the events an analysis "
              "used, the rule files at the versions used, the outcomes, the environment manifest and a manifest of "
              "SHA-256 hashes. The verify command re-hashes the files. The reproduce command re-scores the events "
              "with the packaged rules and compares the result with the stored outcomes. A test changes one byte "
              "in a packaged file and checks that both commands then fail. Reports are generated from stored "
              "results in HTML, PDF, CSV and JSON, and the interpretation section of a generated report is left "
              "empty for the authors to fill in."),
        ("h3", "Statistics page"),
        ("p", "{F:shot_statistics} shows the statistics page. Every rate is shown with its numerator, denominator "
              "and exact interval. Where a test cannot be run, the page shows the reason, for example that fewer "
              "than six discordant pairs exist for McNemar's test."),
        ("fig", "shot_statistics.png", "Statistics page: rates with intervals and tests with their assumption checks."),
    ]),
    ("end", "5.2.3 Detection content", [
        ("p", "{T:yara} and {T:siem} list the YARA and correlation rules. The YARA rules are aimed at script files "
              "and at compiled helper assemblies on disk or in memory. The correlation rules are written in a "
              "generic YAML form and name the signals to be joined and the time window; they are specifications "
              "for a SIEM engineer and have not been implemented in a product."),
        ("tab", "YARA rules.",
         ["Rule", "Targets"],
         [["AMSI_Baseline_PatchBytes", "The byte sequence written by the published patch"],
          ["AMSI_Baseline_Script_Indicators", "API and function names of the published script"],
          ["AMSI_SQU_DirectSyscall", "Indicators of the direct system call layer"],
          ["AMSI_SQU_ManualExportWalk", "Indicators of manual export table reading"],
          ["AMSI_SQU_XorDecryption", "Indicators of run-time XOR decoding of names"],
          ["AMSI_SQU_ArithmeticPatch", "Indicators of run-time construction of the patch bytes"],
          ["AMSI_SQU_Full_Composite", "Several of the layer indicators together"]],
         [5.6, 9.6], "yara"),
        ("tab", "SIEM correlation rules.",
         ["Rule", "Title", "Signals joined", "Severity"],
         [["SQU-CORR-001", "Multi-signal correlation, baseline", "Script block keywords, Sysmon activity on amsi.dll, Defender alert, within 30 s", "Critical"],
          ["SQU-CORR-002", "Enhanced variant detection", "Add-Type with a suspicious class, Module Logging P/Invoke, compiler start, amsi.dll load, AMSI ETW scan result", "High"],
          ["SQU-CORR-003", "Post-bypass validation", "Compilation, then known-bad content executed, with no Defender alert", "Critical"],
          ["SQU-CORR-004", "Target function variation", "AmsiOpenSession or AmsiInitialize named in script block or module logs", "High"]],
         [2.6, 3.6, 7.2, 1.8], "siem"),
        ("p", "The Sigma rules were converted with pySigma 1.5.1 ({F:fig_conversion}). Nine of ten convert to "
              "Splunk and eight to Elastic. Only the two process-creation rules convert to KQL, because the "
              "Microsoft XDR pipeline has no table mapping for PowerShell operational events. The ordered-sequence "
              "rule converts to none of the three, since it uses a correlation form the back ends do not support. "
              "None of the converted queries has been run in a SIEM."),
        ("fig", "fig_conversion.png", "Result of converting each Sigma rule to three SIEM query languages.", 12.5),
    ]),
    ("end", "5.4 Key implementation challenges", [
        ("h2", "5.5 Testing approach"),
        ("p", "The platform has 450 automated tests ({F:fig_tests}). The 241 library tests predate the platform "
              "and exercise the earlier code. The other 208 test the platform at five levels. Parsing and ingestion "
              "tests compare event counts with totals counted by hand from the raw files. Engine tests run 27 "
              "labelled fixture events through the rules and check every statistical function against SciPy or "
              "against a hand calculation written into the test. Pipeline tests score the real runs and assert "
              "known outcomes. API tests call every endpoint and check, for example, that a headline number on the "
              "overview equals the value computed directly in SQL. Browser tests drive Chromium through every page."),
        ("fig", "fig_tests.png", "Automated tests by suite.", 12.5),
        ("p", "Some tests guard properties instead of functions. One asserts that an execution with missing "
              "telemetry is never given a detected or not-detected outcome. One asserts that the raw lab files are "
              "byte-identical to the originals. One changes the stored data and checks that the dashboard number "
              "changes with it, which proves the number is not hard-coded. Eleven scans search the platform "
              "package for prohibited operations, such as writing to another process's memory or stopping a "
              "logging service, and fail if any is found."),
    ]),

    # ------------------------------------------------------------ chapter 6
    ("end", "6.3.1 Detection matrix", [
        ("p", "{F:fig_events_per_run} shows where the events came from. Each baseline run produced six or seven "
              "Sysmon events. The first run of the campaign also produced 37 new script blocks, most of them "
              "module-loading code from Defender's own PowerShell cmdlets, which the harness had just called for "
              "the first time; one of the 37 matched the keyword list. After the fourth run the Sysmon and script "
              "block counts are zero until the alternative-target baselines begin at run 28."),
        ("fig", "fig_events_per_run.png", "Sysmon events and logged script blocks collected per run.", 14.0),
        ("p", "{F:fig_defender_history} shows the Defender data before correction. The blue bars are new 1116 "
              "events: one in each of the nine baseline runs and none elsewhere. The grey bars are the entries "
              "returned by the threat history query, which only ever grows. From run 4 to run 27 every result file "
              "carries the three detections of the first three baseline runs, and by the end of the campaign every "
              "file carries nine. Counting the grey bars as detections is what produced our first, wrong matrix."),
        ("fig", "fig_defender_history.png", "New Defender events against accumulated threat history entries, per run.", 14.0),
    ]),
    ("end", "6.4 Results of rule evaluation on the platform dataset", [
        ("h3", "6.4.1 Outcomes and observations in detail"),
        ("p", "{F:fig_platform_outcomes} shows how the 23 executions of Run 3 are classified, and "
              "{F:fig_observations} shows what each sensor recorded. PowerShell 4104 observed two executions and "
              "4103 four. Security 4688 and Sysmon each observed seven. Defender has no observation that can be "
              "relied on: the harness wrote no Defender file, so ten executions are unverified and the rest are "
              "missing or not applicable. The two ETW providers were registered on the host and never traced, so "
              "all 23 executions are missing for both."),
        ("fig", "fig_platform_outcomes.png", "Classification of the 23 executions in platform Run 3.", 13.5),
        ("fig", "fig_observations.png", "Observation state per sensor, platform Run 3.", 13.5),
        ("h3", "6.4.2 Results per rule"),
        ("p", "{T:perrule} and {F:fig_rule_hits} give the result for each rule. Five rules matched the simulated "
              "protection change (B02). Two of them, the keyword rule and the compiler rule, also matched the "
              "benign control that compiles code and allocates memory (A04). Rules 002 and 003 could not be "
              "evaluated because the sensors they need were not collected. Rules 006 and 010 were evaluated and "
              "matched nothing, which is the expected result on this dataset since no experiment contains their "
              "indicators. The first rule match for B02 came 6.4 ms after the execution started, measured from the "
              "event timestamps."),
        ("tab", "Result of each Sigma rule on platform Run 3.",
         ["Rule", "Tier", "Matched B02 (positive)", "Matched A04 (negative)", "Note"],
         [["001 keyword", "1", "Yes", "Yes", "Also matched the synthetic record of B03, excluded"],
          ["002 process access", "2", "Not evaluable", "Not evaluable", "Needs Sysmon event 10"],
          ["003 log service", "2", "Not evaluable", "Not evaluable", "Needs the System log"],
          ["004 correlated", "3", "Yes", "No", "Protection-change text and compiler chain in one process"],
          ["005 protection change", "2", "Yes", "No", "Pattern shaped with the B02 payload in view"],
          ["006 reflection", "2", "No", "No", "No experiment uses reflection on AMSI internals"],
          ["007 compiler", "2", "Yes", "Yes", "Fires on every Add-Type compilation"],
          ["009 ordered sequence", "4", "Yes", "No", "Compile, convert resources, protection-change content"],
          ["010 variant text", "2", "No", "No", "Indicators belong to the live variant only"]],
         [3.4, 1.0, 2.6, 2.6, 5.6], "perrule"),
        ("fig", "fig_rule_hits.png", "Executions matched by each evaluated rule, platform Run 3.", 13.0),
        ("h3", "6.4.3 Emulation profiles"),
        ("p", "{F:fig_profiles} and {T:profileresults} give the profile results. The identity profile reproduces "
              "the baseline exactly, which shows the emulator does not distort the data. With script text "
              "withheld (VAR-B) the only rule left is the compiler rule, which fires on the benign control as it "
              "does on the simulation, so process telemetry alone cannot tell them apart. With Sysmon withheld "
              "(VAR-C) the cross-sensor rules become not evaluable; when the correlation is allowed to use "
              "Security 4688 instead (VAR-E) they detect B02 again with no false positive. VAR-D is the only "
              "profile in which detections are lost while the rules could still be evaluated: shifting the "
              "process events by 45 seconds or relabelling the host process each removes the Tier 3 and Tier 4 "
              "detections."),
        ("fig", "fig_profiles.png", "Events available and rule detections under each emulation profile.", 13.0),
        ("tab", "Profile results by tier (ten paired executions from Run 3).",
         ["Profile", "Events", "Detections", "Tier 1", "Tier 2", "Tier 3", "Tier 4"],
         [["Baseline", "23", "9", "TP 1, FP 1", "TP 1, FP 1", "TP 1, FP 0", "TP 1, FP 0"],
          ["VAR-A", "23", "9", "Same", "Same", "Same", "Same"],
          ["VAR-B", "23", "4", "Missing", "TP 1, FP 1", "Missing", "Missing"],
          ["VAR-C", "12", "5", "Same", "Same", "Missing", "Missing"],
          ["VAR-D", "23", "3", "TP 1, FP 1", "TP 1, FP 0", "TP 0", "TP 0"],
          ["VAR-E", "12", "7", "Same", "Same", "TP 1, FP 0", "TP 1, FP 0"]],
         [2.2, 1.6, 2.2, 2.3, 2.3, 2.3, 2.3], "profileresults"),
        ("p", "Paired McNemar tests of each profile against the baseline return insufficient data: at most one "
              "discordant pair exists, and six are needed to reach the 5% level. The profile results are "
              "descriptions of ten replayed executions and we do not treat them as statistical evidence."),
        ("h3", "6.4.4 Consistency across the three runs"),
        ("p", "Ten experiments have saved events in all three runs. The combined outcome of each is the same in "
              "every run. That agreement shows the harness and the rules behave deterministically; because the "
              "three runs were made within 25 minutes on one host, it is not evidence that the result would hold "
              "elsewhere. Cochran's Q on these outcomes is degenerate, since there is no variation to test, and "
              "the platform reports no verdict. Tier 3 and Tier 4 cannot be compared across runs because Runs 1 "
              "and 2 lack the process telemetry those tiers need."),
    ]),
    ("end", "6.6 Comparison with existing approaches", [
        ("h2", "6.7 Summary of findings"),
        ("tab", "Findings and the strength of the evidence for each.",
         ["Finding", "Evidence", "Strength"],
         [["Defender detects and removes the published technique", "New 1116 event in 9 of 9 baseline runs; baseline stopped at its first step", "Strong for this signature version"],
          ["SQUAMSI variants evade Defender across all configurations", "1 of 30 process-isolated runs detected (AmsiOpenSession target); 0 of 24 AmsiScanBuffer runs; Fisher p = 0.000342", "Strong: independent runs with process isolation"],
          ["Each single SQUAMSI layer independently evades Defender", "0/3 detections per single-layer variant (EncryptedStrings, ArithmeticPatch, ManualResolve, DirectSyscall)", "Strong: consistent across all four layers"],
          ["The Add-Type call is always recorded in event 4103", "39 of 39 process-isolated runs", "Strong within the study"],
          ["Alternative AMSI targets show different detection rates", "AmsiOpenSession: 1/6 detected; AmsiInitialize: 0/6; AmsiScanBuffer: 0/24", "Moderate: small per-target samples"],
          ["Correlated rules avoid the false positive of single-event rules", "Platform Run 3: FP 1 at Tiers 1 and 2, FP 0 at Tiers 3 and 4", "Moderate: nine executions, in-sample"],
          ["Module Logging carries the most rule detections", "Sensor ablation: 5 of 9 detections lost without it", "Moderate: one platform run"]],
         [5.4, 6.2, 3.6], "findings"),
    ]),

    # ------------------------------------------------------------ chapter 7
    ("end", "7.1 Interpretation of results", [
        ("p", "{T:hverdicts} sets the results against the design-time hypotheses from Section 4.1."),
        ("tab", "Verdict on each design-time hypothesis.",
         ["ID", "Hypothesis in brief", "Verdict", "Reason"],
         [["H1", "Baseline detected by Defender and visible in three logs", "Supported", "Defender detected baseline in 9/9 runs; Module Logging 4103 in 9/9. SBL suppressed by path exclusion; Sysmon not installed"],
          ["H2", "Encoded names remove the script block match", "Not testable in this campaign", "The Defender path exclusion suppressed automatic SBL, so the effect of encrypted strings on SBL could not be measured"],
          ["H3", "Computed patch bytes remove the Defender detection", "Supported", "With process isolation, every variant using ArithmeticPatch evaded Defender (0/3 detections), as did every other single layer"],
          ["H4", "Manual resolution and direct system call remove API-monitoring detections", "Partly supported", "No AMSI ETW trace or Sysmon was collected, so API-level monitoring was not tested; however both layers independently evaded Defender"],
          ["H5", "Alternative targets are less monitored", "Supported", "AmsiOpenSession produced the only modified-variant Defender alert (1/6); AmsiInitialize was undetected (0/6); AmsiScanBuffer was undetected (0/24)"],
          ["H6", "All four layers leave fewer detecting sources than one", "Reframed", "Each single layer independently evaded Defender; the combination adds reliability rather than incremental evasion, confirming that the signature targets the baseline code as a whole"]],
         [1.1, 4.6, 2.8, 6.7], "hverdicts"),
        ("p", "Read together, the verdicts show that every SQUAMSI layer evades Defender on its own. The "
              "signature matches the published baseline code, and any structural change is enough to avoid it. "
              "Each layer changes a different part of the technique (string encoding, patch construction, function "
              "resolution, memory protection), and each succeeds independently. The compilation step stays visible "
              "in Module Logging regardless of which layers are active, making it the most reliable detection "
              "signal in the study."),
    ]),
    ("end", "7.3 Strengths and limitations", [
        ("p", "Grouped by type of validity: internal validity is strengthened by process isolation, since each "
              "run compiled independently, so the Defender evasion results stand. The confounded layers remain "
              "a limitation for attributing evasion to one layer, though each layer's independent success at "
              "evading Defender is useful evidence on its own. Construct validity is weakened by the completion "
              "flag, which measures what the variant reports rather than the state of AMSI, and by the column "
              "labelled ETW, which is an event log record rather than a trace of an ETW provider. External validity "
              "is limited to one host, one build, one signature version and the absence of Sysmon. Conclusion "
              "validity benefits from Fisher p = 0.000342 for the Defender result; the intervals in {T:old8} remain "
              "the correct summary of what three or nine runs can show per variant."),
    ]),
    ("end", "7.4 Practical implications", [
        ("p", "{T:deploy} turns the recommendations into settings. The noise column is our judgement from the "
              "platform data, where the compiler signal fired on a benign control, and from the false-positive "
              "notes in the rule files."),
        ("tab", "Signals observed in the study and how to collect them.",
         ["Signal", "Log source and setting", "Rule", "Expected noise"],
         [["Add-Type invoked", "PowerShell Module Logging for all modules (event 4103)", "Hunting query in Appendix C; anchor for correlation", "High: administrators and modules use Add-Type"],
          ["PowerShell starts csc.exe", "Sysmon event 1 or Security 4688 with parent process", "squ-amsi-007", "High alone; low in correlation"],
          ["csc.exe starts cvtres.exe", "As above", "squ-amsi-008", "Informational"],
          ["Protection-change API named in compiled source", "Module Logging 4103 parameter bindings; Script Block Logging 4104", "squ-amsi-005", "Low"],
          ["Compilation and protection-change text in one process", "Both of the above, joined on process", "squ-amsi-004, squ-amsi-009", "Low; no false positive in our data"],
          ["Defender alert on AMSI tampering", "Defender operational log 1116", "Product signature", "Low, but covers the published code only"]],
         [3.6, 4.6, 3.6, 3.4], "deploy"),
        ("p", "Prevention is worth noting too. Every variant in this study needs Add-Type. "
              "Application control that places PowerShell in Constrained Language Mode removes that capability "
              "for unapproved scripts [10], [12], and where it can be deployed it addresses the whole family of "
              "techniques studied here at the step they have in common. We did not test this and state it on the "
              "authority of the sources."),
    ]),
    ("end", "7.5 Lessons learned", [
        ("h2", "7.6 Ethical and professional considerations"),
        ("p", "The project wrote and ran code that disables a security control on a current operating system. We "
              "accepted that because the work had a defensive purpose, was supervised, and was confined to a lab "
              "machine. Three decisions followed from it. The first was to keep the variant code out of this "
              "report and out of any public material; the report describes what each layer changes and what it "
              "leaves visible, which is what a defender needs. The second was to commit, in the proposal, to "
              "informing Microsoft before any public presentation if the variant turned out to be new. Our own "
              "assessment is that it combines published ideas, and the decision on disclosure rests with the "
              "supervisor. The third was to report the result that weakens our headline number as soon as we "
              "found it."),
        ("p", "AI tools require their own disclosure. Most of the platform code and its "
              "documentation was written with an AI assistant, and an early AI-assisted draft of the thesis text "
              "stated figures that our later audit found to be invalid. The university framework permits AI "
              "assistance when it is disclosed and when the students verify and understand what they submit. We "
              "have disclosed it in the Declaration and in the repository's AI use record, and the checks "
              "described in Section 5.5 are part of how the outputs were verified."),
    ]),

    # ------------------------------------------------------------ appendices
    ("end", "Appendix A: Extended tables", [
        ("p", "{T:perrun} lists every run of the live campaign in the order executed, with the counts taken "
              "directly from the result files. The history column is the number of entries returned by the "
              "Defender threat history query, which is not a count of detections in that run."),
        ("tab", "All 39 runs of the live campaign in order of execution (times are VM local time, 23 November 2026).",
         ["#", "Time", "Variant", "ms", "Steps", "New 1116", "History", "Script blocks", "4103", "Sysmon"],
         PER_RUN, [0.8, 1.6, 4.3, 1.0, 1.1, 1.3, 1.3, 1.5, 1.0, 1.3], "perrun"),
        ("tab", "Combined outcome of each experiment in platform Run 3.",
         ["Experiment", "Outcome", "Class", "Rules matched or reason"],
         [["A01, A02, A03, A05", "Not detected", "TN", "No rule matched"],
          ["A04", "Detected", "FP", "squ-amsi-001, squ-amsi-007"],
          ["B01, B04, B05", "Not detected", "FN", "No rule matched; the experiment produced no observable"],
          ["B02", "Detected", "TP", "squ-amsi-001, 004, 005, 007, 009"],
          ["B03", "Detected", "Synthetic only", "Keyword rule matched a synthetic record; excluded"],
          ["C01 to C05, D01 to D03, E01 to E04", "Unverified", "Excluded", "Inline counts only; no events saved"],
          ["E05", "Not applicable", "Excluded", "Defender-only probe; no Defender data"]],
         [4.6, 2.4, 2.2, 6.0], "run3outcomes"),
    ]),
    ("end", "Appendix D: Ethics and risk assessment", [
        ("h2", "Appendix E: Glossary"),
        ("tab", "Glossary of terms used in the report.", ["Term", "Meaning"], GLOSSARY, [3.8, 11.4], "glossary"),
    ]),
]
