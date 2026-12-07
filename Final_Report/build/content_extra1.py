"""Additional material for Chapters 1 to 4. Each entry is (mode, anchor heading, items).
mode 'end' appends to the end of the anchored section; 'before' inserts ahead of the anchor."""

RENAME = {"1.6 Organization of the report": "1.7 Organization of the report"}

INSERT = [
    # ------------------------------------------------------------ chapter 1
    ("end", "1.1 Background and motivation", [
        ("p", "The technique matters outside the laboratory. CrowdStrike report that intrusion groups they track, "
              "including PUNK SPIDER and VENOMOUS BEAR, tried to tamper with AMSI functions before running their "
              "payloads [8], and Trend Micro note that AMSI bypass tradecraft has moved from researchers and "
              "penetration testers to criminal operators [9]. PowerShell is the usual setting because it is "
              "installed on every Windows machine, can call the Windows API through compiled .NET code, and is the "
              "script host whose AMSI integration attackers most need to defeat."),
        ("p", "We should be careful about one claim in our own proposal. It describes AmsiScanBuffer patching as the "
              "most commonly deployed bypass. None of the thirteen sources we reviewed measures how often it is "
              "used compared with the alternatives, so in this report we say only that it is the best documented "
              "and the one for which vendor signatures most clearly exist."),
    ]),
    ("before", "1.6 Organization of the report", [
        ("h2", "1.6 Project plan and deliverables"),
        ("p", "The proposal planned the work over a 14-week semester ({F:fig_gantt}). The first four weeks were for "
              "the literature review, the lab and the baseline measurement. Weeks 5 to 10 were for designing and "
              "re-testing the modified variant. The last four weeks were for the comparison, the detection content "
              "and the report."),
        ("fig", "fig_gantt.png", "Planned timeline from the approved proposal.", 14.0),
        ("p", "The work did not follow the plan evenly. {T:milestones} gives the dates on which the main pieces "
              "were actually produced, taken from file timestamps and the repository history. The first lab runs "
              "used harmless simulations only, and most of the analysis platform was written before the live "
              "campaign took place, which is why the platform dataset and the live dataset are separate."),
        ("tab", "Dated milestones.",
         ["Date", "Milestone"],
         [["26 October 2026", "Lab VM configured. Three runs of the 23-experiment harness (version 1) collected between 05:19 and 05:43 VM time. First analysis scripts, rules 001 to 004 and first dashboard written"],
          ["21 November 2026", "Dashboard rebuilt with 14 pages; first statistics found to rest on hard-coded and mislabelled values"],
          ["23 November 2026", "Repository audit. Analysis platform 2.0.0 (arp package) written; rules revised and extended to nine; 449 tests passing. Live campaign of 39 runs executed between 00:14 and 00:51 VM time. Tenth Sigma rule, YARA and correlation rules added afterwards"],
          ["7 December 2026", "Session-reuse confound identified and fixed with harness v2.1 (process isolation). New campaign of 39 process-isolated runs executed. Test suite updated to 450 tests, all passing. This report prepared"]],
         [3.4, 11.8], "milestones"),
        ("p", "{T:deliverables} lists what the project delivers against the four outcomes promised in the proposal."),
        ("tab", "Deliverables against the proposal's expected outcomes.",
         ["Expected outcome", "Deliverable", "Location in the repository"],
         [["Detection matrix for bypass variants", "Matrix for 13 variants and 4 sources, as CSV, Markdown and an interactive page", "results/detection_matrix_live.*, bypass/detection_matrix.html"],
          ["Enhanced variant with a measured footprint", "Variant script with four switchable layers and three targets; 39 result files", "bypass/, results/live/"],
          ["Detection signatures, SIEM rules and hunting queries", "10 Sigma rules, 7 YARA rules, 4 correlation rules, conversions for Splunk, Elastic and KQL", "detection-rules/"],
          ["Reproducible evaluation methodology", "Harness, campaign runner, methodology document, analysis platform with evidence packages", "bypass/, docs/methodology.md, arp/, dashboard/"]],
         [4.0, 6.4, 4.8], "deliverables"),
    ]),

    # ------------------------------------------------------------ chapter 2
    ("end", "2.1.1 AMSI architecture", [
        ("p", "{F:fig_amsi_sequence} shows the order of calls for one scan. The host calls AmsiInitialize once and "
              "keeps the context. For each piece of content it opens a session, which lets a provider link "
              "fragments of one payload and judge them together [1], and calls AmsiScanBuffer. The function returns "
              "an HRESULT that says whether the call itself worked and writes the verdict to an output parameter, "
              "which callers are meant to test with the AmsiResultIsMalware macro [3]. AmsiScanString is a thin "
              "wrapper around AmsiScanBuffer, so one function is the choke point for both [11]."),
        ("fig", "fig_amsi_sequence.png", "Sequence of AMSI calls for one scan.", 14.0),
        ("p", "The design works because of timing. A script may be decoded several times before it runs, but "
              "it has to reach the scripting engine as plain code, and that is where the host calls AMSI [2]. "
              "Microsoft present this as the answer to file signatures, which string concatenation, Base64 and XOR "
              "encoding each defeated in turn [2]. Defender uses AMSI for PowerShell, JScript, VBScript, the "
              "Windows Script Host, .NET Framework 4.8 or later and WMI, and Office adds VBA and XLM macros; "
              "Python and Perl are not covered [12]."),
        ("p", "Korkos points out the structural weakness: every link of the chain is loaded into a process the "
              "attacker may already control, so breaking a link is easier than building the chain [5]. He also "
              "shows that PowerShell's own wrapper maps a failed scan call to a not-detected result [5]. The "
              "interface fails open, and that is what the patching technique exploits."),
    ]),
    ("end", "2.1.2 Windows telemetry relevant to script execution", [
        ("p", "{T:eventfields} lists the events used in this project with the fields that the harness and the "
              "rules read. Script Block Logging has an automatic mode in which PowerShell logs a block at warning "
              "level when it contains a word from a built-in list of suspicious terms; that list includes "
              "VirtualProtect, GetProcAddress, LoadLibrary and Marshal, which are the API names the published patch "
              "relies on [10]. Event 4103 records the source text passed to Add-Type as a parameter binding [10]."),
        ("tab", "Events collected and the fields used.",
         ["Source", "Event", "Meaning", "Fields used"],
         [["PowerShell/Operational", "4104", "Script block compiled", "ScriptBlockText, ScriptBlockId, process ID, level"],
          ["PowerShell/Operational", "4103", "Command invoked", "Command name, parameter bindings, host application"],
          ["Windows PowerShell", "800", "Pipeline execution details (classic log)", "Command line, used as supplementary context"],
          ["Sysmon/Operational", "1", "Process created", "Image, parent image, process GUID, process ID"],
          ["Sysmon/Operational", "5", "Process terminated", "Image, process GUID"],
          ["Security", "4688", "Process created (audit policy)", "New process name, creator process; no command line on the lab host"],
          ["Defender/Operational", "1116", "Threat detected", "Threat name, path, detection source"],
          ["Defender/Operational", "1117", "Action taken on a threat", "Threat name, action"]],
         [3.6, 1.3, 4.4, 5.9], "eventfields"),
        ("h3", "2.1.3 Threat model and ATT&CK mapping"),
        ("p", "The adversary in this study already has code execution in a PowerShell process as an ordinary user "
              "and wants to run content that AMSI would block. {F:fig_attack_flow} sets the steps of the published "
              "technique against the place where each could in principle be observed. The lower row is the reason "
              "for the choice of sensors: the first two steps are visible to sources that most organisations can "
              "enable without extra products, and the later steps need API-level, memory or ETW monitoring that "
              "our lab did not have."),
        ("fig", "fig_attack_flow.png", "Steps of the published technique and where each can be observed.", 14.5),
        ("tab", "MITRE ATT&CK techniques relevant to the study.",
         ["Technique", "ID", "Relevance"],
         [["Impair Defenses: Disable or Modify Tools", "T1562.001", "The bypass itself; primary mapping for every rule that targets AMSI tampering [14]"],
          ["Command and Scripting Interpreter: PowerShell", "T1059.001", "Execution context of the technique"],
          ["Obfuscated Files or Information: Compile After Delivery", "T1027.004", "Add-Type compiles C# source on the target; mapping for the compiler rules"],
          ["Deobfuscate/Decode Files or Information", "T1140", "Run-time decoding of names in the modified variant"],
          ["Impair Defenses: Disable Windows Event Logging", "T1562.002", "Mapping for the rule on a stopped event log service"]],
         [5.8, 2.0, 7.4], "attack"),
        ("p", "Out of scope for the threat model are kernel-level attacks, attacks on the antimalware product's "
              "own processes, persistence, credential theft and anything that touches a second machine."),
    ]),
    ("end", "2.2.1 Memory patching of AmsiScanBuffer", [
        ("p", "The patch works because AmsiScanBuffer already contains an early exit for invalid arguments, which "
              "returns an error without scanning. Forcing that exit leaves the result value at zero, which hosts "
              "read as clean, and neither PowerShell nor .NET checked the error code [4]. Roldan adds two facts that "
              "matter for detection. The change lives only in the memory of that one process, so amsi.dll on disk is "
              "untouched and nothing persists after the process exits [11]. Other processes are unaffected, so a "
              "check made from a different process sees a healthy AMSI."),
        ("p", "CrowdStrike describe patching as noisy, on the grounds that it can trip memory integrity checks and "
              "that the permission change it needs can be monitored [8]. This is a qualitative statement. None of "
              "the sources counts how many detections a patch produces, which is the measurement this project set "
              "out to make."),
    ]),
    ("end", "2.2.2 Alternatives that avoid patching amsi.dll", [
        ("p", "{F:fig_taxonomy} places the technique among the families described in the literature. Korkos gives "
              "two routes for the provider-side attack: corrupt the provider's class-factory entry point so that "
              "AMSI initialisation fails, or patch each provider's scan routine, reached through the AMSI context "
              "structure, so that it returns without setting a verdict [5]. His conclusion is that provider memory "
              "needs the same protection as amsi.dll."),
        ("fig", "fig_taxonomy.png", "AMSI bypass families in the reviewed literature.", 14.5),
        ("p", "The patchless family is the closest prior work to our method. Early public versions set the debug "
              "registers through SetThreadContext, which reaches a system call that the kernel reports to the "
              "Microsoft-Windows-Kernel-Audit-API-Calls ETW provider [8]. The VEH-squared technique [7] avoids that "
              "call by registering two exception handlers and forcing an exception, so that the first handler "
              "edits the debug registers in the restored thread context and no such event appears [8]. In other "
              "words, the authors measured one telemetry source for one technique and then removed the trigger. "
              "They did it for the patchless method. Nobody had done it for AmsiScanBuffer patching."),
    ]),
    ("end", "2.2.3 Detection research", [
        ("p", "Red Canary describe two ways to receive AMSI's own data: register as a provider, or trace the AMSI "
              "ETW provider, whose events carry the application name, the content, its size and hash, and the scan "
              "result [10]. They advise against using either as a general production data source, since AMSI was "
              "designed for security products. Elastic's rule is tagged as high severity and high noise, and its "
              "guidance warns that script blocks can be split across several events and that authorised red-team "
              "work will trigger it [13]."),
        ("p", "Both Red Canary and Microsoft recommend controls that sit beside detection. Application control "
              "with WDAC or AppLocker puts PowerShell into Constrained Language Mode, in which Add-Type and direct "
              "API access are unavailable, and attack surface reduction rules limit what script hosts may start "
              "[10], [12]. These controls prevent the compilation step that every variant in this study depends "
              "on, and we return to them in Chapter 7."),
        ("p", "One hypothesis follows from this review, and it is ours, not a finding of the sources. The Elastic "
              "rule and the automatic 4104 list both match on script text. A variant that keeps the recognisable "
              "names out of the PowerShell text might avoid them. The encrypted-strings layer was designed to test "
              "that."),
    ]),
    ("end", "2.3 Existing systems, tools and approaches", [
        ("p", "The sources differ in weight ({T:sourcetypes}). None of the thirteen in the proposal is a "
              "peer-reviewed paper. The field is driven by practitioners and vendors, so a claim is only as strong "
              "as the measurement its source reports, and several vendor claims about product detection come with "
              "no rates at all."),
        ("tab", "Types of source in the review.",
         ["Type", "Sources", "What they can support"],
         [["Vendor documentation", "Microsoft [1], [2], [3], [12], [15], [16], [22]", "How the interfaces and logs are specified to behave"],
          ["Practitioner write-ups", "Duggan [4], Roldan [11]", "How the technique works, shown in a debugger"],
          ["Conference material", "Korkos [5], [6]; Onofri and Sonawane [7]; Bohannon and Holmes [20]", "New techniques with demonstrations; limited measurement"],
          ["Vendor research", "CrowdStrike [8], Trend Micro [9], Red Canary [10], Elastic [13]", "Indicators, data sources and rules; product claims without rates"],
          ["Peer-reviewed papers", "Hendler et al. [19]; Clopper and Pearson [21]", "Measured classifier results; statistical method"]],
         [3.4, 6.2, 5.6], "sourcetypes"),
    ]),
    ("end", "2.4 Critical analysis and research gap", [
        ("p", "Four gaps stand out from the review."),
        ("bul", [
            "Technique without measurement. The sources that explain how bypasses work [4], [5], [11] do not record "
            "which telemetry they generate.",
            "Detection without variants. The sources that describe data sources and rules [9], [10], [13] do not "
            "test them against modified forms of the same technique.",
            "No ablation. No source changes one component at a time and records the effect on each telemetry "
            "layer. The only measured trace, in [8], concerns a patchless method.",
            "No prevalence data. None of the sources measures how often patching is used compared with other "
            "bypasses; Trend Micro's honeypot example used a reflection-based bypass [9].",
        ]),
        ("p", "The project's objectives address the first three gaps. The detection matrix measures what telemetry "
              "each variant produces, the variants test whether rules survive modification, and the detection "
              "content for the modified variant does for AmsiScanBuffer patching what [8] did for the patchless "
              "method. The fourth gap, prevalence, is outside what a single-host lab study can address."),
    ]),

    # ------------------------------------------------------------ chapter 3
    ("end", "3.1 Problem analysis", [
        ("p", "{T:stakeholders} lists who has an interest in the system and what each needs from it. The examiner "
              "is included because the framework requires that every reported number can be traced to stored "
              "data, and that requirement shaped the evidence package feature."),
        ("tab", "Stakeholders and their needs.",
         ["Stakeholder", "Interest", "Need"],
         [["Project team", "Run experiments and analyse them", "One-command campaigns; results that cannot be confused with test data"],
          ["Supervisor", "Scientific validity and safety", "Clear scope, documented limits, isolation of offensive code"],
          ["Examiners", "Verify the claims", "Each figure traceable to raw events; reproducible analysis"],
          ["Defenders and SOC analysts", "Use the findings", "Rules in a standard format, false-positive notes, required log sources"],
          ["Later student projects", "Reuse the method", "Documented harness, result schema and platform"]],
         [3.6, 4.6, 7.0], "stakeholders"),
    ]),
    ("end", "3.2 Functional requirements", [
        ("p", "The requirements imply a small set of data that must exist for every run. A result must identify "
              "the variant (mode, layers, target), the environment (host name, OS version, PowerShell version), "
              "the time, the steps reached and the duration, the raw events per source, a per-source detection "
              "flag, and the completion result. For the platform, every stored event must also carry the sensor it "
              "came from, its provenance class, a pointer back to the raw record, and a flag when it duplicates a "
              "record from another export file. Appendix C shows the result file structure."),
    ]),
    ("end", "3.5 Use cases", [
        ("p", "{T:userstories} restates the use cases as user stories with their acceptance criteria. "
              "{T:uc1} and {T:uc2} describe the two central use cases in full."),
        ("tab", "User stories.",
         ["ID", "As a...", "I want to...", "So that...", "Accepted when"],
         [["US1", "Researcher", "run all variants with one command", "runs are consistent", "39 result files exist with matching metadata"],
          ["US2", "Researcher", "see only events from my run", "old events do not pollute results", "collected RecordIds are all above the snapshot"],
          ["US3", "Researcher", "load a run into the platform", "it can be scored", "event counts equal counts in the raw files"],
          ["US4", "Analyst", "open a matrix cell", "I can see why it is marked detected", "supporting events are listed with raw text"],
          ["US5", "Analyst", "test a rule on labelled events", "I know its false positives", "TP, FP, TN and FN are reported per rule"],
          ["US6", "Analyst", "export a rule for my SIEM", "I can deploy it", "a converted query is produced or the failure is explained"],
          ["US7", "Examiner", "re-score an evidence package", "I can check a claim", "re-scoring gives the stored outcomes; a tampered package fails"]],
         [1.1, 1.9, 3.9, 3.6, 4.7], "userstories"),
        ("tab", "Use case UC1: run a variant campaign.",
         ["Element", "Description"],
         [["Actor", "Researcher"],
          ["Precondition", "Lab VM running; logging enabled; Defender signatures updated and recorded; test folder present"],
          ["Main flow", "1. Researcher starts the campaign runner. 2. For each variant and repetition the harness snapshots the logs, runs the variant, waits, collects new events and writes a result file. 3. Researcher copies the result folder off the VM. 4. Analysis script applies the stale-alert correction and prints the matrix"],
          ["Alternative flow", "Defender removes the compiled helper: the variant stops at its first step; the harness still collects events and records the run as not completed"],
          ["Postcondition", "One result file per run; no change to Defender or logging configuration"]],
         [3.0, 12.2], "uc1"),
        ("tab", "Use case UC2: inspect the evidence behind a detection.",
         ["Element", "Description"],
         [["Actor", "Analyst or examiner"],
          ["Precondition", "The run has been ingested and analysed"],
          ["Main flow", "1. User opens Detection Analysis and selects a dataset. 2. User selects a cell of the experiment-by-sensor matrix. 3. The platform shows the outcome, the rules that matched, and the supporting events with their raw text and provenance. 4. User opens the process tree for the execution"],
          ["Alternative flow", "The cell is marked missing or unverified: the platform shows which sensor had no data and why, and shows no outcome"],
          ["Postcondition", "Nothing is modified; the view can be exported"]],
         [3.0, 12.2], "uc2"),
        ("h2", "3.6 Requirements traceability"),
        ("p", "{T:reqtrace} links each functional requirement to the component that implements it and to the way "
              "it was verified."),
        ("tab", "Traceability of functional requirements.",
         ["Req.", "Implemented by", "Verified by"],
         [["FR1", "Variant script with mode, layer and target parameters", "39 live result files with matching metadata"],
          ["FR2", "Harness step 1 and step 4 (RecordId snapshot and filter)", "Collected events inspected; no event predates its run"],
          ["FR3", "Harness collection step", "Four event arrays present in every result file"],
          ["FR4", "Harness step 2", "Step list and duration present in every result file"],
          ["FR5", "Harness step 5", "Result files parse; schema in Appendix C"],
          ["FR6", "Campaign runner", "13 variants x 3 runs recorded in sequence"],
          ["FR7", "arp/ingest.py, parsing.py, db.py", "Ingestion tests compare counts with hand-counted totals; checksum tests"],
          ["FR8", "arp/detection.py, analysis.py", "27 labelled fixture cases; scoring tests on the real runs"],
          ["FR9", "arp/stats.py", "Each statistic checked against SciPy or a hand calculation"],
          ["FR10", "dashboard/ (API and client)", "74 API tests and 26 browser tests"],
          ["FR11", "arp/evidence.py, reports.py, rules_export.py", "Build, verify, reproduce and tamper tests"]],
         [1.3, 6.6, 7.3], "reqtrace"),
    ]),

    # ------------------------------------------------------------ chapter 4
    ("end", "4.1 Overall research methodology", [
        ("p", "The design rests on six hypotheses, written down when the layers were chosen ({T:hypotheses}). "
              "They are tested in Chapter 6 and judged in Section 7.1."),
        ("tab", "Design-time hypotheses.",
         ["ID", "Hypothesis"],
         [["H1", "The baseline is detected by Defender and is visible in Script Block Logging, Module Logging and Sysmon"],
          ["H2", "Encoding the module and function names removes the Script Block Logging keyword match"],
          ["H3", "Computing the patch bytes at run time removes the Defender byte-signature detection"],
          ["H4", "Manual export resolution and a direct system call remove detections that depend on monitoring the corresponding API calls"],
          ["H5", "AmsiOpenSession and AmsiInitialize are less heavily monitored than AmsiScanBuffer"],
          ["H6", "Combining the four layers leaves fewer detecting sources than any single layer"]],
         [1.2, 14.0], "hypotheses"),
    ]),
    ("end", "4.2 Architecture design", [
        ("h3", "4.2.3 Lab environment"),
        ("p", "{F:fig_lab_setup} shows the lab. The team reaches the VM by remote desktop. The runner and harness "
              "execute inside one PowerShell session on the VM, the three sensors write to the local event logs, "
              "and the harness reads those logs. {T:labconfig} records the configuration that was in place for the "
              "live campaign, as far as it was captured."),
        ("fig", "fig_lab_setup.png", "Lab environment for the live campaign.", 14.5),
        ("tab", "Lab host configuration during the live campaign.",
         ["Item", "Value"],
         [["Host name", "amsi-lab-vm"],
          ["Operating system", "Windows 11, reported as Microsoft Windows NT 10.0.26300.0"],
          ["PowerShell", "Windows PowerShell 5.1.26100.9818"],
          ["Antimalware", "Microsoft Defender, real-time protection on, signatures 1.463.428.0"],
          ["Script Block Logging", "Enabled by policy"],
          ["Module Logging", "Enabled by policy for all modules"],
          ["Sysmon", "Installed; process creation (1) and termination (5) present in the data"],
          ["Security auditing", "Process creation 4688 enabled from platform Run 2 onward, without command lines"],
          ["Defender exclusion", "Test folder excluded from on-disk scanning"],
          ["ETW trace sessions", "None. AMSI and Kernel-Audit providers registered, no session started"]],
         [4.0, 11.2], "labconfig"),
        ("h3", "4.2.4 Data model"),
        ("p", "The platform stores everything in one SQLite database. {F:fig_er} shows the main tables. The unit "
              "of analysis is the execution: one experiment in one run, with a time window. Events are attributed "
              "to executions, observations summarise what each sensor saw of each execution, detections record "
              "rule matches with the identifiers of the supporting events, and outcomes hold the classification of "
              "each execution for each scope (a rule, a tier, a sensor or all rules combined). Analyses are "
              "immutable: a new analysis supersedes an old one and the old one is kept."),
        ("fig", "fig_er.png", "Main tables of the platform database and their relationships.", 14.5),
        ("p", "Raw event payloads stay in the original files. The events table holds a normalised projection and "
              "a pointer to the raw record (file and index), so the database can always be rebuilt from the run "
              "folders. Lab runs and emulated runs are never updated after ingestion; a run folder whose checksum "
              "has changed is refused."),
        ("h3", "4.2.5 Interface and API design"),
        ("p", "The dashboard is layered ({F:fig_api_layers}). The browser client calls only the JSON API. The API "
              "calls the arp package. Nothing in the client queries the database or holds a research number of its "
              "own; a test fails the build if a result figure is found hard-coded in the client. Lists that can "
              "grow are paginated on the server, sort keys are taken from a fixed list, and file downloads are "
              "confined to the results, rules, reports, documentation and configuration folders. Long operations "
              "run as background jobs that the client polls."),
        ("fig", "fig_api_layers.png", "Layers of the analysis platform.", 13.5),
        ("tab", "Groups of API endpoints under /api/v1.",
         ["Group", "Endpoints", "Purpose"],
         [["Catalogue", "/meta, /overview, /runs, /experiments, /sensors, /profiles, /lab-config", "Describe datasets, the experiment matrix and sensor status"],
          ["Telemetry", "/events, /events/export, /timeline, /correlation, /executions", "Browse, filter and export events; process trees and cross-sensor matches"],
          ["Detection", "/detections, /detection-matrix, /statistics", "Rule matches, outcomes and statistics for a dataset"],
          ["Rules", "/rules, /rules/<id>/source, /rules/test, /rules/convert", "Rule inventory, source, testing on fixtures, SIEM conversion"],
          ["Jobs and evidence", "/jobs, /evidence, /evidence/build, /evidence/verify, /reports, /download", "Pipeline jobs, evidence packages and report generation"],
          ["Live and system", "/live/*, /settings, /system, /notes", "Opt-in local collector, preferences, author notes"]],
         [2.6, 7.0, 5.6], "apigroups"),
        ("h3", "4.2.6 Processing pipeline"),
        ("p", "A pipeline job passes through ten recorded stages ({F:fig_pipeline}). The first five mirror the "
              "phases of a lab run; on the analysis host the execution stage replays recorded telemetry and "
              "executes nothing. The last five do the analysis. Each stage writes its status, duration and detail "
              "to the job record, so a failed job shows where it stopped."),
        ("fig", "fig_pipeline.png", "The ten stages of a pipeline job.", 14.5),
    ]),
    ("end", "4.3 Data collection and preprocessing", [
        ("h3", "4.3.1 Provenance classes"),
        ("p", "Every event, run and detection in the platform carries one of five provenance classes "
              "({F:fig_provenance}). Observed data was read from a Windows event channel on the lab VM. Synthetic "
              "data was fabricated, by the first harness for one experiment or by the platform for one profile, "
              "and is labelled. Derived data is an observed event after an emulation profile has transformed it. "
              "Live data comes from the optional collector that reads the local machine. Computed results are "
              "calculated from the others. A detection that rests only on a synthetic record is reported as such "
              "and left out of every rate."),
        ("fig", "fig_provenance.png", "Provenance classes used by the platform.", 14.5),
        ("h3", "4.3.2 Observation states and outcome classification"),
        ("p", "For each execution and sensor the platform records one of five states: observed, not observed, "
              "missing (the sensor was not collected), unverified (collection was attempted but cannot be "
              "confirmed) and not applicable. Only the first two say anything about the sensor. A rule can be "
              "scored for an execution only when every sensor it needs is in one of those two states "
              "({F:fig_outcome_states}). This rule exists because our first analysis counted missing telemetry "
              "as a failure to detect, which made sensors that had never been collected look ineffective."),
        ("fig", "fig_outcome_states.png", "From observation state to outcome classification.", 14.5),
        ("h3", "4.3.3 Platform experiment catalogue"),
        ("p", "The first harness ran 23 harmless experiments in five groups ({T:catalogue}). Group A holds benign "
              "controls, and any detection there is a false positive. Group B holds simulations that each "
              "reproduce one observable characteristic without disabling anything; B02, for example, changes the "
              "protection of a dummy memory region it allocated itself. Groups C, D and E were meant to compare "
              "sensors, detection logic and sensor contributions, but the harness took only inline counts for "
              "them and saved no events, so they cannot be scored. The ground-truth label of each experiment was "
              "set by the harness when it ran."),
        ("tab", "The 23 experiments of the platform dataset.",
         ["ID", "Name", "Truth", "What it does"],
         [["A01", "Benign PowerShell", "Negative", "Ordinary cmdlets"],
          ["A02", "Arithmetic script", "Negative", "A new benign script block"],
          ["A03", "Process launch and close", "Negative", "Starts and stops a child process"],
          ["A04", "Benign memory allocation", "Negative", "Add-Type compilation with a read-write allocation"],
          ["A05", "File I/O", "Negative", "Creates and reads a file"],
          ["B01", "Inert suspicious strings", "Positive", "Holds keyword strings in variables"],
          ["B02", "Protection change on a dummy region", "Positive", "Add-Type compilation, then a protection change on its own allocation"],
          ["B03", "Synthetic event injection", "Positive", "Writes a labelled synthetic record to a file"],
          ["B04", "Logging gap simulation", "Positive", "Waits idle; stops nothing"],
          ["B05", "AMSI keywords as strings", "Positive", "Holds AMSI function names as strings"],
          ["C01 to C05", "Sensor visibility probes", "Mixed", "Cmdlet, Add-Type, process launch, file creation, keyword strings; counts only"],
          ["D01 to D03", "Detection logic probes", "Mixed", "String match against behaviour, single against multiple sources, latency; counts only"],
          ["E01 to E05", "Single-sensor probes", "Positive", "A cmd.exe launch checked against one channel each; counts only"]],
         [1.9, 4.6, 1.7, 7.0], "catalogue"),
    ]),
    ("end", "4.4.3 Statistics", [
        ("h3", "4.4.4 Emulation profiles"),
        ("p", "Before the live campaign existed, the platform needed a safe way to ask how the detection result "
              "changes when the evidence changes. An emulation profile is a documented transformation of recorded "
              "telemetry, scored by the same rule engine. A profile can withhold a sensor, withhold script text, "
              "shift the timestamps of process events, relabel the host process name on derived events, add one "
              "labelled synthetic record, or switch the correlation strategy. It executes nothing and cannot "
              "produce or alter a command. {T:profiles} lists the five profiles."),
        ("tab", "Emulation profiles applied to platform Run 3.",
         ["Profile", "What changes", "Hypothesis"],
         [["VAR-A", "Nothing (identity replay)", "Replay reproduces every baseline outcome; a check on the emulator"],
          ["VAR-B", "Script text withheld from all content sensors", "Content rules cannot be evaluated, and process telemetry alone cannot separate the simulation from its benign control"],
          ["VAR-C", "Sysmon withheld", "Content detections unchanged; the cross-sensor rule becomes unevaluable"],
          ["VAR-D", "Process events shifted by 45 s, host relabelled, one synthetic record", "Each change alone removes the correlated and behavioural detections"],
          ["VAR-E", "Sysmon withheld, correlation also accepts Security 4688", "The second process source recovers the cross-sensor detection without a false positive"]],
         [1.8, 5.6, 7.8], "profiles"),
        ("p", "A profile result says how the rules respond to a change in their input. It says nothing about "
              "whether a real technique evades a product, and the platform labels profile runs as derived data so "
              "that the two cannot be confused."),
    ]),
    ("end", "4.6 Security considerations", [
        ("h2", "4.7 Threats to validity considered at design time"),
        ("p", "{T:validity} lists the threats we identified when designing the study and what we did about each. "
              "Section 7.3 reports the ones that materialised, including one we did not anticipate."),
        ("tab", "Threats to validity and planned mitigations.",
         ["Threat", "Type", "Mitigation"],
         [["Events from earlier activity counted as belonging to a run", "Internal", "RecordId snapshot before every run"],
          ["Asynchronous alerts arriving after collection", "Internal", "Two-second wait before reading the logs"],
          ["Result depends on one signature version", "External", "Record the signature version in the report"],
          ["Single host and configuration", "External", "Record the configuration; state the limit"],
          ["Random variation between runs", "Conclusion", "Three repetitions per variant"],
          ["Footprint metric hides differences between sources", "Construct", "Report per-source results beside the footprint"],
          ["Rules tuned to the data they are scored on", "Conclusion", "State that rates are in-sample; keep fixtures separate"]],
         [6.6, 2.0, 6.6], "validity"),
    ]),
]
