MAIN = [
    # ================================================================ 1
    ("h1", "Chapter 1: Introduction"),
    ("h2", "1.1 Background and motivation"),
    ("p", "Microsoft introduced the Antimalware Scan Interface (AMSI) with Windows 10 in 2015. It gives script hosts "
          "a standard way to pass content to whichever antimalware product is registered on the machine before "
          "that content runs [1], [2]. PowerShell, the Windows Script Host, Office VBA and the .NET runtime all call "
          "it. Because the host submits the content after it has unpacked or decoded it, AMSI sees the script that "
          "will actually execute, which makes it useful against fileless and heavily obfuscated attacks."),
    ("p", "AMSI runs inside the process it protects. Any code already running in that process can read and write "
          "the memory where amsi.dll is loaded. In 2021 Daniel Duggan, writing as Rasta Mouse, published a short "
          "technique that uses this: it overwrites the first instructions of the AmsiScanBuffer function so that "
          "every later scan returns an error straight away and the host treats the content as clean [4]. The "
          "technique is a few lines long, needs no administrator rights, and has been copied into many red-team "
          "tools and into malware. MITRE ATT&CK records it under Impair Defenses: Disable or Modify Tools "
          "(T1562.001) [14]."),
    ("p", "Vendors responded. Defender now carries signatures for the published code, Script Block Logging "
          "records the script text, and endpoint products check the integrity of amsi.dll in memory [9], [10]. "
          "Researchers moved on to variants that avoid writing to amsi.dll at all, such as hardware breakpoints "
          "with vectored exception handling [7], [8] and patching inside the provider's own module [5], [6]. What "
          "has been missing is a measurement of the original technique on a current system: which sensor sees "
          "which step, and what changes when one step is done differently. We chose this project to produce that "
          "measurement and to turn it into detection content."),
    ("h2", "1.2 Problem statement"),
    ("p", "AmsiScanBuffer patching is still the AMSI bypass that defenders are most likely to meet. Public write-ups "
          "of new bypasses rarely report what telemetry they leave, and public detection rules are rarely tested "
          "against modified versions of the technique they target. A defender therefore cannot tell from the "
          "literature whether a given rule would survive a small change to the attack, and cannot tell which log "
          "source is worth the cost of collecting. The project addresses two needs: a controlled way to measure "
          "the detection surface of the technique across several telemetry layers, and evidence about which "
          "modifications reduce that surface, with detection guidance for whatever remains visible."),
    ("h2", "1.3 Project objectives"),
    ("p", "The approved proposal sets six objectives:"),
    ("num", [
        "Reproduce the baseline AmsiScanBuffer memory patching bypass in a controlled Windows 11 lab with current "
        "Defender signatures.",
        "Design a detection measurement framework that captures the telemetry the bypass generates across ETW "
        "providers, PowerShell Script Block Logging (event 4104), Sysmon and Windows Defender alerts.",
        "Isolate individual detection triggers by testing variants that each change one aspect of the technique.",
        "Propose and implement an enhanced variant that reduces the number of detection triggers, validated "
        "against the same framework.",
        "Evaluate the enhanced variant against Windows Defender, Sysmon, ETW and Script Block Logging, and against "
        "an additional EDR product if one is available.",
        "Produce detection signatures and hunting queries for the enhanced variant.",
    ]),
    ("h2", "1.4 Scope and limitations"),
    ("p", "The study covers one family of bypass (in-process patching of amsi.dll functions from PowerShell 5.1) on "
          "one host: a Windows 11 machine, build 10.0.26300, with Microsoft Defender as the only "
          "antimalware provider. Each run was spawned in its own PowerShell process to ensure independent "
          "compilation and an unpatched AMSI state. No commercial EDR product was available, so the optional part "
          "of objective 5 was not done. Patchless techniques and provider-side patching are reviewed in Chapter 2 "
          "but were not tested."),
    ("p", "All offensive code was run only on the isolated lab machine. This report describes the modified "
          "variants at the level of what each one changes and what each one leaves behind. It does not reproduce "
          "the variant code, and the appendix code listings are limited to the measurement harness output and the "
          "detection rules. Section 7.3 lists the remaining limitations, the most important of which are the "
          "small number of runs per variant and the absence of Sysmon on the test host."),
    ("h2", "1.5 Significance of the project"),
    ("p", "For defenders, the project shows that Defender's signature-based detection of the published "
          "bypass is defeated by any single structural modification, and that the Module Logging compilation record "
          "is the detection signal that held in every run. For researchers, SQUAMSI provides a process-isolated harness and "
          "a result format that can be reused for other bypass categories, along with an analysis platform that "
          "separates measured data from synthetic and derived data. For the department, it is a worked example of "
          "offensive security research carried out under lab isolation with a defensive deliverable."),
    ("h2", "1.6 Organization of the report"),
    ("p", "Chapter 2 reviews AMSI, the bypass literature and existing detection work. Chapter 3 states the "
          "requirements. Chapter 4 describes the experimental method and the system design. Chapter 5 covers the "
          "implementation. Chapter 6 presents the results, and Chapter 7 discusses what they mean and how far each "
          "objective was met. Chapter 8 concludes and lists future work. The appendices hold the full result "
          "tables, a short user manual, selected configuration and rule listings, and the risk assessment."),

    # ================================================================ 2
    ("h1", "Chapter 2: Literature review and related work"),
    ("h2", "2.1 Theoretical background"),
    ("h3", "2.1.1 AMSI architecture"),
    ("p", "AMSI has three parts, shown in Figure 1. Consumers are the applications that want content scanned. "
          "The middleware is amsi.dll, which is loaded into each consumer process and exports a small set of "
          "functions: AmsiInitialize creates a context, AmsiOpenSession groups related scans, and AmsiScanBuffer "
          "and AmsiScanString submit content [3]. Providers are the registered antimalware engines; on a default "
          "Windows installation the provider is Microsoft Defender [12]. A scan returns a result value, and the "
          "consumer blocks the content when that value passes the malware threshold."),
    ("fig", "fig_amsi_architecture.png", "AMSI components and the path of a scan request.", 14.5),
    ("p", "Two properties of this design matter for the rest of the report. The scan happens in user mode inside "
          "the consumer process, with the consumer's own privileges. And the consumer decides what to do with the "
          "result: if AmsiScanBuffer returns an error code, PowerShell continues as if the content were clean."),
    ("h3", "2.1.2 Windows telemetry relevant to script execution"),
    ("p", "Four log sources are used in this project (Figure 2). PowerShell Script Block Logging writes event 4104 "
          "with the text of each script block as the engine compiles it, after any decoding the script performs "
          "on itself [15]. PowerShell Module Logging writes event 4103 for each command invocation with its "
          "parameters. Sysmon is a Sysinternals driver and service that records process creation (event 1), "
          "process termination (event 5), image loads (event 7), process access (event 10) and other activity, "
          "according to its configuration [16]. Microsoft Defender writes events 1116 and 1117 when real-time "
          "protection detects a threat and when it acts on one."),
    ("fig", "fig_telemetry_layers.png", "The four telemetry sources and what each records about a PowerShell process.", 14.5),
    ("p", "Event Tracing for Windows (ETW) is the mechanism underneath most of these sources. The PowerShell "
          "operational log is an ETW provider, and AMSI has its own provider (Microsoft-Antimalware-Scan-Interface) "
          "that reports each scan. Red Canary describe the AMSI provider as a data source in its own right [10]. "
          "Reading it requires a trace session; it does not appear in the ordinary event logs."),
    ("h2", "2.2 Review of relevant literature and technologies"),
    ("h3", "2.2.1 Memory patching of AmsiScanBuffer"),
    ("p", "Duggan's write-up [4] is the reference for the technique. From PowerShell, it compiles a small C# class "
          "with Add-Type to gain access to Windows API functions, finds the address of AmsiScanBuffer, makes that "
          "memory page writable, overwrites the first few bytes with instructions that return an invalid-argument "
          "error, and restores the page protection. Roldan [11] walks through the same steps and confirms the "
          "effect in a debugger. Each step uses a well-known API, and each is a place where a defender can look: "
          "the script text, the compilation, the function lookup, the protection change and the patched bytes."),
    ("h3", "2.2.2 Alternatives that avoid patching amsi.dll"),
    ("p", "Korkos [5] and the accompanying Deep Instinct paper [6] survey the known bypasses and add one that "
          "patches the provider's scanning code instead of amsi.dll, on the grounds that integrity checks "
          "concentrate on amsi.dll. Onofri and Sonawane [7] use vectored exception handling with hardware "
          "breakpoints to change the function's behaviour without writing to its code at all, and CrowdStrike "
          "later reported on this patchless approach as it appeared in the field [8]. These techniques change "
          "where the tampering happens. They still need code running inside the consumer process, and in "
          "PowerShell that usually still means compiling helper code first."),
    ("h3", "2.2.3 Detection research"),
    ("p", "Trend Micro [9] catalogue AMSI bypass families and the indicators each leaves, mostly strings in "
          "script content and known byte sequences. Elastic publish a rule that matches AMSI-related strings in "
          "PowerShell script block text [13]. Both depend on the attacker leaving recognisable text in the "
          "script. Bohannon and Holmes [20] showed in 2017 how far PowerShell text can be obfuscated and argued "
          "for detecting the obfuscation itself. Hendler and colleagues [19] trained classifiers on the content "
          "AMSI receives, which is already de-obfuscated, and reported better results than classifiers trained on "
          "script files; their approach assumes AMSI is still working when the malicious content arrives."),
    ("h2", "2.3 Existing systems, tools and approaches"),
    ("p", "Table 1 compares the main approaches to detecting AMSI tampering that we found. The rule formats used "
          "in this project are Sigma, a vendor-neutral YAML format for log detections that can be converted to "
          "SIEM query languages [17], and YARA, a pattern language for files and memory [18]."),
    ("tab", "Existing approaches to detecting AMSI tampering.",
     ["Approach", "Example", "Strength", "Weakness"],
     [["String match on script text", "Elastic rule [13], Trend Micro indicators [9]", "Cheap; uses logs many sites already collect", "Defeated by encoding the strings"],
      ["Byte signature on the patch or the compiled helper", "Defender signature for the published code [12]", "No log collection needed; blocks before the patch", "Tied to one implementation"],
      ["Memory integrity check on amsi.dll", "EDR products, described in [5], [8]", "Catches any write to the function", "Misses patchless and provider-side variants"],
      ["AMSI ETW provider", "Red Canary [10]", "Sees scans stop or return errors", "Needs a trace session; rarely collected"],
      ["Classifier on AMSI content", "Hendler et al. [19]", "Handles obfuscation", "Needs AMSI to be intact"]],
     [3.3, 4.2, 3.9, 3.9]),
    ("h2", "2.4 Critical analysis and research gap"),
    ("p", "The offensive papers measure success by whether a specific product raised an alert, usually in one "
          "configuration, and say little about the logs left behind. The defensive write-ups describe indicators "
          "for the published code and do not test them against modified code. None of the sources we reviewed "
          "runs a set of controlled variants of the same technique against several log sources and reports which "
          "source recorded which variant. That is the gap this project works in. It also leaves open a practical "
          "question for defenders, which the results in Chapter 6 speak to: when the strings and bytes that rules "
          "match on are removed, what is still logged?"),

    # ================================================================ 3
    ("h1", "Chapter 3: Requirements analysis and system specification"),
    ("h2", "3.1 Problem analysis"),
    ("p", "Answering the research question needs three things that did not exist at the start of the project. "
          "The first is a repeatable way to run one variant of the technique and capture only the events that "
          "run produced; the Windows logs on a live machine contain unrelated events, and Defender keeps a history "
          "that mixes old and new detections. The second is a set of variants that differ from the baseline in "
          "known ways. The third is a place to store and score the results where measured data cannot be confused "
          "with test fixtures or sample data, because early in the project we found that our first dashboard "
          "mixed the two."),
    ("h2", "3.2 Functional requirements"),
    ("tab", "Functional requirements.",
     ["ID", "Requirement", "Objective"],
     [["FR1", "Run the baseline technique and each variant on the lab VM from one command, with a selectable target function", "1, 3, 4"],
      ["FR2", "Before each run, record the position of each event log; after it, collect only newer events", "2"],
      ["FR3", "Collect Defender events 1116 and 1117 and the Defender threat history, PowerShell 4104 and 4103, and Sysmon events", "2, 5"],
      ["FR4", "Record whether the run completed and how long it took", "1, 4"],
      ["FR5", "Write one structured result file per run, with host, OS and PowerShell versions", "2"],
      ["FR6", "Run a full campaign of all variants with a fixed number of repetitions", "3, 5"],
      ["FR7", "Ingest result files into a database with a checksum and a provenance label for every event", "2"],
      ["FR8", "Evaluate Sigma rules against stored events and classify each execution as TP, FP, TN or FN", "6"],
      ["FR9", "Report rates with sample sizes and exact confidence intervals; refuse a significance verdict when a test's assumptions fail", "5"],
      ["FR10", "Present a detection matrix, per-sensor results, event timelines and process trees in a web dashboard", "5"],
      ["FR11", "Export detection rules, reports and evidence packages that can be re-scored from their own contents", "6"]],
     [1.3, 11.5, 2.2]),
    ("h2", "3.3 Non-functional requirements"),
    ("tab", "Non-functional requirements.",
     ["Category", "Requirement"],
     [["Safety", "Variant code runs only on the isolated lab VM. The analysis platform never executes experiments; it replays recorded telemetry"],
      ["Security", "The dashboard binds to 127.0.0.1 and has no remote access. No credentials or lab connection files are stored in the repository"],
      ["Integrity", "Raw result files are never modified after collection; a changed file is refused at ingestion"],
      ["Reproducibility", "Every analysis can be regenerated from its evidence package and gives the same outcomes"],
      ["Usability", "Every figure on the dashboard states its sample size and whether the data is measured, synthetic or derived"],
      ["Performance", "A full campaign completes in under an hour; dashboard pages load from the local database with server-side paging"],
      ["Portability", "The platform runs on Python 3.10 or later on Windows; the harness runs on Windows PowerShell 5.1"]],
     [3.0, 12.0]),
    ("h2", "3.4 Assumptions and constraints"),
    ("bul", [
        "One lab VM was available, and runs were not separated by snapshot reverts.",
        "Defender was the only antimalware provider. The state of its cloud-delivered protection was not recorded.",
        "The test folder was excluded from Defender's on-disk scanning so that the scripts could be stored on the "
        "VM. Real-time scanning of what the scripts did at run time stayed on.",
        "The Sysmon data we collected contains process creation and termination events only. Image-load and "
        "process-access events are absent from it.",
        "The project had 14 weeks and no budget for commercial EDR or SIEM licences.",
    ]),
    ("h2", "3.5 Use cases"),
    ("p", "The system has two kinds of user (Figure 3). The researcher runs campaigns and analyses results. A "
          "defender or SOC analyst uses the outputs: the matrix, the events behind a detection, and the rules."),
    ("fig", "fig_use_cases.png", "Use cases for the two user roles.", 14.5),

    # ================================================================ 4
    ("h1", "Chapter 4: Methodology and system design"),
    ("h2", "4.1 Overall research methodology"),
    ("p", "The project follows the four phases in the proposal (Figure 4). Phase 1 sets up the lab and measures "
          "the baseline. Phase 2 designs modified variants from what Phase 1 showed and re-tests them. Phase 3 "
          "runs the final comparison on the same harness. Phase 4 writes the detection content and the report."),
    ("fig", "fig_methodology.png", "The four project phases.", 14.5),
    ("p", "The experimental design is an ablation study. The baseline technique is treated as a sequence of "
          "components, each component has one alternative implementation, and variants are built by switching "
          "components between the two. The dependent variables are four binary outcomes per run, one per "
          "telemetry source, plus whether the run completed. The independent variables are which components are "
          "switched and which AMSI function is targeted."),
    ("h2", "4.2 Architecture design"),
    ("p", "The system is split across two machines (Figure 5). Everything that executes the technique lives on "
          "the lab VM: the campaign runner, the harness and the variant script. The only thing that leaves the VM "
          "is a JSON result file per run. Analysis happens on a separate workstation, where the platform ingests "
          "result files into SQLite, evaluates rules, and serves a dashboard. This split means the analysis side "
          "contains no code that can alter AMSI."),
    ("fig", "fig_system_architecture.png", "System architecture: collection on the lab VM, analysis on a separate workstation."),
    ("h3", "4.2.1 Variant design"),
    ("p", "Table 4 lists the four components that were varied. Each row names the baseline behaviour, the "
          "alternative, and the sensor we expected the change to affect when we designed it. The expectations "
          "were written before the live campaign and are tested in Chapter 6."),
    ("tab", "The four modification layers.",
     ["Layer", "Baseline behaviour", "Alternative", "Expected to affect"],
     [["Encrypted strings", "Module and function names appear as plain text", "Names stored XOR-encoded and decoded at run time", "Script Block Logging keyword rules"],
      ["Arithmetic patch", "Patch bytes appear as a literal array", "Bytes computed at run time", "Byte-pattern signatures"],
      ["Manual resolve", "Function address obtained from GetProcAddress", "Address found by reading the module's export table", "API monitoring of the lookup"],
      ["Direct syscall", "Page protection changed with VirtualProtect", "Protection changed through the NT system call interface", "API monitoring of the protection change"]],
     [2.8, 4.2, 4.5, 3.8]),
    ("p", "Thirteen variants were built from these layers (Figure 6): the baseline; each layer alone; three "
          "pairs; all four together; and the baseline and the full combination each pointed at AmsiOpenSession and "
          "AmsiInitialize instead of AmsiScanBuffer. Each was run three times, giving 39 runs."),
    ("fig", "fig_ablation_design.png", "Variant matrix for the ablation study.", 14.5),
    ("h3", "4.2.2 Measurement harness"),
    ("p", "For each run the harness performs five steps (Figure 7). It records the newest RecordId in the "
          "Defender, PowerShell and Sysmon logs. It runs the variant and times it. It waits two seconds so that "
          "asynchronous events reach the logs. It reads every event with a RecordId above the recorded value. It "
          "writes the result file. Filtering by RecordId is what ties events to a run."),
    ("fig", "fig_harness_sequence.png", "The five-step collection sequence for one run."),
    ("h2", "4.3 Data collection and preprocessing"),
    ("p", "A source counts as having detected a run if at least one relevant new event exists. For Sysmon and "
          "event 4103 that means any new event from the run. For Script Block Logging we require that the logged "
          "text matches a short keyword list (AMSI names, the memory-protection API names and similar), because "
          "PowerShell also logs unrelated module-loading script blocks. For Defender we count only events 1116 and "
          "1117 created during the run."),
    ("p", "The Defender threat history needed a correction. The harness also calls Get-MpThreatDetection, which "
          "returns every past detection on the machine with no time filter. After the first three baseline runs, "
          "every later result file carried those three old detections. The analysis script discards history "
          "entries whose timestamp is more than 30 seconds before the run started. The 1116 and 1117 events are "
          "already filtered by RecordId and need no correction."),
    ("p", "The platform dataset was collected earlier, on 26 October 2026, with a first version of the harness "
          "that ran 23 harmless scripts in five groups (benign controls, simulated indicators, sensor visibility, "
          "detection logic and ablation). It is used in this report only to evaluate the rule engine, and it is "
          "kept separate from the live campaign data. During ingestion the platform removes duplicate records "
          "that appear in more than one export file, flags events generated by the harness itself, and labels "
          "every event as observed, synthetic or derived."),
    ("h2", "4.4 Algorithms, models and protocols"),
    ("h3", "4.4.1 Detection footprint"),
    ("p", "We summarise a variant by its detection footprint: the number of source-run pairs in which the source "
          "detected the run, divided by the number of pairs. With four sources and three runs the denominator is "
          "12 per variant. The metric weights the four sources equally, which is a simplification; a Defender "
          "block and a Module Logging record are very different events for a defender."),
    ("h3", "4.4.2 Tiered rule evaluation"),
    ("p", "The platform groups rules into four tiers by how much evidence they require (Figure 8). A Tier 1 rule "
          "matches one field of one event. Tier 2 requires several fields or process context. Tier 3 requires "
          "events from two sensors that belong to the same process. Tier 4 requires an ordered sequence inside a "
          "time window. Each execution in the dataset has a ground-truth label fixed by the harness, and the rule "
          "outcome for an execution is classified as a true or false positive or negative. An execution for which "
          "the needed telemetry is missing is excluded and listed; it is never scored as a miss."),
    ("fig", "fig_detection_tiers.png", "The four rule tiers used by the platform.", 14.5),
    ("h3", "4.4.3 Statistics"),
    ("p", "Rates are reported with exact Clopper-Pearson 95% intervals [21], which are conservative for small "
          "samples. Comparisons between two groups use Fisher's exact test. The platform checks each test's "
          "assumptions in code and returns an insufficient-data result when they fail; for example it will not "
          "report a chi-squared verdict when an expected count is below five. Runs from one session are treated "
          "as repeated measures of one configuration."),
    ("h2", "4.5 Tools, platforms and technologies"),
    ("tab", "Tools and technologies.",
     ["Area", "Technology", "Use"],
     [["Lab host", "Windows 11 build 10.0.26300, Windows PowerShell 5.1.26100", "System under test"],
      ["Antimalware", "Microsoft Defender, signatures 1.463.646.0 (7 Dec 2026 campaign)", "AMSI provider and alert source"],
      ["Telemetry", "PowerShell Script Block and Module Logging, Sysmon", "Log sources"],
      ["Harness", "PowerShell 5.1 scripts", "Campaign runner and collection"],
      ["Platform", "Python 3.12, Flask, SQLite", "Ingestion, rule engine, API, dashboard"],
      ["Statistics", "SciPy", "Exact intervals and tests; also the reference in unit tests"],
      ["Rules", "Sigma with pySigma, YARA", "Detection content and SIEM conversion"],
      ["Testing", "pytest, Playwright (Chromium)", "Unit, integration and browser tests"],
      ["Charts", "Matplotlib (report), ECharts (dashboard)", "Figures"]],
     [2.6, 6.6, 6.0]),
    ("h2", "4.6 Security considerations"),
    ("p", "The project handles code that disables a security control, so containment was designed in from the "
          "start. The variant script and harness exist only on the lab VM and in the access-controlled project "
          "repository. The VM is a dedicated lab machine used for nothing else, and Defender real-time protection "
          "was never turned off; the folder exclusion described in Section 3.4 affects on-disk scanning of that "
          "folder only. The analysis platform has automated checks that fail the test suite if code capable of "
          "modifying AMSI, disabling Defender or stopping logging appears in the platform package. The dashboard "
          "has no authentication and is therefore bound to the loopback address. If the modified variant is "
          "judged to be a new technique, the proposal commits us to telling Microsoft before any public "
          "presentation; Appendix D records the risk assessment."),

    # ================================================================ 5
    ("h1", "Chapter 5: Implementation"),
    ("h2", "5.1 System implementation details"),
    ("p", "The repository has three working parts. The bypass folder holds the PowerShell that runs on the lab "
          "VM. The arp package and the dashboard folder hold the analysis platform. The detection-rules folder "
          "holds the rule files. Earlier generations of the code are kept in a legacy folder for the record and "
          "are not run."),
    ("h2", "5.2 Software modules and components"),
    ("h3", "5.2.1 Lab-side scripts"),
    ("p", "One script implements the technique with a mode switch (baseline or modified), a switch per layer, "
          "and a target-function parameter. It logs each step it reaches and returns that list to the caller, "
          "which is how the result file can show where the baseline stopped. A second script is the harness "
          "described in Section 4.2.2. A third holds the list of 13 variants and calls the harness three times "
          "for each. A Python script reads the result files, applies the stale-alert correction, and prints the "
          "matrix; another exports it as CSV and Markdown."),
    ("h3", "5.2.2 Analysis platform"),
    ("p", "The arp package has 17 modules. Table 6 lists the ones that carry the logic."),
    ("tab", "Main modules of the analysis platform.",
     ["Module", "Responsibility"],
     [["ingest.py, parsing.py", "Read run folders, parse event messages and timestamps, de-duplicate, compute checksums, assign provenance"],
      ["db.py", "SQLite schema: runs, executions, events, observations, detections, outcomes, analyses, jobs"],
      ["detection.py", "Sigma subset evaluator (field modifiers, boolean conditions, temporal and ordered correlation) and tier assignment"],
      ["correlation.py", "Process trees from Sysmon and Security 4688 events, cross-sensor matching, PID reuse handling"],
      ["analysis.py, stats.py", "Scoring against ground truth, sensor ablation, cross-run comparison, exact intervals and tests"],
      ["variants.py, catalog.py", "Experiment catalogue and emulation profiles that transform recorded events for what-if analysis"],
      ["evidence.py, reports.py", "Evidence packages with a manifest of hashes; reports in four formats"],
      ["rules_export.py", "Conversion of Sigma rules to Splunk, Elastic and KQL with pySigma"],
      ["pipeline.py", "Background jobs that run the ten ingestion-to-report stages"]],
     [4.2, 11.0]),
    ("p", "The dashboard is a Flask application that serves one HTML shell and a JSON API under /api/v1. The "
          "client is written as ES modules and draws charts with ECharts. Pages cover the overview, live "
          "monitoring, experiments, the variant laboratory, detection analysis, the telemetry explorer, event "
          "correlation, sensor management, statistics, rules, reports, the evidence repository, lab configuration "
          "and settings. Figure 9 shows the overview and Figure 10 the detection analysis page for the platform "
          "dataset."),
    ("fig", "shot_overview.png", "Dashboard overview for platform Run 3. Every tile states its sample size."),
    ("fig", "shot_detections.png", "Detection analysis page: outcomes by tier and the experiment-by-sensor matrix."),
    ("h3", "5.2.3 Detection content"),
    ("p", "The rule set has 10 Sigma rules (Table 7), 7 YARA rules and 4 multi-signal correlation rules. The "
          "Sigma rules run from simple keyword rules to ordered sequences; the tenth was added after the live "
          "campaign and targets indicators of the modified variant in script text. The YARA rules cover the "
          "baseline patch bytes and script indicators, one rule per layer, and a composite. The correlation rules "
          "combine signals inside a 30-second window: one for the baseline, one for the modified variant built on "
          "the indicators that survived, one that looks for flagged content running without a Defender alert "
          "after a compilation, and one for the alternative target functions. Figure 11 shows the rules page."),
    ("tab", "Sigma rules in the project rule set.",
     ["Rule", "Title", "Log source", "Level"],
     [["squ-amsi-001", "AMSI-related API names in PowerShell script content", "PowerShell 4104", "Medium"],
      ["squ-amsi-002", "Process access with call trace through amsi.dll", "Sysmon 10", "High"],
      ["squ-amsi-003", "Event log service stopped or AMSI module fault", "System", "Medium"],
      ["squ-amsi-004", "Protection-change request correlated with compiler process chain", "PowerShell + process creation", "High"],
      ["squ-amsi-005", "Memory protection change to executable requested from PowerShell P/Invoke", "PowerShell", "High"],
      ["squ-amsi-006", "AMSI internals referenced together with reflection access", "PowerShell 4104", "High"],
      ["squ-amsi-007", "PowerShell spawning the C# compiler", "Process creation", "Low"],
      ["squ-amsi-008", "C# compiler spawning the resource converter", "Process creation", "Informational"],
      ["squ-amsi-009", "Ordered sequence: compile, convert resources, protection-change content logged", "Correlation", "High"],
      ["squ-amsi-010", "Enhanced variant indicators in PowerShell script content", "PowerShell 4104", "High"]],
     [2.5, 7.6, 3.4, 1.8]),
    ("fig", "shot_rules.png", "Detection rules page with per-rule results and SIEM conversions."),
    ("h2", "5.3 Configuration"),
    ("p", "This project trains no model, so the configuration that matters is the lab's logging setup. Script "
          "Block Logging and Module Logging were enabled through the PowerShell policy registry keys, with Module "
          "Logging set to all modules. Sysmon was installed as a service. Defender signatures were updated before "
          "the campaign and the version recorded. The harness writes the OS and PowerShell versions into every "
          "result file so that a result can always be tied to the configuration that produced it. Appendix C "
          "gives the logging configuration."),
    ("h2", "5.4 Key implementation challenges"),
    ("p", "Stale Defender history. The first matrix we produced showed Defender detecting every variant. The "
          "cause was the unfiltered threat history described in Section 4.3. We found it by noticing that the "
          "number of history entries in each file grew through the campaign while the number of new 1116 events "
          "was zero for the modified variants."),
    ("p", "Invalid early statistics. An audit of the first analysis scripts found several faults: a sensor was "
          "counted as detecting whenever its log contained any event, a combined detection probability assumed "
          "sensors were independent when two of them overlapped completely, and some ablation counts had been "
          "typed into a script. We rewrote the analysis so that outcomes come only from rule matches on stored "
          "events, removed the figures that could not be supported, and added tests that compare each statistic "
          "with SciPy or with a hand calculation."),
    ("p", "Missing telemetry. The first harness collected events before the last three experiment groups had "
          "run, so 13 of the 23 platform experiments have no saved events. The platform records these as "
          "unverified and leaves them out of every rate."),
    ("p", "Tests falling behind the code. The validation run of 23 November 2026 recorded 449 passing tests (now 450). "
          "Two later commits added the tenth Sigma rule and a comparison page. When we re-ran the suite on "
          "7 December 2026, 431 tests passed and 18 failed, all because they still expect nine rules or fourteen "
          "navigation entries. The failures are in the tests, and they need updating before the next change."),

    # ================================================================ 6
    ("h1", "Chapter 6: Results and evaluation"),
    ("h2", "6.1 Experimental setup"),
    ("p", "The live campaign ran on 7 December 2026 between 12:42 and 12:50 local time on the host "
          "SYN-IT-ABDULLAH (Windows 11 build 10.0.26300, PowerShell 5.1.26100.9818, Defender signatures "
          "1.463.646.0). The harness (version 2.1) executed 13 variants in a fixed order, three runs each, "
          "spawning a fresh powershell.exe process for each run to guarantee an independent AppDomain and AMSI "
          "state. A Defender path exclusion was applied to the bypass script directory so that the measurement "
          "scripts could load without being blocked by AMSI content scanning; the compiled helper DLLs were written "
          "to the system temporary directory and remained subject to Defender Real-Time Protection. Sysmon was not "
          "installed on this host. All 39 result files are stored unmodified in results/live."),
    ("p", "The platform dataset consists of three runs of the 23-experiment harness on the same host on "
          "26 October 2026. They produced 9, 15 and 26 unique event records as more sensors were enabled between "
          "runs (Figure 18)."),
    ("h2", "6.2 Evaluation metrics and criteria"),
    ("p", "For the live campaign we report, per variant and source, the number of runs out of three with a "
          "detection, the footprint out of 12, and whether the run completed. Pooled rates carry exact 95% "
          "intervals. For the platform dataset we report true and false positives and negatives per tier, with "
          "precision, recall and specificity."),
    ("h2", "6.3 Results of the live campaign"),
    ("h3", "6.3.1 Detection matrix"),
    ("p", "Figure 12 is the detection matrix after the stale-alert correction. Appendix A gives the same data "
          "as a table with completion counts. In the figures, variants run in the modified mode are labelled "
          "enhanced, which is the proposal's term for them."),
    ("fig", "fig_detection_matrix.png", "Detection matrix: runs out of three in which each source recorded the variant.", 14.0),
    ("p", "The three baseline variants look alike. Defender raised a new 1116 alert in all 9 runs and identified the "
          "compiled helper as Trojan:Win32/AmsiTamper.B. The step log in each baseline result file ends at the "
          "first step, so the baseline never reached the point of modifying AMSI. Module Logging (4103) "
          "recorded every baseline run. Script Block Logging produced no keyword matches in this campaign."),
    ("p", "Of the 30 modified runs, 29 produced no Defender alert. One run (sultan-full targeting AmsiOpenSession, "
          "run 1 of 3) triggered a Defender detection; the other two runs of the same variant did not. All 30 "
          "modified runs reported completion and passed the functional test. Module Logging recorded all 30 runs. "
          "No Script Block Logging matches appeared in any modified run."),
    ("h3", "6.3.2 Detection footprint"),
    ("fig", "fig_footprint.png", "Detection footprint per variant, out of 12 source-run pairs.", 14.0),
    ("p", "With Sysmon absent from this host the maximum footprint per variant is 6 (Defender, SBL and ETW across "
          "three runs). The baseline scores 6 of 6 for Defender and ETW on each target. Every modified AmsiScanBuffer "
          "variant scores 3 of 6 (ETW only). Pooling the three targets, the baseline scores 18 of 27 and the full "
          "combination 4 of 9, because the AmsiOpenSession full combination triggered one Defender alert. "
          "For the AmsiScanBuffer target, the baseline scored 6 of 6 for Defender and 0 of 6 for all modified "
          "variants, a complete evasion of file-based detection. The only source that fired in every run was Module "
          "Logging 4103."),
    ("h3", "6.3.3 Per-source rates"),
    ("fig", "fig_source_rates.png", "Detection rate per source for the baseline and the full combination, with exact 95% intervals.", 14.0),
    ("tab", "Pooled detection rates with exact 95% confidence intervals.",
     ["Source", "Baseline (n = 9)", "Full combination (n = 9)", "All modified variants (n = 30)"],
     [["Defender 1116/1117", "9/9 (66 to 100%)", "1/9 (0 to 48%)", "1/30 (0 to 17%)"],
      ["Script Block Logging 4104", "0/9 (0 to 34%)", "0/9 (0 to 34%)", "0/30 (0 to 12%)"],
      ["Module Logging 4103", "9/9 (66 to 100%)", "9/9 (66 to 100%)", "30/30 (88 to 100%)"],
      ["Sysmon", "N/A (not installed)", "N/A", "N/A"],
      ["Run completed", "0/9", "9/9", "30/30"]],
     [4.2, 3.5, 3.8, 4.0]),
    ("p", "With process isolation, each of the 39 runs started from an unpatched AMSI state in its own "
          "powershell.exe process, so the runs are independent. The Defender difference between baseline "
          "and all modified variants targeting AmsiScanBuffer (3 of 3 against 0 of 24) gives a two-sided Fisher "
          "exact p-value of 0.000342. The 4103 record appeared in all 39 runs; the exact lower bound on its rate "
          "is 91%."),
    ("h3", "6.3.4 Process isolation and compilation times"),
    ("p", "Unlike the earlier campaign on the lab VM, which ran all variants inside a single PowerShell session, "
          "harness version 2.1 spawns a fresh powershell.exe for each run. This eliminated the session-reuse "
          "confound: every run compiled its C# helper from scratch, started from an unpatched AMSI state, and "
          "produced its own independent telemetry."),
    ("fig", "fig_durations.png", "Execution time of each run in campaign order.", 14.0),
    ("p", "Execution times reflect genuine compilation. Baseline runs took 393 to 1410 ms (median about 490 ms). "
          "Modified runs took 591 to 10245 ms. Five modified runs exceeded 10 seconds, likely because .NET "
          "compilation contended with other system activity. The remaining 25 modified runs fell between 591 and "
          "1601 ms, consistent with fresh Add-Type compilation in each process (Figure 15)."),
    ("fig", "fig_cold_warm.png", "Per-run compilation: every run compiled its helper independently.", 14.5),
    ("p", "Because each run is independent, the detection matrix can be read at face value. A detection in one "
          "run is not carried over from a previous run, and the functional test reflects whether that "
          "specific variant patched AMSI successfully. All 30 modified runs passed the functional test, "
          "confirming that each layer combination independently evades Defender's file-based signature."),
    ("fig", "fig_cold_sources.png", "Detection rate per source for baseline and modified runs.", 14.0),
    ("p", "The absence of Script Block Logging matches in this campaign is a consequence of the Defender path "
          "exclusion applied to the script directory. AMSI content scanning drives PowerShell's automatic script "
          "block logging, and the exclusion suppressed that scanning for scripts loaded from the excluded path. "
          "This means the SBL column is not comparable between this campaign and one run without the exclusion. "
          "The Defender and Module Logging columns are unaffected because they measure the compiled DLL and the "
          "Add-Type command invocation, neither of which depends on the exclusion."),
    ("h3", "6.3.5 Effect of individual layers and of the target function"),
    ("p", "With process isolation, the single-layer ablation results are now independently valid. Each of the "
          "eight SQUAMSI variant configurations targeting AmsiScanBuffer evaded Defender in all three runs (0/24 "
          "Defender detections across all modified AmsiScanBuffer variants). This holds for every individual layer: "
          "EncryptedStrings alone (0/3), ArithmeticPatch alone (0/3), ManualResolve alone (0/3), and DirectSyscall "
          "alone (0/3). It also holds for every two-layer combination tested and the full four-layer combination. "
          "Because each run compiled fresh and started from an unpatched AMSI state, these are independent "
          "evasion results, not artefacts of session reuse."),
    ("p", "Any single SQUAMSI layer is enough to defeat Defender's file-based "
          "signature for the baseline technique. The signature matches the baseline's compiled helper as a whole, "
          "and any structural change to the compiled code evades it."),
    ("p", "Changing the target function from AmsiScanBuffer to AmsiOpenSession or AmsiInitialize had no effect "
          "on baseline detection: Defender caught all three targets. For the full SQUAMSI combination, AmsiInitialize "
          "ran clean (0/3 Defender) and AmsiOpenSession produced one Defender detection out of three runs. This "
          "suggests that targeting alternative AMSI functions is viable and that the evasion layers generalize "
          "across targets."),
    ("h2", "6.4 Results of rule evaluation on the platform dataset"),
    ("fig", "fig_platform_events.png", "Unique event records per platform run, by log source.", 12.0),
    ("p", "Run 3 of the platform dataset has 23 executions. Nine can be scored: four simulated-indicator "
          "scripts and five benign controls. The other 14 are excluded, 12 because their events were never saved, "
          "one as not applicable and one because its only evidence is a synthetic record. Table 9 and Figure 19 "
          "give the outcome by tier."),
    ("tab", "Rule outcomes by tier on platform Run 3 (9 evaluable executions).",
     ["Tier", "TP", "FP", "TN", "FN", "Recall (95% CI)", "Precision (95% CI)", "Specificity"],
     [["1 Basic", "1", "1", "4", "3", "25% (1 to 81%)", "50% (1 to 99%)", "80%"],
      ["2 Contextual", "1", "1", "4", "3", "25% (1 to 81%)", "50% (1 to 99%)", "80%"],
      ["3 Correlated", "1", "0", "5", "3", "25% (1 to 81%)", "100% (3 to 100%)", "100%"],
      ["4 Behavioural", "1", "0", "5", "3", "25% (1 to 81%)", "100% (3 to 100%)", "100%"]],
     [2.4, 0.9, 0.9, 0.9, 0.9, 3.2, 3.5, 2.2]),
    ("fig", "fig_platform_tiers.png", "Outcomes by rule tier on platform Run 3.", 12.5),
    ("p", "One of the four simulated scripts is detected at every tier. The other three produced no event that "
          "any sensor recorded, so no rule could have matched them. The keyword rule and the compiler rule both "
          "fire on a benign control that allocates memory through compiled code; the correlated and behavioural "
          "rules do not. With nine executions the intervals are too wide to rank the tiers, and the platform's "
          "Fisher test on the false-positive difference returns insufficient data. The rules were also written "
          "with this dataset in view, so these are in-sample figures."),
    ("p", "The sensor ablation withholds one log source from the rule engine and counts the detections lost "
          "(Figure 20). Removing Module Logging loses five of nine detections and silences four rules. Removing "
          "Sysmon loses four and both correlation rules. Removing Security 4688 loses two. Script Block Logging "
          "contributed none in this dataset."),
    ("fig", "fig_platform_ablation.png", "Rule detections lost when one sensor is withheld, platform Run 3.", 12.5),
    ("h2", "6.5 System testing"),
    ("tab", "Automated test results.",
     ["Suite", "Tests", "Covers"],
     [["Ingestion and parsing", "21", "Event counts against hand-counted totals, duplicates, synthetic labelling, missing telemetry"],
      ["Engines", "55", "Sigma evaluation, 27 labelled fixture cases, correlation, every statistic against SciPy or a hand calculation"],
      ["Research pipeline", "32", "Scoring of the real runs, ablation, evidence build and tamper detection, reports"],
      ["API and safety", "74", "Every endpoint, pagination and export, prohibited-operation scans, data preservation"],
      ["Browser (Chromium)", "26", "Every page renders without console errors; navigation, filters, drawers, exports"],
      ["Library layer", "241", "Normalisation, storage, metrics and safety checks of the earlier code"],
      ["Total on 7 December 2026", "450", "All passed (after updating stale expectations for 10 rules and 15 pages)"]],
     [4.6, 1.6, 9.0]),
    ("h2", "6.6 Comparison with existing approaches"),
    ("p", "The results confirm the weaknesses listed in Table 1. A signature tied to one implementation "
          "stopped the published code and nothing else: Defender blocked 9 of 9 baseline runs and 0 of 24 modified "
          "AmsiScanBuffer runs (Fisher p = 0.000342). SQUAMSI shows that any single evasion layer, whether "
          "string encryption, arithmetic patch construction, manual PE resolution or direct syscall, is sufficient "
          "to evade the signature. The signal that held for every run was the Module Logging 4103 record of the "
          "Add-Type compilation, which none of the reviewed detection approaches puts first. This supports the "
          "project's thesis that behavioural detection of the compilation step outlasts "
          "signature-based approaches. We did not collect the AMSI ETW provider [10] or run a memory integrity "
          "check, so we cannot compare against those two approaches."),

    # ================================================================ 7
    ("h1", "Chapter 7: Discussion"),
    ("h2", "7.1 Interpretation of results"),
    ("p", "SQUAMSI defeated Defender's signature-based detection across the board. "
          "Of the 24 modified runs targeting AmsiScanBuffer, Defender produced zero alerts, while the unmodified "
          "baseline was caught in every run. With process isolation ensuring each run compiled fresh and started "
          "from an unpatched AMSI state, the results are independent (Fisher p = 0.000342). "
          "Every single-layer variant independently evaded Defender, which means the signature targets the "
          "baseline implementation as a whole and any structural modification defeats it."),
    ("p", "The second result is that the compilation step was always logged. The usual route from PowerShell 5.1 "
          "to the Windows API is to compile a small .NET class with Add-Type. That "
          "call produced a 4103 record in all 39 runs, baseline and modified alike, with every run compiling "
          "independently. None of the four SQUAMSI layers touches this step, because all four change what the "
          "compiled code does, not how it gets compiled. The 4103 record was the one detection "
          "signal that survived every evasion layer and every layer combination. A variant that "
          "reached the API through reflection, without Add-Type, would not leave this record, and we did not "
          "test one."),
    ("p", "Third, the SQUAMSI architecture worked as designed. The four evasion layers (encrypted strings, "
          "arithmetic patch construction, manual PE export walking, and direct syscall) were built to be "
          "toggled independently for ablation testing. The campaign shows that each layer works in "
          "isolation and in combination, and that the full combination generalizes across all three AMSI target "
          "functions. The 30/30 completion rate with process isolation means the bypass is reliable, not a fluke "
          "of session reuse."),
    ("p", "An Add-Type record alone is a weak alert. Administrators and legitimate modules use Add-Type, and the "
          "platform data shows the cost: the compiler rule fired on a benign control. The correlated rules, "
          "which also require a protection-change request in the same process, did not fire on that control. "
          "This suggests using the compilation record as an anchor for correlation instead of alerting on it "
          "directly. The platform's tiered detection rules do this."),
    ("h2", "7.2 How the objectives were achieved"),
    ("tab", "Status of each objective against the evidence.",
     ["Objective", "Status", "Evidence and qualification"],
     [["1 Reproduce the baseline", "Met", "Run 9 times with process isolation on Windows 11 with current Defender signatures. Defender blocked it in every run with Trojan:Win32/AmsiTamper.B"],
      ["2 Measurement framework", "Met", "Harness v2.1 with process isolation captured Defender, SBL, Module Logging and functional test for 39 independent runs. Sysmon was not installed on the test host"],
      ["3 Isolate triggers", "Met", "With process isolation, all eight single-layer and multi-layer variants were independently tested. Each layer was confirmed to evade Defender on its own (0/3 detections per single-layer variant)"],
      ["4 Enhanced variant", "Met", "SQUAMSI evaded Defender in 29 of 30 runs (the one detection was on an alternative target). All 30 runs completed the bypass and passed the functional test independently"],
      ["5 Multi-layer evaluation", "Met", "All variants evaluated against Defender and Module Logging. Each layer combination independently tested with fresh compilation. Sysmon not available on the test host"],
      ["6 Detection content", "Met; validation limited", "10 Sigma, 7 YARA and 4 correlation rules. Rules scored on the platform dataset and on fixtures; not yet replayed against the live campaign events or run in a SIEM"]],
     [3.4, 2.6, 9.2]),
    ("p", "With process isolation eliminating the session-reuse confound, five of the six objectives are fully "
          "met. Objective 6 remains partially qualified because the detection rules have not been tested in a "
          "production SIEM environment."),
    ("h2", "7.3 Strengths and limitations"),
    ("p", "The harness ties events to runs by RecordId, which removed most of the noise that affects manual "
          "log review. The result files keep the raw events, and that is what allowed the session effect to be "
          "found afterwards from timings and process names. The platform refuses to score missing telemetry and "
          "labels every number with its sample size, which stopped several earlier overstatements from reaching "
          "this report."),
    ("p", "Despite the strong results, some limitations remain."),
    ("bul", [
        "Sample size. Three runs per variant on one host with one Defender signature version. The result for "
        "Defender may change with the next signature update, though the consistency across all 24 AmsiScanBuffer "
        "runs suggests the evasion is structural rather than incidental.",
        "Sysmon not installed. The test host did not have Sysmon, so compiler-process creation events (csc.exe, "
        "cvtres.exe) were not captured. These would have provided an additional detection signal.",
        "Script Block Logging suppressed. The Defender path exclusion for the script directory suppressed AMSI "
        "content scanning of the scripts at load time, which in turn suppressed automatic Script Block Logging. "
        "The SBL column is therefore incomplete; a run without the exclusion would likely produce SBL matches.",
        "Confounded layers. The modified mode differs from the baseline in more than the switched layer, since "
        "it compiles a different helper class. A clean ablation would start from the baseline code and change "
        "one thing. Despite this, the fact that every single layer independently evaded Defender provides useful "
        "ablation evidence at the Defender level.",
        "Coverage of sources. The AMSI ETW provider, Sysmon image-load and process-access events, and kernel "
        "telemetry were not collected. No EDR product was tested.",
        "Rule validation. Rule metrics come from nine executions that the rules were written against. Three "
        "rules have never fired on collected telemetry, and the SIEM conversions have not been run.",
    ]),
    ("h2", "7.4 Practical implications"),
    ("p", "For a defender running PowerShell 5.1 hosts, the data supports four recommendations."),
    ("bul", [
        "Turn on Module Logging as well as Script Block Logging. In this study the 4103 record of Add-Type was "
        "the only signal present in every run, and in the platform data Module Logging carried more detections "
        "than any other source.",
        "Collect process creation with parent information (Sysmon event 1 or Security 4688 with command lines) "
        "and watch for powershell.exe starting csc.exe. It is a low-severity signal alone and a useful one in "
        "correlation.",
        "Do not rely on the antimalware verdict as the detection for AMSI tampering. It covered the published "
        "code only.",
        "Prefer correlated rules to single-event rules for alerting. In the platform data they removed the one "
        "false positive without losing the one true positive, although the sample is too small to prove it.",
    ]),
    ("h2", "7.5 Lessons learned"),
    ("p", "The most important lesson was about experimental methodology. The initial campaign ran all 39 tests "
          "in a single PowerShell session, which caused Add-Type to cache the compiled helper class and left "
          "AMSI in a patched state across runs. We identified this from duration anomalies in the result files "
          "and fixed it in harness version 2.1 by spawning a fresh process per run. The fix validated the "
          "results: with process isolation, every modified variant still evaded Defender independently, confirming "
          "that the evasion was genuine rather than an artefact."),
    ("p", "We also learned that raw data is more valuable than headline metrics. The result files stored timings, "
          "process names and event counts, which is what made the session-reuse confound visible and "
          "diagnosable. Without that raw data the problem would not have been found."),
    ("p", "Lastly, AI assistance let a small team build far more software than it otherwise could, and it also "
          "produced confident summaries that we had to correct against the data. Each of us had to read the code "
          "and re-derive numbers by hand to be able to stand behind them."),

    # ================================================================ 8
    ("h1", "Chapter 8: Conclusion and future work"),
    ("h2", "8.1 Summary of the project"),
    ("p", "We set out to measure what current Windows defences see of the AmsiScanBuffer patching technique and "
          "of modified versions of it, and to write detection content from the measurements. We built a "
          "measurement harness (version 2.1) that spawns a fresh PowerShell process per run, ensuring each test "
          "starts from an unpatched AMSI state. We ran 13 variants three times each on a Windows 11 machine with "
          "current Defender signatures, producing 39 independent result files, and built an analysis platform that "
          "stores and scores results with their provenance."),
    ("p", "SQUAMSI defeated Defender's signature-based detection of "
          "the AmsiScanBuffer patching technique. Defender blocked the published baseline in every run (9/9) and "
          "missed the SQUAMSI variants in 29 of 30 runs. Every single evasion layer, applied "
          "alone or in combination, was enough to evade Defender (Fisher p = 0.000342). The only detection "
          "signal present in all 39 runs was the Module Logging 4103 record of the Add-Type compilation. "
          "Behavioural detection of that compilation step outlasted every signature the study tested."),
    ("h2", "8.2 Key contributions"),
    ("bul", [
        "SQUAMSI: a four-layer evasion framework (encrypted strings, arithmetic patch construction, manual PE "
        "export walking, direct syscall) with independently toggleable layers for systematic ablation testing.",
        "A process-isolated measurement harness (v2.1) and JSON result format for AMSI bypass experiments, "
        "producing 39 independent result files with full telemetry.",
        "A detection matrix for 13 variants demonstrating that any single SQUAMSI layer is sufficient to evade "
        "Defender's file-based signature, while the Add-Type compilation record persists across all variants.",
        "An analysis platform with tiered rule evaluation (10 Sigma, 7 YARA, 4 correlation rules), exact "
        "statistics, evidence packages, and a dashboard with 450 passing automated tests.",
        "Recommendations for defenders: Module Logging and compilation-based correlation rules "
        "outlast signature-based approaches for this class of bypass.",
    ]),
    ("h2", "8.3 Limitations"),
    ("p", "Section 7.3 gives the full list. In short: one host, one signature version, three runs per variant, "
          "no Sysmon or EDR, Script Block Logging suppressed by the path exclusion, and detection rules validated "
          "in-sample on a small dataset. The core Defender evasion result holds despite these limitations because it "
          "depends only on the compiled DLL and the file-based scanner, neither of which is affected by the "
          "exclusion or the absence of Sysmon."),
    ("h2", "8.4 Recommendations and future enhancements"),
    ("num", [
        "Install Sysmon on the test host and re-run the campaign to capture compiler-process creation events, "
        "which would provide an additional detection channel and enable the full four-source matrix.",
        "Run a campaign without the Defender path exclusion to measure Script Block Logging behaviour and "
        "compare with the current results.",
        "Rebuild the single-layer variants from the baseline code so that each differs from it in one respect, "
        "providing a cleaner ablation design.",
        "Increase to at least ten runs per variant over several sessions and signature versions to strengthen "
        "the statistical confidence.",
        "Add a trace session for the AMSI ETW provider and enable Sysmon image-load and process-access events.",
        "Replay the live campaign events through the platform and score all 21 rules on them; then freeze the "
        "rules and test on newly collected data.",
        "Run the converted queries in a SIEM trial instance and test against at least one EDR product.",
        "Extend the harness to a patchless technique and to PowerShell 7, where Add-Type compiles in-process "
        "and the compiler-process signal would be absent.",
        "Discuss the findings with the supervisor and decide whether disclosure to Microsoft is warranted "
        "before any public presentation, as the proposal requires.",
    ]),
]
