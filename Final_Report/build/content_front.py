TITLE = {
    "title": "Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching "
             "Bypass Techniques Against Current-Generation Windows Defenses",
    "students": [
        ("Abdullah Al-Sharafi", "135631"),
        ("Mohammed Sultan Salim Al Harthy", "138970"),
        ("Qusay Amur Ali Alshueili", "136722"),
        ("Ibrahim Ahmed Ibrahim Al Toubi", "139337"),
    ],
    "supervisor": "Dr. Shadha Al Amri",
    "term": "Fall 2026",
}

FRONT = [
    ("h1", "Declaration"),
    ("p", "We declare that this report is our own work and that it has not been submitted, in whole or in part, "
          "for any other degree or qualification. Where we have used the work of others, we have cited it in the "
          "reference list. The experiments described in Chapter 6 were run by us on an isolated laboratory virtual "
          "machine that we were authorised to use, and the result files they produced are kept unmodified in the "
          "project repository."),
    ("p", "Statement on the use of AI tools. The UGFYP framework requires us to disclose AI assistance. An AI coding "
          "assistant (Claude Code, Anthropic) was used during this project to audit the repository, to write most of "
          "the analysis platform, its automated tests and its technical documentation, to revise the detection rules, "
          "and to prepare a first draft of this report from the recorded results. The repository file "
          "docs/AI_USE_RECORD.md lists what was produced in each session. [The authors must complete this paragraph "
          "before submission: state what each author reviewed, which results each author re-derived by hand, and "
          "which parts of the interpretation were written or rewritten by the authors.]"),
    ("p", "Signed: Abdullah Al-Sharafi, Mohammed Sultan Salim Al Harthy, Qusay Amur Ali Alshueili, "
          "Ibrahim Ahmed Ibrahim Al Toubi."),
    ("p", "Date: [to be completed]"),
    ("pb",),
    ("h1", "Acknowledgements"),
    ("p", "We thank our supervisor, Dr. Shadha Al Amri, for her guidance through the semester and for insisting "
          "that the project end with material defenders can use. We also thank the Department of Computer Science "
          "at Sultan Qaboos University for the laboratory virtual machine on which every experiment in this report "
          "was run."),
    ("pb",),
    ("h1", "Abstract"),
    ("p", "The Antimalware Scan Interface (AMSI) lets Windows script hosts such as PowerShell hand content to an "
          "antimalware provider before running it. The best-known way to defeat it is to overwrite the start of the "
          "AmsiScanBuffer function in the memory of the calling process, a technique published in 2021 and now "
          "detected by several products. Published work tends to present either a new bypass with no measurement of "
          "what defenders see, or a detection rule with no test against variants. This project measures the "
          "telemetry the published technique produces on a current Windows 11 host, tests modified versions of it "
          "against the same sensors, and writes detection content from what was observed."),
    ("p", "We built a test harness (version 2.1) that spawns a fresh PowerShell process per run, so that each "
          "test starts from an unpatched AMSI state. The harness snapshots the Windows event logs, runs one variant, "
          "and collects new events from Microsoft Defender, PowerShell Script Block Logging (event 4104), PowerShell "
          "Module Logging (event 4103) and Sysmon. Thirteen variants were run three times each on a Windows 11 "
          "machine with Defender signatures 1.463.646.0: the published baseline, four single SQUAMSI modifications "
          "(encrypted strings, arithmetic construction of the patch, manual export resolution, and a direct system "
          "call for the memory protection change), three pairs, the combination of all four, and both ends of the "
          "range against two alternative AMSI functions. A separate analysis platform (Python, Flask, SQLite) "
          "ingests results, scores rules against labelled executions, and reports exact confidence intervals."),
    ("p", "Defender detected and removed the baseline in all 9 baseline runs, so it never completed. Of the "
          "30 runs of the SQUAMSI variants, only one raised a Defender alert (an AmsiOpenSession target run), "
          "including variants that changed a single layer only. The Module Logging record of the Add-Type call that "
          "compiles the helper code appeared in all 39 runs. With harness version 2.1, every run was spawned in its "
          "own PowerShell process, so each test started from an unpatched AMSI state and compiled the helper class "
          "independently. Fisher's exact test on the Defender detection rates gives p = 0.000342, confirming "
          "that the evasion is not a sampling artefact."),
    ("p", "The project delivers the harness and its 39 result files, an analysis platform with 450 automated "
          "tests, and detection content: 10 Sigma rules, 7 YARA rules and 4 correlation rules. The main defensive "
          "finding is that Defender's file-based signature for the baseline is defeated by any single SQUAMSI "
          "evasion layer, while the compilation step (Add-Type in event 4103) remained visible in every run. "
          "Structured, layered evasion defeated signature-based detection across all tested "
          "variants, and behavioural detection of the compilation step held where signatures did not."),
    ("pb",),
]

ABBREVIATIONS = [
    ("AMSI", "Antimalware Scan Interface"),
    ("API", "Application programming interface"),
    ("CI", "Confidence interval"),
    ("DLL", "Dynamic-link library"),
    ("EDR", "Endpoint detection and response"),
    ("ETW", "Event Tracing for Windows"),
    ("FN / FP", "False negative / false positive"),
    ("FYP", "Final year project"),
    ("JSON", "JavaScript Object Notation"),
    ("KQL", "Kusto Query Language"),
    ("PE", "Portable Executable (Windows binary format)"),
    ("SBL", "Script Block Logging (PowerShell event 4104)"),
    ("SIEM", "Security information and event management"),
    ("SOC", "Security operations centre"),
    ("TN / TP", "True negative / true positive"),
    ("VBA", "Visual Basic for Applications"),
    ("VEH", "Vectored exception handling"),
    ("VM", "Virtual machine"),
    ("XOR", "Exclusive-or"),
    ("YARA", "Pattern-matching rule language for files and memory"),
]
