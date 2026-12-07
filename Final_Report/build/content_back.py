REFERENCES = [
    'Microsoft, "Antimalware Scan Interface (AMSI)," Microsoft Learn, 2024. [Online]. Available: https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal',
    'Microsoft, "How the Antimalware Scan Interface (AMSI) helps you defend against malware," Microsoft Learn, 2024. [Online]. Available: https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps',
    'Microsoft, "AmsiScanBuffer function (amsi.h)," Microsoft Learn, 2024. [Online]. Available: https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer',
    'D. Duggan (Rasta Mouse), "Memory patching AMSI bypass," 2021. [Online]. Available: https://rastamouse.me/memory-patching-amsi-bypass/',
    'M. Korkos, "AMSI unchained: Review of known AMSI bypass techniques and introducing a new one," presented at Black Hat Asia, 2022. [Online]. Available: https://i.blackhat.com/Asia-22/Friday-Materials/AS-22-Korkos-AMSI-and-Bypass.pdf',
    'Deep Instinct Research Team, "Antimalware Scan Interface (AMSI) unchained," white paper, Deep Instinct, 2022. [Online]. Available: https://www.deepinstinct.com/pdf/antimalware-scan-interface-amsi-unchained',
    'D. Onofri and S. Sonawane, "Unmasking the dark art of vectored exception handling: Bypassing XDR and EDR in the evolving cyber threat landscape," presented at Black Hat MEA, 2023.',
    'CrowdStrike, "CrowdStrike investigates the threat of patchless AMSI bypass attacks," CrowdStrike Blog, 2025. [Online]. Available: https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/',
    'Trend Micro Research, "Detecting Windows AMSI bypass techniques," Trend Micro, 2022. [Online]. Available: https://www.trendmicro.com/en_us/research/22/l/detecting-windows-amsi-bypass-techniques.html',
    'J. Astle and M. Graeber, "Better know a data source: Antimalware Scan Interface," Red Canary Blog, 2022. [Online]. Available: https://redcanary.com/blog/threat-detection/better-know-a-data-source/amsi/',
    'A. Roldan, "AMSI bypass using memory patching," Fluid Attacks, 2021. [Online]. Available: https://fluidattacks.com/blog/amsi-bypass',
    'Microsoft, "Anti-malware Scan Interface (AMSI) integration with Microsoft Defender Antivirus," Microsoft Learn, 2024. [Online]. Available: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/amsi-on-mdav',
    'Elastic Security, "Potential Antimalware Scan Interface bypass via PowerShell," prebuilt detection rule, Elastic Security documentation, 2026. [Online]. Available: https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_amsi_bypass_powershell',
    'MITRE, "Impair defenses: Disable or modify tools (T1562.001)," MITRE ATT&CK. [Online]. Available: https://attack.mitre.org/techniques/T1562/001/',
    'Microsoft, "about_Logging_Windows," PowerShell documentation, Microsoft Learn. [Online]. Available: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows',
    'M. Russinovich and T. Garnier, "Sysmon," Sysinternals, Microsoft Learn. [Online]. Available: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon',
    'SigmaHQ, "Sigma: Generic signature format for SIEM systems." [Online]. Available: https://github.com/SigmaHQ/sigma',
    'V. M. Alvarez, "YARA: The pattern matching swiss knife." [Online]. Available: https://virustotal.github.io/yara/',
    'D. Hendler, S. Kels, and A. Rubin, "AMSI-based detection of malicious PowerShell code using contextual embeddings," in Proc. 15th ACM Asia Conf. Computer and Communications Security (ASIA CCS), 2020.',
    'D. Bohannon and L. Holmes, "Revoke-Obfuscation: PowerShell obfuscation detection using science," presented at Black Hat USA, 2017.',
    'C. J. Clopper and E. S. Pearson, "The use of confidence or fiducial limits illustrated in the case of the binomial," Biometrika, vol. 26, no. 4, pp. 404-413, 1934.',
    'Microsoft, "Add-Type," PowerShell documentation, Microsoft Learn. [Online]. Available: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/add-type',
]

SIGMA_007 = r"""
title: PowerShell Spawning the C# Compiler
id: de3a6a3a-98a4-5b7a-a37e-8b1b07ed1fde
name: squ_amsi_007
status: experimental
level: low
description: >
  csc.exe created by powershell.exe or pwsh.exe, as happens whenever Add-Type
  compiles C# source. Common and usually benign: a hunting lead and a building
  block for correlation, not an alert on its own.
tags:
  - attack.defense-evasion
  - attack.t1027.004
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\csc.exe'
    ParentImage|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  condition: selection
falsepositives:
  - Every use of Add-Type with C# source (measured - benign control A04 matches)
  - Administrative and developer scripts
"""

HUNT = r"""
# Module Logging records of Add-Type in the last 24 hours, newest first
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    Id        = 4103
    StartTime = (Get-Date).AddHours(-24)
} | Where-Object { $_.Message -match 'CommandInvocation\(Add-Type\)' } |
    Select-Object TimeCreated, ProcessId, UserId
"""

LOGGING = r"""
# Script Block Logging (event 4104)
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1

# Module Logging (event 4103) for all modules
$ml = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
New-Item -Path "$ml\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $ml -Name EnableModuleLogging -Value 1
Set-ItemProperty -Path "$ml\ModuleNames" -Name '*' -Value '*'

# Confirm Sysmon is running and record the Defender signature version
Get-Service Sysmon
(Get-MpComputerStatus).AntivirusSignatureVersion
"""

RESULT = r"""
{
  "metadata": {
    "timestamp": "2026-11-23T00:37:44-08:00",
    "runLabel": "sultan-full_run-01",
    "mode": "sultan",
    "target": "AmsiScanBuffer",
    "isSampleData": false,
    "hostname": "amsi-lab-vm",
    "osVersion": "Microsoft Windows NT 10.0.26300.0",
    "psVersion": "5.1.26100.9818"
  },
  "bypassResult": { "executed": true, "success": true, "durationMs": 4, "steps": [ ... ] },
  "detections": {
    "defenderAlerts": [ ... ], "scriptBlockLogs": [ ... ],
    "etwEvents": [ ... ], "sysmonEvents": [ ... ],
    "summary": {
      "defenderDetected": false, "scriptBlockDetected": false,
      "etwDetected": true, "sysmonDetected": false
    }
  },
  "functionalTest": { "amsiBlocked": false, "bypassEffective": true }
}
"""

MANUAL = r"""
git clone https://github.com/alsh4rfi/FYP.git
cd FYP
pip install flask scipy pyyaml
python -m arp bootstrap      # build the database from the stored runs
python -m arp serve          # dashboard at http://127.0.0.1:5000
python -m arp verify         # re-hash every registered data file
python -m pytest             # automated tests
"""

BACK = [
    ("h1", "References"),
    ("ref", REFERENCES),

    ("h1", "Appendices"),
    ("h2", "Appendix A: Extended tables"),
    ("tab", "Full results of the live campaign, 23 November 2026 (runs with a detection out of 3).",
     ["Variant", "Target", "Defender", "4104", "4103", "Sysmon", "Completed", "Footprint", "Time (ms)"],
     [["Baseline", "AmsiScanBuffer", "3", "1", "3", "3", "0", "10/12", "557, 258, 280"],
      ["Baseline", "AmsiOpenSession", "3", "0", "3", "3", "0", "9/12", "238, 257, 272"],
      ["Baseline", "AmsiInitialize", "3", "0", "3", "3", "0", "9/12", "253, 264, 401"],
      ["Encrypted strings", "AmsiScanBuffer", "0", "1", "3", "1", "3", "5/12", "460, 11, 6"],
      ["Arithmetic patch", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "12, 5, 4"],
      ["Manual resolve", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 4, 4"],
      ["Direct syscall", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 4, 4"],
      ["Encrypted + arithmetic", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 5, 4"],
      ["Encrypted + manual", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 5, 4"],
      ["Syscall + manual", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 4, 4"],
      ["All four layers", "AmsiScanBuffer", "0", "0", "3", "0", "3", "3/12", "4, 4, 4"],
      ["All four layers", "AmsiOpenSession", "0", "0", "3", "0", "3", "3/12", "4, 4, 4"],
      ["All four layers", "AmsiInitialize", "0", "0", "3", "0", "3", "3/12", "4, 5, 4"]],
     [3.2, 2.7, 1.5, 1.0, 1.0, 1.3, 1.7, 1.6, 2.2]),
    ("p", "Variants were executed in this order, except that the two alternative-target baselines ran after the "
          "AmsiScanBuffer full combination. The first modified run (encrypted strings, run 1) is the only cold "
          "modified run."),
    ("tab", "Event records in the platform dataset, 26 October 2026.",
     ["Log export", "Run 1", "Run 2", "Run 3"],
     [["PowerShell 4104", "3", "4", "4"], ["PowerShell 4103", "2", "2", "2"],
      ["Security 4688", "not collected", "6", "6"], ["Sysmon 1 and 5", "not collected", "not collected", "11"],
      ["Unique records after de-duplication", "9", "15", "26"], ["Duplicate records (kept, not counted)", "4", "4", "4"]],
     [6.0, 3.0, 3.0, 3.0]),

    ("h2", "Appendix B: User manual"),
    ("p", "The analysis platform runs on any Windows machine with Python 3.10 or later. It reads the stored "
          "result files and never executes an experiment."),
    ("code", MANUAL),
    ("p", "After the dashboard starts, choose a dataset from the selector in the top bar. The Detection Analysis "
          "page shows the matrix; selecting a cell opens the events behind it. The Detection Rules page lists each "
          "rule with its results and its Splunk, Elastic and KQL conversions. The Evidence Repository page builds "
          "a package for a run, and the verify and reproduce buttons re-check a package against its manifest."),
    ("p", "The collection harness is run only on the isolated lab VM by a team member, from an elevated "
          "PowerShell prompt, after a snapshot has been taken. The steps are in docs/methodology.md in the "
          "repository. Result files are copied from the VM to results/live and ingested from there."),

    ("h2", "Appendix C: Selected configuration and rule listings"),
    ("p", "The full source code is in the project repository at https://github.com/alsh4rfi/FYP. The listings "
          "below are limited to logging configuration, the result format and detection content."),
    ("h3", "C.1 Logging configuration on the lab host"),
    ("code", LOGGING),
    ("h3", "C.2 Structure of a result file (abridged)"),
    ("code", RESULT),
    ("h3", "C.3 Sigma rule squ-amsi-007 (abridged)"),
    ("code", SIGMA_007),
    ("h3", "C.4 Hunting query for Add-Type invocations"),
    ("code", HUNT),

    ("h2", "Appendix D: Ethics and risk assessment"),
    ("tab", "Risk assessment.",
     ["Risk", "Likelihood", "Impact", "Control"],
     [["Variant code leaves the lab and is misused", "Low", "High", "Code kept on the lab VM and in an access-controlled repository; this report omits the variant code; disclosure to Microsoft considered before any public presentation"],
      ["Experiments affect university systems", "Low", "High", "Dedicated lab VM used for nothing else; no other host was targeted; all runs under one lab account"],
      ["Security controls left weakened on the VM", "Medium", "Low", "Defender real-time protection never disabled; folder exclusion limited to the test folder; restore the VM from a clean snapshot after each campaign"],
      ["Results overstated", "Medium", "Medium", "Raw events kept; sample sizes and intervals on every rate; process isolation ensures independent runs; Fisher exact test confirms statistical significance"],
      ["Personal data in logs", "Low", "Low", "Events contain the lab account name and a workstation path only; redact before any public release"],
      ["Undisclosed AI assistance", "Medium", "High", "AI use recorded in docs/AI_USE_RECORD.md and declared in the front matter; authors verify and take responsibility for all content"]],
     [3.8, 1.9, 1.5, 8.0]),
    ("p", "All testing was carried out on equipment the team was authorised to use for this purpose, under the "
          "supervision of Dr. Shadha Al Amri. No system outside the lab VM was targeted at any point."),
]
