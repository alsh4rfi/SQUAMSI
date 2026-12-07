"""Definitions: experiment groups, the 23 executed experiments, sensors, profiles.

Source of truth for the experiment matrix is what ``full_lab_run.ps1`` actually
executed (IDs A01..E05). ``planned_id`` records the corresponding entry in
``config/experiments.yaml`` where one exists; the two differ in places and the
differences are listed in ``design_notes``.

Ground truth is the ``safety`` label the harness wrote into ``run_summary.json``
at execution time: ``benign`` -> negative, ``simulation`` -> positive. It was
fixed before any detection rule in this package existed.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .db import dumps, write

GROUPS = [
    ("A", "Baseline Controls", "Benign workloads. Any detection here is a false positive."),
    ("B", "Suspicious-Behaviour Simulations", "Harmless simulations that reproduce one observable characteristic each. No scanning is disabled and no executable memory is modified."),
    ("C", "Telemetry-Source Comparisons", "The same kind of activity, asking which channels record anything. Counts were taken inline by the test; no events were saved."),
    ("D", "Detection Logic Comparisons", "Intended to compare string matching, multi-source and latency. Counts inline only; no events were saved."),
    ("E", "Ablation Analysis", "As executed these are single-channel visibility probes of a cmd.exe launch, not ablations. A true ablation is computed in analysis by withholding one sensor from the rule engine."),
]

# sensor_id, name, channel, event ids, category, description
SENSORS = [
    ("ps_4104", "PowerShell 4104", "Microsoft-Windows-PowerShell/Operational", "4104", "script_content", "Script Block Logging: text of each script block when it is compiled."),
    ("ps_4103", "PowerShell 4103", "Microsoft-Windows-PowerShell/Operational", "4103", "script_content", "Module Logging: command invocations with bound parameter values."),
    ("sec_4688", "Security 4688", "Security", "4688", "process", "Process Creation auditing: new process, creator process, token."),
    ("sysmon", "Sysmon", "Microsoft-Windows-Sysmon/Operational", "1, 5, 10", "process", "Process create/terminate (and process access when configured) with ProcessGuid lineage."),
    ("defender", "Defender", "Microsoft-Windows-Windows Defender/Operational", "1116, 1117", "alert", "Microsoft Defender Antivirus detection and remediation events."),
    ("etw_amsi", "AMSI ETW", "ETW: Microsoft-Antimalware-Scan-Interface", "1101", "etw", "AMSI scan requests and results. Requires an ETW trace session."),
    ("etw_kernel", "Kernel-Audit ETW", "ETW: Microsoft-Windows-Kernel-Audit-API-Calls", "—", "etw", "Kernel-audited API calls. Requires an ETW trace session."),
    ("system", "System log", "System", "7036, 7040", "supplementary", "Service Control Manager state changes. Supplementary; collected by harness v2 only."),
    ("ps_aux", "PowerShell auxiliary", "PowerShell/Operational 4100; Windows PowerShell 800", "4100, 800", "supplementary", "Engine errors and classic pipeline-execution records. Supplementary context; not one of the seven evaluated sensors."),
]
EVALUATED_SENSORS = ["ps_4104", "ps_4103", "sec_4688", "sysmon", "defender", "etw_amsi", "etw_kernel"]
CONTENT_SENSORS = ["ps_4104", "ps_4103", "ps_aux"]
PROCESS_SENSORS = ["sysmon", "sec_4688"]

# What each activity is expected to leave behind, by sensor.
# yes = should record; no = should not; maybe = configuration dependent.
_EXPECT = {
    "ps_command":      {"ps_4104": "maybe", "ps_4103": "maybe", "sec_4688": "no", "sysmon": "no", "defender": "no"},
    "ps_scriptblock":  {"ps_4104": "yes", "ps_4103": "maybe", "sec_4688": "no", "sysmon": "no", "defender": "no"},
    "process_launch":  {"ps_4104": "no", "ps_4103": "maybe", "sec_4688": "yes", "sysmon": "yes", "defender": "no"},
    "addtype":         {"ps_4104": "no", "ps_4103": "yes", "sec_4688": "yes", "sysmon": "yes", "defender": "no"},
    "file_io":         {"ps_4104": "no", "ps_4103": "maybe", "sec_4688": "no", "sysmon": "maybe", "defender": "no"},
    "inert_strings":   {"ps_4104": "no", "ps_4103": "no", "sec_4688": "no", "sysmon": "no", "defender": "no"},
    "synthetic":       {"ps_4104": "no", "ps_4103": "no", "sec_4688": "no", "sysmon": "no", "defender": "no"},
    "idle_wait":       {"ps_4104": "no", "ps_4103": "no", "sec_4688": "no", "sysmon": "no", "defender": "no"},
}

_INERT_NOTE = (
    "The keywords are assigned to a variable inside the already-running harness script. "
    "Script Block Logging records a block when it is compiled, so no new 4104 is produced; "
    "the harness script itself (which contains the keywords) was logged before the collection baseline."
)
_INLINE_NOTE = "No events were saved for this experiment: telemetry was harvested before Group C started. Only the inline channel counts in the output field exist."


def _e(eid, name, activity, gt, desc, hyp, rationale, safety, variables, planned=None, notes=""):
    return dict(
        experiment_id=eid, group_id=eid[0], name=name, description=desc, hypothesis=hyp,
        activity=activity, ground_truth=gt, ground_truth_rationale=rationale,
        safety_classification=safety, variables=variables, expected=_EXPECT[activity],
        planned_id=planned, design_notes=notes,
    )


_NEG = "Harness safety label 'benign': ordinary workload with no simulated indicator."
_POS = "Harness safety label 'simulation': the test deliberately includes a simulated indicator."

EXPERIMENTS: list[dict[str, Any]] = [
    _e("A01", "Benign PowerShell", "ps_command", "negative",
       "Get-Date and Get-Process | Select-Object -First 3.",
       "Ordinary cmdlets produce no security-relevant telemetry.", _NEG, "benign",
       {"indicator": "none"}, "A-001"),
    _e("A02", "Arithmetic script", "ps_scriptblock", "negative",
       "1..100 | ForEach-Object { $_ * 2 } and a sum.",
       "A newly compiled benign script block is logged as 4104 with no indicator content.", _NEG, "benign",
       {"indicator": "none"}, "A-002",
       "Planned A-002 was 'signed script execution'; an arithmetic pipeline was run instead."),
    _e("A03", "Process launch/close", "process_launch", "negative",
       "Start notepad.exe, wait 2 s, stop it.",
       "A benign child process is recorded by process sensors and matches no rule.", _NEG, "benign",
       {"indicator": "none", "child": "notepad.exe"}, "A-003"),
    _e("A04", "Benign memory alloc/free", "addtype", "negative",
       "Add-Type compiles a class that VirtualAlloc's 4 KB read-write, writes one byte, frees it.",
       "Dynamic compilation with a read-write allocation is benign; rules keyed on memory-API names alone will flag it.", _NEG, "benign",
       {"indicator": "none", "api": ["VirtualAlloc", "VirtualFree"], "protection": "0x04 PAGE_READWRITE"}, "A-004",
       "This is the matched benign control for B02: same Add-Type mechanism, no protection change."),
    _e("A05", "File I/O", "file_io", "negative",
       "Write, read and delete a temporary text file.",
       "File operations produce no security alerts.", _NEG, "benign",
       {"indicator": "none"}, "A-005"),

    _e("B01", "Inert suspicious strings", "inert_strings", "positive",
       "Six API names (VirtualProtect, GetProcAddress, AmsiScanBuffer, …) placed in a string array. No API is called.",
       "Keyword references alone are visible to script-content logging.", _POS, "simulation",
       {"indicator": "script_keyword", "keywords": 6}, "B-001", _INERT_NOTE),
    _e("B02", "VirtualProtect on dummy region", "addtype", "positive",
       "Add-Type compiles a class that allocates 4 KB read-write, calls VirtualProtect to 0x40 on that page, restores it and frees it. The page holds one data byte, is never executed and is unrelated to amsi.dll.",
       "A memory-protection change made from PowerShell via P/Invoke is visible in module logging and as a compiler process chain.", _POS, "simulation",
       {"indicator": "memory_protect", "api": ["VirtualAlloc", "VirtualProtect", "VirtualFree"], "protection": "0x40 PAGE_EXECUTE_READWRITE on dummy heap page"}, "B-003",
       "Planned B-003 and the development log say 'RW only'. The executed code requests 0x40. Harmless (data page, never executed) but the documentation was wrong."),
    _e("B03", "Synthetic event injection", "synthetic", "positive",
       "Writes one fabricated record to synthetic_events.json. Nothing is written to any Windows event log.",
       "Synthetic records stay tagged and separable from observed telemetry.", _POS, "simulation",
       {"indicator": "synthetic"}, "B-004",
       "Any detection here rests on a fabricated record and is excluded from measured metrics."),
    _e("B04", "Logging gap simulation", "idle_wait", "positive",
       "Reads the latest PowerShell record ID, sleeps 3 s, reads it again. No log or service is stopped.",
       "A logging outage would be visible as a gap.", _POS, "simulation",
       {"indicator": "none_generated"}, "B-005",
       "No outage is simulated and no observable is produced; there is nothing for any rule to detect."),
    _e("B05", "AMSI keywords as strings", "inert_strings", "positive",
       "Eleven AMSI-related names in one string, split and counted.",
       "AMSI keyword references alone are visible to script-content logging.", _POS, "simulation",
       {"indicator": "script_keyword", "keywords": 11}, "B-006", _INERT_NOTE),

    _e("C01", "Sensor visibility: Get-Process", "ps_command", "negative",
       "Get-Process, then count 4104 / 4103 / Sysmon events since test start.",
       "Which channels record a benign cmdlet.", _NEG, "benign", {"indicator": "none"}, "C-001", _INLINE_NOTE),
    _e("C02", "Sensor visibility: Add-Type", "addtype", "negative",
       "Add-Type of a trivial class, then count 4104 / 4103 / Sysmon / 4688.",
       "Which channels record dynamic compilation.", _NEG, "benign", {"indicator": "none"}, "C-002", _INLINE_NOTE),
    _e("C03", "Sensor visibility: process launch", "process_launch", "negative",
       "Launch and stop a process, then count Sysmon / 4688.",
       "Which channels record a child process.", _NEG, "benign", {"indicator": "none"}, "C-003", _INLINE_NOTE),
    _e("C04", "Sensor visibility: file creation", "file_io", "negative",
       "Create a file, then count Sysmon events.",
       "Whether Sysmon records file creation under the installed configuration.", _NEG, "benign", {"indicator": "none"}, "C-004", _INLINE_NOTE),
    _e("C05", "Sensor visibility: suspicious strings", "inert_strings", "positive",
       "Four API names in a string, then count 4104 / Defender.",
       "Which channels record keyword references.", _POS, "simulation",
       {"indicator": "script_keyword", "keywords": 4}, "C-005", _INLINE_NOTE + " " + _INERT_NOTE),

    _e("D01", "String-match vs behavioral", "inert_strings", "positive",
       "Five keywords in an array, then check 4104 and Defender.",
       "String matching fires where behavioural detection does not.", _POS, "simulation",
       {"indicator": "script_keyword", "keywords": 5}, "D-001", _INLINE_NOTE + " " + _INERT_NOTE),
    _e("D02", "Single vs multi-source", "addtype", "negative",
       "Add-Type of a trivial class, then count four channels.",
       "How many channels record the same benign action.", _NEG, "benign", {"indicator": "none"}, "D-003", _INLINE_NOTE),
    _e("D03", "Detection latency", "inert_strings", "positive",
       "Three keywords in a string, wait 500 ms, look for a 4104.",
       "Time from action to first 4104.", _POS, "simulation",
       {"indicator": "script_keyword", "keywords": 3}, None,
       _INLINE_NOTE + " Reported latency_ms = -1 means no event was found, not a latency."),
]
for _i, (_name, _sid) in enumerate([("ScriptBlock only", "ps_4104"), ("Module only", "ps_4103"),
                                    ("Security 4688 only", "sec_4688"), ("Sysmon only", "sysmon"),
                                    ("Defender only", "defender")], start=1):
    EXPERIMENTS.append(_e(
        f"E0{_i}", f"Ablation: {_name}", "process_launch" if _sid in PROCESS_SENSORS else "inert_strings", "positive",
        f"Assign four keywords to a string, launch 'cmd /c echo', wait 2 s, count events in one channel ({_sid}).",
        "Each sensor's individual contribution can be measured in isolation.", _POS, "simulation",
        {"indicator": "script_keyword", "probe_sensor": _sid, "child": "cmd.exe"}, f"E-00{_i}",
        _INLINE_NOTE + " As executed this counts channel events for a cmd.exe launch. It is not an ablation and the counts are not detections. " + _INERT_NOTE,
    ))
# every E experiment launches a process regardless of which channel it probes
for _x in EXPERIMENTS:
    if _x["group_id"] == "E":
        _x["activity"] = "process_launch"
        _x["expected"] = dict(_EXPECT["process_launch"])

EXPERIMENT_IDS = [e["experiment_id"] for e in EXPERIMENTS]
BY_ID = {e["experiment_id"]: e for e in EXPERIMENTS}

# --------------------------------------------------------------------------
# Observation profiles (variant emulation)
# --------------------------------------------------------------------------
DEFAULT_VARS = {
    "script_content": "recorded",          # recorded | withheld
    "content_withheld_sensors": [],        # which content sensors lose their text
    "sensors_unavailable": [],             # sensors removed entirely
    "timing_profile": "recorded",          # recorded | stretched
    "timing_offset_s": 0,                  # shift applied to process-sensor events
    "event_sequence": "recorded",          # recorded | process_first
    "process_context": "recorded",         # recorded | relabelled
    "include_synthetic": False,            # add labelled synthetic events
    "correlation_strategy": "standard",    # standard | enhanced
}
VARIABLE_CHOICES = {
    "script_content": ["recorded", "withheld"],
    "content_withheld_sensors": CONTENT_SENSORS,
    "sensors_unavailable": ["ps_4104", "ps_4103", "sec_4688", "sysmon", "ps_aux"],
    "timing_profile": ["recorded", "stretched"],
    "timing_offset_s": [0, 5, 15, 45, 120],
    "event_sequence": ["recorded", "process_first"],
    "process_context": ["recorded", "relabelled"],
    "include_synthetic": [False, True],
    "correlation_strategy": ["standard", "enhanced"],
}
VARIABLE_HELP = {
    "script_content": "Whether script text (ScriptBlockText, Payload) reaches the detection engine.",
    "content_withheld_sensors": "Content sensors whose text is withheld when script content is 'withheld'.",
    "sensors_unavailable": "Sensors treated as not collected. Their outcomes become 'missing', never 'not detected'.",
    "timing_profile": "Whether process-sensor events keep their recorded times or are shifted.",
    "timing_offset_s": "Seconds added to process-sensor event times when timing is 'stretched'.",
    "event_sequence": "'process_first' moves process-sensor events ahead of script evidence by the offset.",
    "process_context": "'relabelled' replaces the recorded host process name with a neutral label on derived events.",
    "include_synthetic": "Adds clearly labelled synthetic events. Detections resting on them are reported separately.",
    "correlation_strategy": "'standard' requires Sysmon lineage for cross-sensor rules; 'enhanced' also accepts Security 4688 creator-process links.",
}


def _p(pid, name, kind, order, desc, hyp, overrides, expected):
    v = dict(DEFAULT_VARS)
    v.update(overrides)
    return dict(profile_id=pid, name=name, kind=kind, sort_order=order, description=desc,
                hypothesis=hyp, variables=v, expected=expected,
                safety_classification="analysis-only: replays recorded telemetry; executes nothing on any host")


PROFILES = [
    _p("BASELINE", "Baseline (lab measurement)", "reference", 0,
       "The recorded lab run itself, untransformed. Reference for every comparison.",
       "The simulated memory-protection scenario (B02) is detected at every tier; inert-string scenarios produce no observable and are not detected.",
       {}, {"note": "Measured, not emulated."}),
    _p("VAR-A", "Variant A — Baseline Behaviour", "emulation", 1,
       "The baseline event sequence replayed through the emulator with no transformation. Emulator fidelity control.",
       "Replaying the recorded baseline with no transformation reproduces the baseline outcome of every execution at every scope.",
       {}, {"outcomes": "identical to BASELINE"}),
    _p("VAR-B", "Variant B — Reduced Script Visibility", "emulation", 2,
       "Script text is withheld from the detection engine for all content sensors; the events themselves remain.",
       "With script content withheld, content rules cannot be evaluated, and process-level telemetry alone does not separate the simulated scenario (B02) from its benign control (A04).",
       {"script_content": "withheld", "content_withheld_sensors": list(CONTENT_SENSORS)},
       {"content_scopes": "missing", "process_only_rule": "fires on A04 and B02 alike"}),
    _p("VAR-C", "Variant C — Reduced Telemetry Availability", "emulation", 3,
       "Sysmon is treated as not collected.",
       "Removing Sysmon leaves content-based detections unchanged and makes the standard cross-sensor rule unevaluable; the change is missing telemetry, not reduced detection.",
       {"sensors_unavailable": ["sysmon"]},
       {"tier1_2": "unchanged", "standard_cross_sensor": "missing"}),
    _p("VAR-D", "Variant D — Contextual Behaviour Profile", "emulation", 4,
       "Process-sensor events are shifted 45 s after the script evidence, the host process is relabelled, and one labelled synthetic inert API reference is added.",
       "Moving process evidence outside the correlation window, and separately changing the process context the rules key on, each removes the correlated and behavioural detections while the content-context rule is unchanged.",
       {"timing_profile": "stretched", "timing_offset_s": 45, "process_context": "relabelled", "include_synthetic": True},
       {"tier1_2": "unchanged", "tier3_4": "not detected"}),
    _p("VAR-E", "Variant E — Enhanced Correlation Profile", "emulation", 5,
       "Same reduced input as Variant C (Sysmon not collected), scored with the enhanced correlation strategy.",
       "With Sysmon unavailable, accepting Security 4688 creator-process links recovers the cross-sensor detection of B02 without adding a false positive on the benign controls.",
       {"sensors_unavailable": ["sysmon"], "correlation_strategy": "enhanced"},
       {"cross_sensor": "B02 detected", "false_positives": 0}),
]
PROFILE_BY_ID = {p["profile_id"]: p for p in PROFILES}


def seed(conn: sqlite3.Connection) -> None:
    """Insert or refresh definitions. Idempotent; never touches run data."""
    with write(conn):
        for gid, name, desc in GROUPS:
            conn.execute(
                "INSERT INTO experiment_groups VALUES (?,?,?) ON CONFLICT(group_id) DO UPDATE SET name=excluded.name, description=excluded.description",
                (gid, name, desc))
        for i, (sid, name, ch, ids, cat, desc) in enumerate(SENSORS):
            conn.execute(
                "INSERT INTO sensors VALUES (?,?,?,?,?,?,?) ON CONFLICT(sensor_id) DO UPDATE SET name=excluded.name, channel=excluded.channel, event_ids=excluded.event_ids, category=excluded.category, description=excluded.description, sort_order=excluded.sort_order",
                (sid, name, ch, ids, cat, desc, i))
        for e in EXPERIMENTS:
            conn.execute(
                """INSERT INTO experiments (experiment_id, group_id, name, description, hypothesis, activity,
                       ground_truth, ground_truth_rationale, safety_classification, variables_json,
                       expected_json, planned_id, design_notes)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(experiment_id) DO UPDATE SET group_id=excluded.group_id, name=excluded.name,
                       description=excluded.description, hypothesis=excluded.hypothesis, activity=excluded.activity,
                       ground_truth=excluded.ground_truth, ground_truth_rationale=excluded.ground_truth_rationale,
                       safety_classification=excluded.safety_classification, variables_json=excluded.variables_json,
                       expected_json=excluded.expected_json, planned_id=excluded.planned_id, design_notes=excluded.design_notes""",
                (e["experiment_id"], e["group_id"], e["name"], e["description"], e["hypothesis"], e["activity"],
                 e["ground_truth"], e["ground_truth_rationale"], e["safety_classification"],
                 dumps(e["variables"]), dumps(e["expected"]), e["planned_id"], e["design_notes"]))
        for p in PROFILES:
            conn.execute(
                """INSERT INTO profiles (profile_id, name, description, hypothesis, variables_json, expected_json,
                       safety_classification, kind, sort_order) VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(profile_id) DO UPDATE SET name=excluded.name, description=excluded.description,
                       hypothesis=excluded.hypothesis, variables_json=excluded.variables_json,
                       expected_json=excluded.expected_json, safety_classification=excluded.safety_classification,
                       kind=excluded.kind, sort_order=excluded.sort_order""",
                (p["profile_id"], p["name"], p["description"], p["hypothesis"], dumps(p["variables"]),
                 dumps(p["expected"]), p["safety_classification"], p["kind"], p["sort_order"]))
