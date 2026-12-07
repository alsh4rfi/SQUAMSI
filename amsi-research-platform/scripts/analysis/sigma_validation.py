#!/usr/bin/env python3
"""
Sigma Rule Validation Against Run 3 Telemetry
==============================================
Loads each Sigma rule from detection-rules/sigma/, loads each telemetry JSON
from the specified run directory, checks rule conditions against event fields,
and outputs a validation report.
"""

import json
import os
import re
import sys
from pathlib import Path

# --- Paths ---
PROJECT_ROOT = Path(r"C:\Users\Abdullah IT\Documents\Abdullah\Abdullah\Personal\SQU\amsi-research-platform")
SIGMA_DIR = PROJECT_ROOT / "detection-rules" / "sigma"
RUN_DIR = PROJECT_ROOT / "results" / "amsi-research-output" / "run_20261026_054313"

# ---------------------------------------------------------------------------
# Minimal YAML parser (avoids external dependency on PyYAML)
# Handles the subset of YAML used by our Sigma rules.
# ---------------------------------------------------------------------------

def _parse_yaml_value(raw):
    """Convert a raw YAML scalar string to a Python value."""
    raw = raw.strip()
    if raw == "":
        return ""
    if raw in ("true", "True", "yes"):
        return True
    if raw in ("false", "False", "no"):
        return False
    try:
        return int(raw)
    except ValueError:
        pass
    # Strip surrounding quotes
    if (raw.startswith("'") and raw.endswith("'")) or (raw.startswith('"') and raw.endswith('"')):
        return raw[1:-1]
    return raw


def parse_simple_yaml(text):
    """
    Parse a simple YAML document (no anchors, no flow mappings beyond what
    our Sigma rules use).  Returns a nested dict.
    """
    lines = text.splitlines()
    root = {}
    stack = [(root, -1)]  # (current_dict, indent)

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()

        # Skip blanks and comments
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(stripped)

        # Pop stack to the right parent
        while len(stack) > 1 and indent <= stack[-1][1]:
            stack.pop()
        parent = stack[-1][0]

        # List item
        if stripped.startswith("- "):
            value = stripped[2:].strip()
            # Find the key in parent whose value we are appending to
            if isinstance(parent, dict):
                # The last key added should be a list
                last_key = list(parent.keys())[-1] if parent else None
                if last_key is not None:
                    if not isinstance(parent[last_key], list):
                        parent[last_key] = []
                    parent[last_key].append(_parse_yaml_value(value))
            i += 1
            continue

        # Key: value
        if ":" in stripped:
            colon_pos = stripped.index(":")
            key = stripped[:colon_pos].strip()
            rest = stripped[colon_pos + 1:].strip()

            if rest == "" or rest == ">":
                # Sub-mapping or block scalar -- peek ahead
                next_i = i + 1
                while next_i < len(lines) and (not lines[next_i].strip() or lines[next_i].strip().startswith("#")):
                    next_i += 1
                if next_i < len(lines):
                    next_indent = len(lines[next_i]) - len(lines[next_i].lstrip())
                    next_stripped = lines[next_i].lstrip()
                    if next_stripped.startswith("- "):
                        # It is a list
                        parent[key] = []
                        stack.append((parent, indent))
                    elif ":" in next_stripped and next_indent > indent:
                        # Sub-mapping
                        child = {}
                        parent[key] = child
                        stack.append((child, indent))
                    else:
                        # Block scalar -- collect indented lines
                        block_lines = []
                        j = i + 1
                        while j < len(lines):
                            li = lines[j]
                            li_indent = len(li) - len(li.lstrip()) if li.strip() else indent + 2
                            if li.strip() == "":
                                block_lines.append("")
                                j += 1
                                continue
                            if li_indent <= indent:
                                break
                            block_lines.append(li.strip())
                            j += 1
                        parent[key] = " ".join(block_lines)
                        i = j
                        continue
                else:
                    parent[key] = ""
            else:
                parent[key] = _parse_yaml_value(rest)
        i += 1

    return root


# ---------------------------------------------------------------------------
# Load Sigma rules
# ---------------------------------------------------------------------------

def load_sigma_rules():
    rules = []
    for p in sorted(SIGMA_DIR.glob("*.yml")):
        text = p.read_text(encoding="utf-8")
        rule = parse_simple_yaml(text)
        rule["_file"] = p.name
        rules.append(rule)
    return rules


# ---------------------------------------------------------------------------
# Load telemetry
# ---------------------------------------------------------------------------

TELEMETRY_FILES = [
    "scriptblock_4104.json",
    "module_4103.json",
    "security_4688.json",
    "sysmon.json",
    "powershell_operational.json",
    "synthetic_events.json",
    "run_summary.json",
]


def load_telemetry():
    """Return dict mapping filename -> parsed JSON content."""
    data = {}
    for fname in TELEMETRY_FILES:
        fpath = RUN_DIR / fname
        if fpath.exists():
            with open(fpath, "r", encoding="utf-8-sig") as f:
                data[fname] = json.load(f)
        else:
            data[fname] = []
    return data


# ---------------------------------------------------------------------------
# Flatten an event into searchable text fields
# ---------------------------------------------------------------------------

def event_text(event):
    """Return all string field values concatenated for substring search."""
    parts = []
    if isinstance(event, dict):
        for v in event.values():
            if isinstance(v, str):
                parts.append(v)
            elif isinstance(v, dict):
                parts.append(event_text(v))
    return "\n".join(parts)


def field_value(event, field_name):
    """Get a field value from an event, checking Message sub-fields too."""
    if field_name in event:
        return str(event[field_name])
    # Many Windows events embed structured data in the Message string
    if "Message" in event and isinstance(event["Message"], str):
        return event["Message"]
    if "description" in event and isinstance(event["description"], str):
        return event["description"]
    return ""


# ---------------------------------------------------------------------------
# Condition evaluators for each rule
# ---------------------------------------------------------------------------

def check_rule_001(rule, telemetry):
    """squ-amsi-001: Suspicious AMSI-Related Keywords in PowerShell Script Block"""
    amsi_keywords = ["AmsiScanBuffer", "AmsiInitialize", "amsiInitFailed", "AmsiUtils"]
    api_names = ["VirtualProtect", "GetProcAddress", "LoadLibrary", "VirtualAlloc"]
    matches = []

    # Check scriptblock_4104, powershell_operational, synthetic_events, module_4103
    sources = ["scriptblock_4104.json", "powershell_operational.json",
               "synthetic_events.json", "module_4103.json"]

    for src in sources:
        events = telemetry.get(src, [])
        if isinstance(events, dict):
            events = [events]  # synthetic_events.json is a single object
        for evt in events:
            text = event_text(evt)
            kw_hit = any(k in text for k in amsi_keywords)
            api_hit = any(a in text for a in api_names)
            if kw_hit or api_hit:
                matched_terms = []
                for k in amsi_keywords:
                    if k in text:
                        matched_terms.append(k)
                for a in api_names:
                    if a in text:
                        matched_terms.append(a)
                matches.append({
                    "source": src,
                    "event_id": evt.get("Id", evt.get("event_code", "?")),
                    "record_id": evt.get("RecordId", evt.get("event_id", "?")),
                    "matched_terms": matched_terms,
                    "condition_met": "keywords" if kw_hit else "api_names",
                })

    return len(matches) > 0, matches


def check_rule_002(rule, telemetry):
    """squ-amsi-002: Unusual Memory Permission Change on AMSI DLL Pages"""
    matches = []
    for src in ["sysmon.json"]:
        events = telemetry.get(src, [])
        if isinstance(events, dict):
            events = [events]
        for evt in events:
            eid = evt.get("Id", 0)
            text = event_text(evt)
            if eid == 10 and "amsi.dll" in text.lower():
                if "0x20" in text or "0x40" in text:
                    matches.append({
                        "source": src,
                        "event_id": eid,
                        "record_id": evt.get("RecordId", "?"),
                        "detail": "ProcessAccess with amsi.dll in CallTrace",
                    })
    return len(matches) > 0, matches


def check_rule_003(rule, telemetry):
    """squ-amsi-003: AMSI Provider or Logging Service Disruption"""
    matches = []
    # Check all sources for EventID 7036 with Event Log stopped, or 1000/1001 amsi errors
    for src_name, events in telemetry.items():
        if isinstance(events, dict):
            events = [events]
        if not isinstance(events, list):
            continue
        for evt in events:
            if not isinstance(evt, dict):
                continue
            eid = evt.get("Id", evt.get("event_code", 0))
            text = event_text(evt)

            # eventlog_stopped condition
            if eid == 7036 and "Windows Event Log" in text and "stopped" in text.lower():
                matches.append({
                    "source": src_name,
                    "event_id": eid,
                    "condition": "eventlog_stopped",
                })

            # amsi_provider_error condition
            if eid in (1000, 1001) and "amsi" in text.lower():
                matches.append({
                    "source": src_name,
                    "event_id": eid,
                    "condition": "amsi_provider_error",
                })

    return len(matches) > 0, matches


def check_rule_004(rule, telemetry):
    """squ-amsi-004: Multi-Source AMSI Bypass Indicator Correlation"""
    script_keywords = ["AmsiScanBuffer", "VirtualProtect", "GetProcAddress"]
    ps_images = ["\\powershell.exe", "\\pwsh.exe", "\\cscript.exe", "\\wscript.exe"]

    script_indicator_events = []
    memory_indicator_events = []
    process_context_events = []

    # Scan all sources
    for src_name, events in telemetry.items():
        if isinstance(events, dict):
            events = [events]
        if not isinstance(events, list):
            continue
        for evt in events:
            if not isinstance(evt, dict):
                continue
            text = event_text(evt)

            # script_indicator
            if any(k in text for k in script_keywords):
                script_indicator_events.append({
                    "source": src_name,
                    "event_id": evt.get("Id", evt.get("event_code", "?")),
                    "record_id": evt.get("RecordId", evt.get("event_id", "?")),
                    "matched": [k for k in script_keywords if k in text],
                })

            # memory_indicator
            if "amsi.dll" in text.lower() and ("CallTrace" in text or "calltrace" in text.lower()):
                memory_indicator_events.append({
                    "source": src_name,
                    "event_id": evt.get("Id", evt.get("event_code", "?")),
                })

            # process_context: Image field ends with a PS-related exe
            if any(img in text for img in ps_images):
                process_context_events.append({
                    "source": src_name,
                    "event_id": evt.get("Id", evt.get("event_code", "?")),
                    "record_id": evt.get("RecordId", evt.get("event_id", "?")),
                })

    # condition: script_indicator AND (memory_indicator OR process_context)
    fired = len(script_indicator_events) > 0 and (
        len(memory_indicator_events) > 0 or len(process_context_events) > 0
    )

    detail = {
        "script_indicators": script_indicator_events[:5],
        "memory_indicators": memory_indicator_events[:5],
        "process_context": process_context_events[:5],
        "condition_result": fired,
    }
    return fired, [detail]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

RULE_CHECKERS = {
    "squ-amsi-001": check_rule_001,
    "squ-amsi-002": check_rule_002,
    "squ-amsi-003": check_rule_003,
    "squ-amsi-004": check_rule_004,
}


def main():
    print("=" * 72)
    print("SIGMA RULE VALIDATION REPORT  --  Run 3 (run_20261026_054313)")
    print("=" * 72)
    print()

    rules = load_sigma_rules()
    telemetry = load_telemetry()

    print(f"Loaded {len(rules)} Sigma rules from {SIGMA_DIR}")
    print(f"Loaded telemetry from {RUN_DIR}")
    print(f"  Files: {', '.join(t for t in telemetry if telemetry[t])}")
    print()

    results = []

    for rule in rules:
        rule_id = rule.get("id", "unknown")
        title = rule.get("title", "untitled")
        level = rule.get("level", "?")
        print("-" * 72)
        print(f"Rule: {rule_id}  |  Level: {level}")
        print(f"Title: {title}")
        print(f"File:  {rule.get('_file', '?')}")

        checker = RULE_CHECKERS.get(rule_id)
        if checker:
            fired, matches = checker(rule, telemetry)
            status = "FIRED" if fired else "DID NOT FIRE"
            print(f"Result: *** {status} ***  ({len(matches)} matching event group(s))")
            if matches:
                for m in matches[:10]:
                    print(f"  -> {json.dumps(m, default=str)}")
            results.append({
                "rule_id": rule_id,
                "title": title,
                "level": level,
                "fired": fired,
                "match_count": len(matches),
                "matches": matches[:10],
            })
        else:
            print(f"Result: NO CHECKER AVAILABLE for {rule_id}")
            results.append({
                "rule_id": rule_id,
                "title": title,
                "level": level,
                "fired": False,
                "match_count": 0,
                "matches": [],
            })
        print()

    # Summary
    fired_count = sum(1 for r in results if r["fired"])
    print("=" * 72)
    print("SUMMARY")
    print("=" * 72)
    print(f"Total rules tested:  {len(results)}")
    print(f"Rules that fired:    {fired_count}")
    print(f"Rules that did not:  {len(results) - fired_count}")
    print()
    for r in results:
        marker = "[FIRED]     " if r["fired"] else "[NOT FIRED] "
        print(f"  {marker} {r['rule_id']} - {r['title']} ({r['match_count']} matches)")
    print()

    # Write JSON report
    report_path = RUN_DIR / "sigma_validation_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump({"run_id": "run_20261026_054313", "results": results, "fired": fired_count, "total": len(results)}, f, indent=2, default=str)
    print(f"JSON report written to: {report_path}")


if __name__ == "__main__":
    main()
