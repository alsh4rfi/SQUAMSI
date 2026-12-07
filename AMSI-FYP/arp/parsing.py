"""Parsers: raw exported Windows event records -> normalised field dictionaries.

The lab harness exported each event as
``{Id, RecordId, TimeCreated, ProcessId, Message, ...}`` with ``Message``
truncated to 2,000 characters. The structured data (real PID, parent, image)
is inside ``Message`` and is recovered here. Field names follow the Windows /
Sigma taxonomy so that Sigma rules evaluate against them unchanged.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

TRUNCATION_LIMIT = 2000

_TS = re.compile(
    r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$"
)


def parse_ts(value: Any) -> datetime | None:
    """Parse ISO-8601 with up to 7 fractional digits. Naive input is rejected (None)
    unless it ends in Z or carries an offset: silently assuming a zone is how
    execution windows drift by an hour."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else None
    if not isinstance(value, str):
        return None
    m = _TS.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    if tz is None:
        return None
    micro = int((frac or "0")[:6].ljust(6, "0"))
    if tz == "Z":
        off = timedelta(0)
    else:
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        off = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
    dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=timezone(off))
    return dt.astimezone(timezone.utc)


def to_utc_str(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def utc_str(value: Any) -> str | None:
    return to_utc_str(parse_ts(value))


def basename(path: str | None) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower() or None


def _int(v: str | None) -> int | None:
    if v is None:
        return None
    v = v.strip()
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


def _kv_lines(message: str, sep: str = ":") -> dict[str, str]:
    out: dict[str, str] = {}
    for line in message.replace("\r", "").split("\n"):
        if sep in line:
            k, v = line.split(sep, 1)
            k = k.strip()
            if k and k not in out and " " not in k:
                out[k] = v.strip()
    return out


def parse_sysmon(message: str) -> dict[str, Any]:
    kv = _kv_lines(message)
    f: dict[str, Any] = {}
    for k in ("RuleName", "UtcTime", "ProcessGuid", "Image", "CommandLine", "CurrentDirectory", "User",
              "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentImage", "ParentCommandLine",
              "OriginalFileName", "SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "TargetFilename"):
        if k in kv:
            f[k] = kv[k]
    f["ProcessId"] = _int(kv.get("ProcessId"))
    f["ParentProcessId"] = _int(kv.get("ParentProcessId"))
    return f


_4688 = {
    "New Process ID": "NewProcessId", "New Process Name": "NewProcessName",
    "Creator Process ID": "CreatorProcessId", "Creator Process Name": "ParentProcessName",
    "Process Command Line": "CommandLine", "Token Elevation Type": "TokenElevationType",
    "Mandatory Label": "MandatoryLabel",
}


def parse_4688(message: str) -> dict[str, Any]:
    f: dict[str, Any] = {}
    accounts: list[str] = []
    for line in message.replace("\r", "").split("\n"):
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if k == "Account Name":
            accounts.append(v)
        elif k in _4688 and _4688[k] not in f:
            f[_4688[k]] = v
    f["ProcessId"] = _int(f.get("NewProcessId"))
    f["ParentProcessId"] = _int(f.get("CreatorProcessId"))
    f["Image"] = f.get("NewProcessName")
    f["ParentImage"] = f.get("ParentProcessName")
    if accounts:
        f["SubjectUserName"] = accounts[0]
    return f


def _context(message: str) -> dict[str, str]:
    """PowerShell 'Context:' / 'Context Information:' block (both ' = ' and '=' forms)."""
    out: dict[str, str] = {}
    for line in message.replace("\r", "").split("\n"):
        s = line.strip()
        m = re.match(r"^([A-Za-z][A-Za-z ]{1,24}?)\s*=\s?(.*)$", s)
        if m:
            key = m.group(1).replace(" ", "")
            out.setdefault(key, m.group(2).strip())
    return out


def parse_4104(message: str) -> dict[str, Any]:
    f: dict[str, Any] = {}
    m = re.match(r"Creating Scriptblock text \((\d+) of (\d+)\):\r?\n", message)
    body = message
    if m:
        f["MessageNumber"], f["MessageTotal"] = int(m.group(1)), int(m.group(2))
        body = message[m.end():]
    tail = re.search(r"\r?\n\r?\nScriptBlock ID: ([0-9a-fA-F-]+)(?:\r?\nPath: (.*))?\s*$", body)
    if tail:
        f["ScriptBlockId"] = tail.group(1)
        if tail.group(2):
            f["Path"] = tail.group(2).strip()
        body = body[:tail.start()]
    f["ScriptBlockText"] = body
    return f


def parse_4103(message: str) -> dict[str, Any]:
    f: dict[str, Any] = {}
    parts = re.split(r"\r?\n\r?\n\r?\nContext:\s*\r?\n", message, maxsplit=1)
    f["Payload"] = parts[0]
    ctx = _context(parts[1]) if len(parts) > 1 else {}
    if ctx:
        f["ContextInfo"] = parts[1][:600]
    for src, dst in (("HostApplication", "HostApplication"), ("CommandName", "CommandName"),
                     ("ScriptName", "ScriptName"), ("User", "User"), ("HostName", "HostName")):
        if ctx.get(src):
            f[dst] = ctx[src]
    return f


def parse_800(message: str) -> dict[str, Any]:
    f: dict[str, Any] = {}
    m = re.match(r"Pipeline execution details for command line:\s*(.*?)\r?\n", message)
    if m:
        f["CommandLine"] = m.group(1).strip()
    d = re.split(r"\r?\nDetails:\s*\r?\n", message, maxsplit=1)
    if len(d) > 1:
        f["Payload"] = d[1]
    ctx = _context(d[0])
    for k in ("HostApplication", "ScriptName", "UserId", "HostName"):
        if ctx.get(k):
            f[k] = ctx[k]
    return f


def parse_4100(message: str) -> dict[str, Any]:
    f: dict[str, Any] = {}
    m = re.match(r"Error Message = (.*?)\r?\n", message)
    if m:
        f["ErrorMessage"] = m.group(1).strip()
    ctx = _context(message)
    for k in ("HostApplication", "Severity", "ScriptName"):
        if ctx.get(k):
            f[k] = ctx[k]
    return f


_SYSMON_ACTIVITY = {1: "process_create", 5: "process_terminate", 10: "process_access", 11: "file_create",
                    7: "image_load", 3: "network_connect"}
_LEVEL = {1: "critical", 2: "error", 3: "warning", 4: "informational", 5: "verbose", 0: "informational"}

# file stem -> (sensor resolver, channel)
FILE_SOURCES = {
    "scriptblock_4104": "Microsoft-Windows-PowerShell/Operational",
    "module_4103": "Microsoft-Windows-PowerShell/Operational",
    "powershell_operational": "Microsoft-Windows-PowerShell/Operational",
    "powershell_classic": "Windows PowerShell",
    "security_4688": "Security",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "defender_operational": "Microsoft-Windows-Windows Defender/Operational",
    "system_events": "System",
}


def sensor_for(channel: str, event_code: int | None) -> str:
    if channel == "Microsoft-Windows-PowerShell/Operational":
        return {4104: "ps_4104", 4103: "ps_4103"}.get(event_code or 0, "ps_aux")
    if channel == "Windows PowerShell":
        return "ps_aux"
    if channel == "Security":
        return "sec_4688"
    if channel == "Microsoft-Windows-Sysmon/Operational":
        return "sysmon"
    if channel == "Microsoft-Windows-Windows Defender/Operational":
        return "defender"
    if channel == "System":
        return "system"
    if channel.startswith("ETW: Microsoft-Antimalware"):
        return "etw_amsi"
    if channel.startswith("ETW:"):
        return "etw_kernel"
    return "ps_aux"


def normalise(raw: dict[str, Any], channel: str) -> dict[str, Any]:
    """Return the normalised projection of one exported event record."""
    code = raw.get("Id")
    code = int(code) if isinstance(code, (int, float)) or (isinstance(code, str) and code.isdigit()) else None
    msg = raw.get("Message") or ""
    sensor = sensor_for(channel, code)
    fields: dict[str, Any] = {"EventID": code, "Channel": channel}
    pid = ppid = None
    proc = parent = guid = None
    activity = "other"
    summary = msg.replace("\r", "").split("\n", 1)[0][:160]

    if sensor == "sysmon":
        fields.update(parse_sysmon(msg))
        pid, ppid = fields.get("ProcessId"), fields.get("ParentProcessId")
        proc, parent = basename(fields.get("Image")), basename(fields.get("ParentImage"))
        guid = fields.get("ProcessGuid")
        activity = _SYSMON_ACTIVITY.get(code or 0, "sysmon_other")
        summary = f"{activity.replace('_', ' ')}: {proc or '?'} (pid {pid})" + (f" ← {parent} (pid {ppid})" if parent else "")
    elif sensor == "sec_4688":
        fields.update(parse_4688(msg))
        pid, ppid = fields.get("ProcessId"), fields.get("ParentProcessId")
        proc, parent = basename(fields.get("Image")), basename(fields.get("ParentImage"))
        activity = "process_create"
        summary = f"process create: {proc or '?'} (pid {pid}) ← {parent or '?'} (pid {ppid})"
    elif sensor == "ps_4104":
        fields.update(parse_4104(msg))
        pid = raw.get("ProcessId")
        proc = "powershell.exe"
        activity = "script_block"
        text = " ".join((fields.get("ScriptBlockText") or "").split())
        summary = "script block: " + text[:130]
    elif sensor == "ps_4103":
        fields.update(parse_4103(msg))
        pid = raw.get("ProcessId")
        proc = basename((fields.get("HostApplication") or "").split(" -")[0]) or "powershell.exe"
        activity = "module_invocation"
        summary = "command invocation: " + (fields.get("CommandName") or " ".join(fields["Payload"].split())[:60])
    elif channel == "Windows PowerShell":
        fields.update(parse_800(msg))
        proc = basename((fields.get("HostApplication") or "").split(" -")[0])
        activity = "pipeline_execution"
        summary = "pipeline: " + (fields.get("CommandLine") or "")[:120]
    elif code == 4100:
        fields.update(parse_4100(msg))
        pid = raw.get("ProcessId")
        proc = "powershell.exe"
        activity = "engine_error"
        summary = "engine error: " + (fields.get("ErrorMessage") or "")[:120]
    elif sensor == "system":
        activity = "service_state"
        fields["Message"] = msg
        m = re.match(r"The (.+?) service entered the (\w+) state", msg)
        if m:
            fields["param1"], fields["param2"] = m.group(1), m.group(2)
    elif sensor == "defender":
        pid = raw.get("ProcessId")
        activity = "defender_event"
        fields["Message"] = msg
    else:
        fields["Message"] = msg
        pid = raw.get("ProcessId")

    level = raw.get("Level")
    sev = _LEVEL.get(level) if isinstance(level, int) else None
    if not sev:
        sev = str(raw.get("LevelDisplayName") or fields.get("Severity") or "informational").lower()
        sev = {"information": "informational"}.get(sev, sev)
    for k in ("UserId",):
        if raw.get(k) and k not in fields:
            fields[k] = raw[k]
    return {
        "sensor_id": sensor, "channel": channel, "event_code": code,
        "record_id": None if raw.get("RecordId") is None else str(raw.get("RecordId")),
        "ts_utc": utc_str(raw.get("TimeCreated")),
        "pid": pid if isinstance(pid, int) else None, "ppid": ppid if isinstance(ppid, int) else None,
        "process_name": proc, "parent_process_name": parent, "process_guid": guid,
        "activity": activity, "severity": sev, "summary": summary,
        # harness v1 exported Message.Substring(0, 2000): exactly 2,000 characters means it was cut
        "truncated": 1 if len(msg) == TRUNCATION_LIMIT else 0,
        "fields": fields,
    }
