"""Ingest lab run directories into the platform database.

Guarantees
----------
* Raw files are never modified. Each is checksummed (SHA-256) and registered.
* Ingestion is idempotent: a run whose dataset checksum is unchanged is skipped;
  a run whose files changed since ingestion is refused (historical runs are immutable).
* Events are de-duplicated on (channel, RecordId). The duplicate is kept and
  linked to the primary; counts use primaries only.
* Synthetic records are stored with provenance ``synthetic``.
* Every (execution, sensor) pair gets exactly one observation state. Absence of
  telemetry is ``missing`` or ``unverified`` - never ``not_observed``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import catalog
from .db import dumps, one, rows, scalar, utcnow, write
from .parsing import FILE_SOURCES, normalise, parse_ts, to_utc_str, utc_str
from .paths import Paths, get_paths

# Order matters: specific files first so the catch-all file's copies become the duplicates.
EVENT_FILES = ["scriptblock_4104", "module_4103", "security_4688", "sysmon", "defender_operational",
               "powershell_classic", "powershell_operational", "system_events"]
_CH_SHORT = {
    "Microsoft-Windows-PowerShell/Operational": "psop", "Windows PowerShell": "pscl", "Security": "sec",
    "Microsoft-Windows-Sysmon/Operational": "sysmon",
    "Microsoft-Windows-Windows Defender/Operational": "def", "System": "sys",
}
_SENSOR_FILE = {"ps_4104": "scriptblock_4104", "ps_4103": "module_4103", "sec_4688": "security_4688",
                "sysmon": "sysmon", "defender": "defender_operational", "system": "system_events"}
_INLINE_KEYS = {"scriptblock_4104": "ps_4104", "module_4103": "ps_4103", "security_4688": "sec_4688",
                "sysmon": "sysmon", "defender": "defender"}
_COLLECTOR_MARK = "RecordId = $_.RecordId"


class IngestError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def dataset_files(run_dir: Path) -> list[Path]:
    """Files that constitute the collected dataset (generated analysis outputs excluded)."""
    skip = {"analysis_report.md", "sigma_validation_report.json"}
    return sorted(p for p in run_dir.iterdir() if p.is_file() and p.name not in skip)


def dataset_checksum(run_dir: Path) -> str:
    h = hashlib.sha256()
    for p in dataset_files(run_dir):
        h.update(p.name.encode())
        h.update(sha256_file(p).encode())
    return h.hexdigest()


def parse_inline_counts(output: Any) -> dict[str, int]:
    """Per-sensor counts a test typed into its own ``output`` field."""
    if not isinstance(output, str) or not output:
        return {}
    out: dict[str, int] = {}
    try:
        data = json.loads(output)
    except ValueError:
        data = None
    if isinstance(data, dict):
        for k, v in data.items():
            if k in _INLINE_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool):
                out[_INLINE_KEYS[k]] = int(v)
        if isinstance(data.get("scriptblock_logged"), bool):
            out["ps_4104"] = 1 if data["scriptblock_logged"] else 0
        if isinstance(data.get("defender_triggered"), bool):
            out["defender"] = 1 if data["defender_triggered"] else 0
        return out
    m = re.match(r"^(\w+)_events=(\d+)$", output.strip())
    if m:
        key = m.group(1)
        sid = _INLINE_KEYS.get(key)
        if sid:
            out[sid] = int(m.group(2))
        return out
    m = re.match(r"^latency_ms=(-?\d+)$", output.strip())
    if m:
        out["ps_4104"] = 0 if int(m.group(1)) < 0 else 1
    return out


def _load_events(path: Path) -> list[dict[str, Any]]:
    data = load_json(path)
    if isinstance(data, dict):
        return [data]
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def _load_synthetic(path: Path) -> list[dict[str, Any]]:
    """Out-File -Append may concatenate several JSON objects in one file."""
    text = path.read_text(encoding="utf-8-sig").strip()
    if not text:
        return []
    dec = json.JSONDecoder()
    out, i = [], 0
    while i < len(text):
        while i < len(text) and text[i] in " \r\n\t,[]":
            i += 1
        if i >= len(text):
            break
        obj, j = dec.raw_decode(text, i)
        if isinstance(obj, dict):
            out.append(obj)
        elif isinstance(obj, list):
            out.extend(o for o in obj if isinstance(o, dict))
        i = j
    return out


def ingest_run(conn: sqlite3.Connection, run_dir: Path, paths: Paths | None = None,
               run_number: int | None = None) -> dict[str, Any]:
    paths = paths or get_paths()
    summary_path = run_dir / "run_summary.json"
    if not summary_path.exists():
        raise IngestError(f"{run_dir.name}: no run_summary.json")
    summary = load_json(summary_path)
    run_id = summary.get("run_id") or run_dir.name
    checksum = dataset_checksum(run_dir)

    existing = one(conn, "SELECT dataset_sha256 FROM runs WHERE run_id = ?", (run_id,))
    if existing:
        if existing["dataset_sha256"] == checksum:
            return {"run_id": run_id, "status": "unchanged"}
        raise IngestError(
            f"{run_id}: files changed since ingestion (stored {existing['dataset_sha256'][:12]}, now {checksum[:12]}). "
            "Historical runs are immutable; restore the original files or ingest the new capture under a new run id.")

    harness_version = int(summary.get("harness_version") or 1)
    collected_groups = {"A", "B"} if harness_version == 1 else {"A", "B", "C", "D", "E"}
    preflight = load_json(run_dir / "preflight.json") if (run_dir / "preflight.json").exists() else {}
    query_status = load_json(run_dir / "sensor_query_status.json") if (run_dir / "sensor_query_status.json").exists() else {}
    notes: list[str] = []

    # ---- executions -------------------------------------------------------
    tests = [t for t in summary.get("test_results", []) if t.get("test_id") in catalog.BY_ID]
    unknown = [t.get("test_id") for t in summary.get("test_results", []) if t.get("test_id") not in catalog.BY_ID]
    if unknown:
        notes.append(f"Ignored {len(unknown)} result(s) with unknown experiment id: {unknown}")
    execs = []
    for t in tests:
        s, e = parse_ts(t.get("start")), parse_ts(t.get("end"))
        label = t.get("safety")
        gt = catalog.BY_ID[t["test_id"]]["ground_truth"]
        if label and {"benign": "negative", "simulation": "positive"}.get(label) != gt:
            notes.append(f"{t['test_id']}: harness safety label '{label}' disagrees with catalogue ground truth '{gt}'")
        execs.append({"t": t, "start": s, "end": e, "id": f"{run_id}:{t['test_id']}"})
    execs.sort(key=lambda x: (x["start"] is None, x["start"]))
    for i, x in enumerate(execs):
        nxt = execs[i + 1]["start"] if i + 1 < len(execs) else None
        x["window_end"] = nxt if nxt else (x["end"] + timedelta(seconds=1) if x["end"] else None)

    offsets = {str(t.get("start", ""))[-6:] for t in tests if t.get("start")}
    declared = str(preflight.get("utc_offset", ""))[:6]
    if declared and offsets and declared not in offsets:
        notes.append(f"Preflight utc_offset is {declared} but execution timestamps carry {sorted(offsets)}; "
                     "the offset embedded in each timestamp is used.")

    # ---- events -----------------------------------------------------------
    events: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], str] = {}
    files_present: dict[str, int] = {}
    for stem in EVENT_FILES:
        path = run_dir / f"{stem}.json"
        if not path.exists():
            continue
        channel = FILE_SOURCES[stem]
        raws = _load_events(path)
        files_present[stem] = len(raws)
        for idx, raw in enumerate(raws):
            ev = normalise(raw, channel)
            if not ev["ts_utc"]:
                notes.append(f"{stem}.json[{idx}]: unparseable TimeCreated; event skipped")
                continue
            key = (channel, ev["record_id"] or f"noid-{stem}-{idx}")
            base_uid = f"{run_id}:{_CH_SHORT.get(channel, 'x')}:{key[1]}"
            if key in seen:
                ev["event_uid"] = f"{base_uid}:dup:{stem}"
                ev["duplicate_of"] = seen[key]
            else:
                ev["event_uid"] = base_uid
                ev["duplicate_of"] = None
                seen[key] = base_uid
            ev.update(raw_file=paths.rel(path), raw_index=idx, provenance="observed", derived_from=None)
            events.append(ev)

    syn_path = run_dir / "synthetic_events.json"
    if syn_path.exists():
        for idx, raw in enumerate(_load_synthetic(syn_path)):
            ts = utc_str(raw.get("timestamp_utc"))
            if not ts:
                continue
            desc = str(raw.get("description", ""))
            events.append({
                "event_uid": f"{run_id}:syn:{raw.get('event_id', idx)}", "duplicate_of": None,
                "sensor_id": "ps_4104", "channel": "synthetic (file only; never written to an event log)",
                "event_code": raw.get("event_code"), "record_id": None, "ts_utc": ts,
                "pid": None, "ppid": None, "process_name": None, "parent_process_name": None,
                "process_guid": None, "activity": "synthetic", "severity": "informational",
                "summary": "SYNTHETIC: " + desc[:140], "truncated": 0,
                "fields": {"EventID": raw.get("event_code"), "Channel": "synthetic", "ScriptBlockText": desc,
                           "is_synthetic": True, "declared_test": raw.get("test_id")},
                "raw_file": paths.rel(syn_path), "raw_index": idx, "provenance": "synthetic", "derived_from": None,
            })

    primaries = [e for e in events if not e["duplicate_of"]]
    dup_count = len(events) - len(primaries)
    if dup_count:
        notes.append(f"{dup_count} duplicate record(s): powershell_operational.json repeats records already in the 4103/4104 files.")
    trunc = sum(1 for e in primaries if e["truncated"])
    if trunc:
        notes.append(f"{trunc} event message(s) reached the harness's 2,000-character export limit and may be cut.")

    # harness PowerShell PID and process lineage
    ps_pids = Counter(e["pid"] for e in primaries if e["sensor_id"] in ("ps_4104", "ps_4103") and e["pid"])
    harness_pid = ps_pids.most_common(1)[0][0] if ps_pids else None
    parent_of = {e["pid"]: e["ppid"] for e in primaries if e["activity"] == "process_create" and e["pid"]}

    def descends(pid: int | None) -> bool:
        hops = 0
        while pid is not None and hops < 16:
            if pid == harness_pid:
                return True
            pid = parent_of.get(pid)
            hops += 1
        return False

    first_start = execs[0]["start"] if execs else None
    cmdline_blank = 0
    for ev in events:
        ts = parse_ts(ev["ts_utc"])
        ev["is_harness"] = 0
        ev["execution_id"] = None
        ev["attribution"] = "unattributed"
        text = str(ev["fields"].get("ScriptBlockText", ""))
        if ev["provenance"] == "synthetic":
            declared_test = ev["fields"].get("declared_test")
            if declared_test in catalog.BY_ID and any(x["t"]["test_id"] == declared_test for x in execs):
                ev["execution_id"], ev["attribution"] = f"{run_id}:{declared_test}", "declared"
            continue
        if _COLLECTOR_MARK in text or (first_start and ts and ts < first_start):
            ev["is_harness"], ev["attribution"] = 1, "harness"
            continue
        match = None
        for x in execs:
            if x["start"] and x["window_end"] and x["start"] <= ts < x["window_end"]:
                match = x
        if not match:
            continue
        ev["execution_id"] = match["id"]
        if ev["sensor_id"] in catalog.PROCESS_SENSORS:
            if harness_pid is not None and (descends(ev["pid"]) or descends(ev["ppid"])):
                ev["attribution"] = "lineage"
            else:
                ev["attribution"] = "time_window_only"
                ev["fields"]["_background"] = True
        else:
            ev["attribution"] = "time_window"
        if ev["sensor_id"] == "sec_4688" and not ev["fields"].get("CommandLine"):
            cmdline_blank += 1
    if cmdline_blank:
        notes.append(f"{cmdline_blank} Security 4688 record(s) have an empty command line: 'Include command line in process creation events' was not enabled on the lab host.")
    background = sum(1 for e in primaries if e["fields"].get("_background"))
    if background:
        notes.append(f"{background} process event(s) fall inside an execution window but do not descend from the harness process (background host activity).")

    # ---- sensor status ----------------------------------------------------
    channels = preflight.get("event_channels", {}) or {}
    etw = preflight.get("etw_providers", {}) or {}
    sysmon_installed = preflight.get("sysmon_installed")

    def channel_enabled(name: str) -> int | None:
        c = channels.get(name)
        return None if c is None else int(bool(c.get("enabled")))

    def count_for(sid: str) -> list[dict[str, Any]]:
        return [e for e in primaries if e["sensor_id"] == sid and e["provenance"] == "observed"]

    status_rows = []
    sensor_file_present: dict[str, bool] = {}
    for sid, _name, channel, *_ in catalog.SENSORS:
        evs = count_for(sid)
        last = max((e["ts_utc"] for e in evs), default=None)
        registered = None
        enabled = channel_enabled(channel)
        configured: int | None = None
        attempted: int | None
        qs = query_status.get(sid, {}) if isinstance(query_status, dict) else {}
        errors = str(qs.get("error") or "")
        file_stem = _SENSOR_FILE.get(sid)
        present = bool(file_stem and file_stem in files_present)
        if sid in ("ps_4104", "ps_4103") and "powershell_operational" in files_present:
            present = True
        sensor_file_present[sid] = present
        attempted = 1 if present else None
        if sid == "ps_4104":
            configured = None if preflight.get("scriptblock_logging") is None else int(bool(preflight["scriptblock_logging"]))
        elif sid == "ps_4103":
            configured = None if preflight.get("module_logging") is None else int(bool(preflight["module_logging"]))
        elif sid == "sysmon":
            configured = None if sysmon_installed is None else int(bool(sysmon_installed))
        elif sid == "defender":
            configured = None if preflight.get("defender_realtime") is None else int(bool(preflight["defender_realtime"]))
        elif sid == "etw_amsi":
            registered = None if "Microsoft-Antimalware-Scan-Interface" not in etw else int(bool(etw["Microsoft-Antimalware-Scan-Interface"]))
            attempted = 0
        elif sid == "etw_kernel":
            registered = None if "Microsoft-Windows-Kernel-Audit-API-Calls" not in etw else int(bool(etw["Microsoft-Windows-Kernel-Audit-API-Calls"]))
            attempted = 0
        elif sid == "ps_aux":
            attempted = 1 if ("powershell_classic" in files_present or "powershell_operational" in files_present) else None
            sensor_file_present[sid] = bool(attempted)

        if qs.get("status") in ("ok", "empty", "error"):
            attempted = 1
            sensor_file_present[sid] = qs["status"] != "error"

        if evs:
            state, evidence = "verified", f"{len(evs)} event(s) collected and parsed from the run's files."
        elif sid.startswith("etw_"):
            state = "registered_only" if registered else "not_collected"
            evidence = ("Provider registered per `logman query providers`; no trace session was started and no events were collected."
                        if registered else "No ETW trace session; nothing collected.")
        elif sid == "sysmon" and sysmon_installed is False:
            state, evidence = "unavailable", "Sysmon was not installed on the lab host for this run (preflight)."
        elif qs.get("status") == "empty":
            state, evidence = "collected_empty", "Harness recorded a successful query returning zero events."
        elif qs.get("status") == "error":
            state, evidence = "collection_error", "Harness recorded a failed query."
        elif present:
            state, evidence = "collected_empty", "Output file present with no events for this sensor."
        elif sid == "defender":
            state = "unverified"
            evidence = ("No output file. The harness writes one only when events exist and suppresses query errors, "
                        "so 'zero events' and 'query failed' cannot be told apart.")
        else:
            state, evidence = "not_collected", "No output file for this sensor in the run directory; the harness version used did not save it."
        status_rows.append((run_id, sid, registered, enabled, configured, attempted, len(evs), last, state, evidence, errors))

    # ---- observations -----------------------------------------------------
    obs_rows = []
    by_exec: dict[str, Counter] = {}
    for e in primaries:
        if (e["execution_id"] and e["provenance"] == "observed" and not e["is_harness"]
                and not e["fields"].get("_background")):
            by_exec.setdefault(e["execution_id"], Counter())[e["sensor_id"]] += 1
    state_of = {r[1]: r[8] for r in status_rows}
    for x in execs:
        t = x["t"]
        group = t["test_id"][0]
        inline = parse_inline_counts(t.get("output"))
        probe = catalog.BY_ID[t["test_id"]]["variables"].get("probe_sensor")
        for sid, *_ in catalog.SENSORS:
            if sid == "ps_aux":
                continue
            if sid.startswith("etw_"):
                obs_rows.append((run_id, x["id"], sid, "missing", None, "none", "ETW was never collected."))
            elif group in collected_groups:
                if sensor_file_present.get(sid):
                    n = by_exec.get(x["id"], Counter())[sid]
                    obs_rows.append((run_id, x["id"], sid, "observed" if n else "not_observed", n, "raw_events",
                                     "Events saved by the harness, attributed by time window; process events must descend from the harness process."))
                elif state_of.get(sid) == "unverified":
                    obs_rows.append((run_id, x["id"], sid, "unverified", None, "none",
                                     "No output file; zero events and a failed query are indistinguishable."))
                elif state_of.get(sid) == "unavailable":
                    obs_rows.append((run_id, x["id"], sid, "missing", None, "none", "Sensor not installed on the host for this run."))
                else:
                    obs_rows.append((run_id, x["id"], sid, "missing", None, "none", "Sensor not collected by the harness in this run."))
            elif sid in inline:
                n = inline[sid]
                obs_rows.append((run_id, x["id"], sid, "observed" if n else "not_observed", n, "inline_count",
                                 "Channel-wide count typed by the test itself; no events saved; not attributable to the test's process."))
            elif probe and sid != probe:
                obs_rows.append((run_id, x["id"], sid, "not_applicable", None, "none",
                                 "Single-channel probe by design; this sensor was not part of the test."))
            else:
                obs_rows.append((run_id, x["id"], sid, "missing", None, "none", "Not queried by this test and no events saved."))

    if harness_version == 1 and any(x["t"]["test_id"][0] in "CDE" for x in execs):
        notes.append("Telemetry was harvested between Group B and Group C; no raw events exist for Groups C, D and E.")

    # ---- write ------------------------------------------------------------
    if run_number is None:
        run_number = (scalar(conn, "SELECT COALESCE(MAX(run_number), 0) FROM runs WHERE kind='lab_collection'") or 0) + 1
    start, end = utc_str(summary.get("start_time")), utc_str(summary.get("end_time"))
    with write(conn):
        conn.execute(
            """INSERT INTO runs (run_id, kind, label, run_number, profile_id, parent_run_id, started_utc, finished_utc,
                   duration_s, host, source_dir, harness, status, data_provenance, dataset_sha256, config_id,
                   params_json, notes_json, ingested_utc)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, "lab_collection", f"Run {run_number}", run_number, "BASELINE", None, start, end,
             summary.get("duration_seconds"), preflight.get("hostname"), paths.rel(run_dir),
             f"full_lab_run.ps1 (harness v{harness_version})",
             "completed" if not summary.get("failed") else "partial",
             "observed", checksum, None,
             dumps({"total_tests": summary.get("total_tests"), "passed": summary.get("passed"),
                    "failed": summary.get("failed", 0), "harness_pid": harness_pid,
                    "collected_groups": sorted(collected_groups)}),
             dumps(notes), utcnow()))
        if preflight:
            mj = dumps(preflight)
            conn.execute("INSERT INTO environment_manifests VALUES (?,?,?)",
                         (run_id, mj, hashlib.sha256(mj.encode()).hexdigest()))
        for x in execs:
            t = x["t"]
            dur = (x["end"] - x["start"]).total_seconds() * 1000 if x["start"] and x["end"] else None
            extra = {k: v for k, v in t.items() if k not in ("test_id", "name", "status", "start", "end", "category", "safety", "output")}
            conn.execute(
                "INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (x["id"], run_id, t["test_id"], "BASELINE", to_utc_str(x["start"]), to_utc_str(x["end"]),
                 to_utc_str(x["window_end"]), dur, t.get("status", "unknown"),
                 None if t.get("output") is None else str(t.get("output")),
                 dumps({"harness_safety_label": t.get("safety"), "harness_category": t.get("category"),
                        "original_start": t.get("start"), "original_end": t.get("end"), **extra})))
        conn.executemany("INSERT INTO sensor_status VALUES (?,?,?,?,?,?,?,?,?,?,?)", status_rows)
        conn.executemany(
            """INSERT INTO events (event_uid, run_id, execution_id, attribution, sensor_id, channel, event_code, record_id,
                   ts_utc, pid, ppid, process_name, parent_process_name, process_guid, activity, severity, provenance,
                   is_harness, duplicate_of, truncated, content_withheld, summary, fields_json, raw_file, raw_index, derived_from)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?,?)""",
            [(e["event_uid"], run_id, e["execution_id"], e["attribution"], e["sensor_id"], e["channel"], e["event_code"],
              e["record_id"], e["ts_utc"], e["pid"], e["ppid"], e["process_name"], e["parent_process_name"],
              e["process_guid"], e["activity"], e["severity"], e["provenance"], e["is_harness"], e["duplicate_of"],
              e["truncated"], e["summary"], dumps(e["fields"]), e["raw_file"], e["raw_index"], e["derived_from"])
             for e in events])
        conn.executemany("INSERT INTO observations VALUES (?,?,?,?,?,?,?)", obs_rows)
        now = utcnow()
        for p in sorted(q for q in run_dir.rglob("*") if q.is_file()):
            kind = ("raw_telemetry" if p.stem in EVENT_FILES else
                    "synthetic" if p.name == "synthetic_events.json" else
                    "environment_manifest" if p.name == "preflight.json" else
                    "run_summary" if p.name == "run_summary.json" else "legacy_analysis_output")
            conn.execute(
                "INSERT OR IGNORE INTO evidence_files (run_id, rel_path, kind, sha256, size, provenance, registered_utc) VALUES (?,?,?,?,?,?,?)",
                (run_id, paths.rel(p), kind, sha256_file(p), p.stat().st_size,
                 "synthetic" if kind == "synthetic" else "derived" if kind == "legacy_analysis_output" else "observed", now))
    return {"run_id": run_id, "status": "ingested", "executions": len(execs), "events": len(primaries),
            "duplicates": dup_count, "notes": notes}


def ingest_all(conn: sqlite3.Connection, paths: Paths | None = None) -> list[dict[str, Any]]:
    paths = paths or get_paths()
    results = []
    if not paths.runs.exists():
        return results
    for d in sorted(p for p in paths.runs.iterdir() if p.is_dir() and p.name.startswith("run_")):
        try:
            results.append(ingest_run(conn, d, paths))
        except IngestError as exc:
            results.append({"run_id": d.name, "status": "refused", "error": str(exc)})
    return results


def raw_record(paths: Paths, raw_file: str | None, raw_index: int | None) -> Any:
    """Fetch the original exported record an event row points at."""
    if not raw_file or raw_index is None:
        return None
    p = paths.root / raw_file
    if not p.exists():
        return None
    data = _load_synthetic(p) if p.name == "synthetic_events.json" else _load_events(p)
    return data[raw_index] if 0 <= raw_index < len(data) else None


DATASET_KINDS = ("raw_telemetry", "synthetic", "environment_manifest", "run_summary", "derived_events", "profile_configuration")


def verify_checksums(conn: sqlite3.Connection, paths: Paths | None = None, run_id: str | None = None,
                     dataset_only: bool = False) -> dict[str, Any]:
    """Re-hash registered files. ``dataset_only`` restricts to the files a run's results are computed from."""
    paths = paths or get_paths()
    where, params = [], []
    if run_id:
        where.append("run_id = ?")
        params.append(run_id)
    if dataset_only:
        where.append("kind IN (%s)" % ",".join("?" * len(DATASET_KINDS)))
        params.extend(DATASET_KINDS)
    q = "SELECT run_id, rel_path, kind, sha256 FROM evidence_files" + (" WHERE " + " AND ".join(where) if where else "")
    ok, bad = 0, []
    for r in rows(conn, q, params):
        p = paths.root / r["rel_path"]
        if not p.exists():
            bad.append({**r, "problem": "file missing"})
        elif sha256_file(p) != r["sha256"]:
            bad.append({**r, "problem": "checksum mismatch"})
        else:
            ok += 1
    return {"verified": ok, "failed": bad, "checked_utc": utcnow()}
