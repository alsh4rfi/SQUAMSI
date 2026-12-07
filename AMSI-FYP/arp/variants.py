"""Experimental variant engine: observation-profile emulation.

What this is
------------
A profile is a documented transformation of *recorded* lab telemetry (plus, when
asked, clearly labelled synthetic records). The transformed dataset is scored by
the same detection engine as the lab run. The question answered is:

    "How does the measured detection footprint change when the evidence
     available to the detector changes in this specific way?"

What this is not
----------------
No profile executes anything on any host, produces a command, alters a script,
or changes how a security control behaves. A profile is not a bypass variant
and a profile's result says nothing about whether any technique would evade
Microsoft Defender.

Rules that keep the comparison honest
-------------------------------------
* A sensor removed by a profile yields ``missing`` outcomes, never ``not_detected``.
* Script content withheld by a profile makes content rules ``missing``.
* Derived events keep a pointer to the observed event they came from.
* Detections that rest only on synthetic records are reported separately.
* Emulated runs are immutable and addressed by a hash of their parameters.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections import defaultdict
from datetime import timedelta
from typing import Any

from . import analysis, catalog, stats
from .db import dumps, expand, loads, one, rows, utcnow, write
from .detection import DetectionEngine
from .ingest import sha256_file
from .parsing import parse_ts, to_utc_str
from .paths import Paths, get_paths

_CONTENT_FIELDS = ("ScriptBlockText", "Payload", "CommandLine", "ContextInfo", "ErrorMessage")
RELABEL_FROM, RELABEL_TO = "powershell.exe", "research-host.exe"


class VariantError(ValueError):
    pass


def validate_variables(variables: dict[str, Any]) -> dict[str, Any]:
    """Accept only the documented, safe parameters with allowed values."""
    v = dict(catalog.DEFAULT_VARS)
    for k, val in (variables or {}).items():
        if k not in catalog.DEFAULT_VARS:
            raise VariantError(f"Unknown variable {k!r}")
        choices = catalog.VARIABLE_CHOICES[k]
        if isinstance(catalog.DEFAULT_VARS[k], list):
            if not isinstance(val, list) or any(x not in choices for x in val):
                raise VariantError(f"{k}: values must be drawn from {choices}")
            v[k] = sorted(set(val))
        else:
            if val not in choices:
                raise VariantError(f"{k}: {val!r} is not one of {choices}")
            v[k] = val
    if v["script_content"] == "recorded":
        v["content_withheld_sensors"] = []
    elif not v["content_withheld_sensors"]:
        v["content_withheld_sensors"] = list(catalog.CONTENT_SENSORS)
    if v["timing_profile"] == "recorded" and v["event_sequence"] == "recorded":
        v["timing_offset_s"] = 0
    elif v["timing_offset_s"] == 0:
        raise VariantError("A stretched timing profile or changed sequence needs a non-zero timing_offset_s")
    return v


def emulated_run_id(profile_id: str, reference_run_id: str, variables: dict[str, Any]) -> str:
    h = hashlib.sha256(dumps([profile_id, reference_run_id, variables]).encode()).hexdigest()[:10]
    return f"emu_{profile_id.lower().replace('-', '')}_{reference_run_id[-6:]}_{h}"


def transform(events: list[dict[str, Any]], variables: dict[str, Any], run_id: str,
              exec_map: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Apply a profile to a list of observed events. Pure; returns (derived events, log lines)."""
    log: list[str] = []
    unavailable = set(variables["sensors_unavailable"])
    withheld = set(variables["content_withheld_sensors"]) if variables["script_content"] == "withheld" else set()
    offset = float(variables["timing_offset_s"])
    if variables["event_sequence"] == "process_first":
        offset = -abs(offset)
    out: list[dict[str, Any]] = []
    dropped = defaultdict(int)
    for src in events:
        if src["provenance"] == "synthetic":
            continue                      # the reference run's own synthetic record is never replayed
        if src["sensor_id"] in unavailable:
            dropped[src["sensor_id"]] += 1
            continue
        e = dict(src)
        e["fields"] = dict(src["fields"])
        e["event_uid"] = f"{run_id}:{src['event_uid'].split(':', 1)[1]}"
        e["run_id"] = run_id
        e["derived_from"] = src["event_uid"]
        e["provenance"] = "derived"
        e["execution_id"] = exec_map.get(src["execution_id"]) if src.get("execution_id") else None
        e["content_withheld"] = 0
        if e["sensor_id"] in withheld:
            removed = [k for k in _CONTENT_FIELDS if k in e["fields"]]
            for k in removed:
                del e["fields"][k]
            e["content_withheld"] = 1
            e["summary"] = f"{e['activity'].replace('_', ' ')}: [script content withheld by profile]"
        if e["sensor_id"] in catalog.PROCESS_SENSORS:
            if offset:
                e["ts_utc"] = to_utc_str(parse_ts(e["ts_utc"]) + timedelta(seconds=offset))
                e["fields"]["_time_shift_s"] = offset
            if variables["process_context"] == "relabelled":
                for k in ("ParentImage", "ParentProcessName", "ParentCommandLine"):
                    if isinstance(e["fields"].get(k), str) and RELABEL_FROM in e["fields"][k].lower():
                        e["fields"][k] = e["fields"][k].replace("powershell.exe", RELABEL_TO).replace("PowerShell.exe", RELABEL_TO)
                if e.get("parent_process_name") == RELABEL_FROM:
                    e["parent_process_name"] = RELABEL_TO
                    e["summary"] = e["summary"].replace(RELABEL_FROM, RELABEL_TO)
                e["fields"]["_relabelled"] = True
        out.append(e)
    for s, n in sorted(dropped.items()):
        log.append(f"sensor {s}: {n} event(s) withheld; outcomes for this sensor become 'missing'")
    if withheld:
        log.append(f"script content withheld for: {', '.join(sorted(withheld))}")
    if offset:
        log.append(f"process-sensor events shifted by {offset:+g} s")
    if variables["process_context"] == "relabelled":
        log.append(f"host process label '{RELABEL_FROM}' replaced by '{RELABEL_TO}' on derived process events")
    if variables["include_synthetic"]:
        target = next((v for k, v in exec_map.items() if k.endswith(":B01")), None)
        anchor = next((e for e in out if e["execution_id"] == target), None) or (out[0] if out else None)
        if target and anchor and "ps_4104" not in unavailable:
            text = "[SYNTHETIC - platform generated] inert reference text: 'AmsiScanBuffer' (string only; nothing executed)"
            syn = {
                "event_uid": f"{run_id}:syn:b01-inert-reference", "run_id": run_id, "execution_id": target,
                "attribution": "declared", "sensor_id": "ps_4104",
                "channel": "synthetic (platform generated; never written to an event log)", "event_code": 4104,
                "record_id": None, "ts_utc": one_ms_after(exec_start(anchor, target, out)), "pid": None, "ppid": None,
                "process_name": None, "parent_process_name": None, "process_guid": None, "activity": "synthetic",
                "severity": "informational", "provenance": "synthetic", "is_harness": 0, "duplicate_of": None,
                "truncated": 0, "content_withheld": 1 if "ps_4104" in withheld else 0,
                "summary": "SYNTHETIC: inert API-name reference",
                "fields": {"EventID": 4104, "Channel": "synthetic", "is_synthetic": True,
                           **({} if "ps_4104" in withheld else {"ScriptBlockText": text})},
                "raw_file": None, "raw_index": None, "derived_from": None,
            }
            out.append(syn)
            log.append("1 labelled synthetic record added to B01 (detections resting on it are reported separately)")
    out.sort(key=lambda e: (e["ts_utc"], e["event_uid"]))
    return out, log


def exec_start(anchor: dict[str, Any], target: str, events: list[dict[str, Any]]) -> str:
    return anchor["ts_utc"]


def one_ms_after(ts: str) -> str:
    return to_utc_str(parse_ts(ts) + timedelta(milliseconds=1))  # type: ignore[return-value]


def run_profile(conn: sqlite3.Connection, profile_id: str, reference_run_id: str,
                variables: dict[str, Any] | None = None, engine: DetectionEngine | None = None,
                paths: Paths | None = None, log: Any = None) -> dict[str, Any]:
    """Execute a profile against a reference lab run. Idempotent for identical parameters."""
    paths = paths or get_paths()
    say = log or (lambda _m: None)
    profile = expand(one(conn, "SELECT * FROM profiles WHERE profile_id = ?", (profile_id,)))
    if not profile:
        raise VariantError(f"Unknown profile {profile_id!r}")
    if profile["kind"] == "reference":
        raise VariantError("BASELINE is the lab measurement itself; it is not emulated. Compare against it instead.")
    ref = expand(one(conn, "SELECT * FROM runs WHERE run_id = ? AND kind = 'lab_collection'", (reference_run_id,)))
    if not ref:
        raise VariantError(f"Reference run {reference_run_id!r} is not an ingested lab run")
    defaults = validate_variables(profile["variables"])
    v = validate_variables({**profile["variables"], **(variables or {})})
    customised = v != defaults
    run_id = emulated_run_id(profile_id, reference_run_id, v)
    engine = engine or analysis.get_engine(conn, paths)

    if not one(conn, "SELECT 1 FROM runs WHERE run_id = ?", (run_id,)):
        t0 = time.perf_counter()
        ref_obs = analysis.load_observations(conn, reference_run_id)
        ref_execs = [x for x in analysis.load_executions(conn, reference_run_id)
                     if any(o["basis"] == "raw_events" for o in ref_obs.get(x["execution_id"], {}).values())]
        if not ref_execs:
            raise VariantError("The reference run has no executions with saved events to replay")
        exec_map = {x["execution_id"]: f"{run_id}:{x['experiment_id']}" for x in ref_execs}
        src_events = [e for e in analysis.load_events(conn, reference_run_id)
                      if e.get("execution_id") in exec_map]
        say(f"replaying {len(src_events)} recorded event(s) from {reference_run_id} across {len(ref_execs)} execution(s)")
        events, tlog = transform(src_events, v, run_id, exec_map)
        for line in tlog:
            say(line)

        unavailable = set(v["sensors_unavailable"])
        withheld = set(v["content_withheld_sensors"]) if v["script_content"] == "withheld" else set()
        counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for e in events:
            if e["execution_id"] and e["provenance"] == "derived" and not e["fields"].get("_background"):
                counts[e["execution_id"]][e["sensor_id"]] += 1
        obs_rows = []
        for x in ref_execs:
            new_id = exec_map[x["execution_id"]]
            for sid, o in ref_obs[x["execution_id"]].items():
                if sid in unavailable:
                    obs_rows.append((run_id, new_id, sid, "missing", None, "none", "Profile: sensor treated as not collected."))
                elif o["basis"] == "raw_events":
                    n = counts[new_id][sid]
                    note = "Replayed from recorded events."
                    if sid in withheld:
                        note += " Script content withheld by profile."
                    obs_rows.append((run_id, new_id, sid, "observed" if n else "not_observed", n, "raw_events", note))
                else:
                    obs_rows.append((run_id, new_id, sid, o["state"], o["event_count"], o["basis"], o["note"]))

        out_dir = paths.derived / "runs" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "events.jsonl", "w", encoding="utf-8", newline="\n") as fh:
            for e in events:
                fh.write(json.dumps({k: e[k] for k in ("event_uid", "derived_from", "provenance", "execution_id",
                                                        "sensor_id", "channel", "event_code", "ts_utc", "pid", "ppid",
                                                        "process_name", "parent_process_name", "activity",
                                                        "content_withheld", "fields")},
                                    ensure_ascii=False, sort_keys=True) + "\n")
        (out_dir / "profile.json").write_text(json.dumps({
            "run_id": run_id, "profile_id": profile_id, "profile_name": profile["name"],
            "hypothesis": profile["hypothesis"], "variables": v, "customised": customised,
            "reference_run_id": reference_run_id, "reference_dataset_sha256": ref["dataset_sha256"],
            "transformation_log": tlog, "safety": profile["safety_classification"],
            "nature": "behavioural emulation over recorded telemetry; not a bypass; nothing executed on any host",
        }, indent=2, ensure_ascii=False), encoding="utf-8")

        provenance = "derived+synthetic" if any(e["provenance"] == "synthetic" for e in events) else "derived"
        now = utcnow()
        elapsed = time.perf_counter() - t0
        ref_status = rows(conn, "SELECT * FROM sensor_status WHERE run_id = ?", (reference_run_id,))
        with write(conn):
            conn.execute(
                """INSERT INTO runs (run_id, kind, label, run_number, profile_id, parent_run_id, started_utc, finished_utc,
                       duration_s, host, source_dir, harness, status, data_provenance, dataset_sha256, config_id,
                       params_json, notes_json, ingested_utc)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, "variant_emulation", f"{profile['name']} on {ref['label']}" + (" (custom)" if customised else ""),
                 None, profile_id, reference_run_id, now, now, round(elapsed, 4), "analysis host (no lab execution)",
                 paths.rel(out_dir), "arp.variants (replay emulation)", "completed", provenance,
                 sha256_file(out_dir / "events.jsonl"), None,
                 dumps({"variables": v, "customised": customised, "reference_run_id": reference_run_id}),
                 dumps(tlog + ["Emulated run: derived from recorded telemetry. Not a lab measurement."]), now))
            for x in ref_execs:
                conn.execute("INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (exec_map[x["execution_id"]], run_id, x["experiment_id"], profile_id, x["started_utc"],
                              x["finished_utc"], x["window_end_utc"], x["duration_ms"], "replayed", x["output_raw"],
                              dumps({"replayed_from": x["execution_id"]})))
            for s in ref_status:
                sid = s["sensor_id"]
                n = sum(1 for e in events if e["sensor_id"] == sid and e["provenance"] == "derived")
                if sid in unavailable:
                    state, ev = "withheld_by_profile", "Profile treats this sensor as not collected."
                elif sid in withheld and n:
                    state, ev = "content_withheld", f"{n} replayed event(s); script content withheld by profile."
                elif n:
                    state, ev = "replayed", f"{n} event(s) replayed from {reference_run_id}."
                else:
                    state, ev = s["state"], "As in the reference run: " + s["evidence"]
                conn.execute("INSERT INTO sensor_status VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (run_id, sid, s["provider_registered"], s["channel_enabled"], s["logging_configured"],
                              s["collection_attempted"], n, max((e["ts_utc"] for e in events if e["sensor_id"] == sid), default=None),
                              state, ev, ""))
            conn.executemany(
                """INSERT INTO events (event_uid, run_id, execution_id, attribution, sensor_id, channel, event_code, record_id,
                       ts_utc, pid, ppid, process_name, parent_process_name, process_guid, activity, severity, provenance,
                       is_harness, duplicate_of, truncated, content_withheld, summary, fields_json, raw_file, raw_index, derived_from)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,NULL,?,?,?,?,?,?,?)""",
                [(e["event_uid"], run_id, e["execution_id"], e["attribution"], e["sensor_id"], e["channel"], e["event_code"],
                  e["record_id"], e["ts_utc"], e["pid"], e["ppid"], e["process_name"], e["parent_process_name"],
                  e["process_guid"], e["activity"], e["severity"], e["provenance"], e["truncated"], e["content_withheld"],
                  e["summary"], dumps(e["fields"]), e.get("raw_file"), e.get("raw_index"), e["derived_from"]) for e in events])
            conn.executemany("INSERT INTO observations VALUES (?,?,?,?,?,?,?)", obs_rows)
            for f, kind in (("events.jsonl", "derived_events"), ("profile.json", "profile_configuration")):
                p = out_dir / f
                conn.execute("INSERT OR IGNORE INTO evidence_files (run_id, rel_path, kind, sha256, size, provenance, registered_utc) VALUES (?,?,?,?,?,?,?)",
                             (run_id, paths.rel(p), kind, sha256_file(p), p.stat().st_size, "derived", now))
        say(f"stored emulated run {run_id} ({len(events)} event(s), {elapsed * 1000:.0f} ms)")
        created = True
    else:
        say(f"emulated run {run_id} already exists; reusing (emulated runs are immutable)")
        created = False

    res = analysis.analyse_run(conn, run_id, engine, paths)
    say(f"scored: analysis {res['analysis_id']}, {res['detections']} detection(s)")
    verdict = evaluate_hypothesis(conn, run_id, engine)
    say(f"hypothesis: {verdict['verdict']}")
    return {"run_id": run_id, "created": created, "profile_id": profile_id, "reference_run_id": reference_run_id,
            "variables": v, "customised": customised, "analysis_id": res["analysis_id"], "hypothesis": verdict}


# ---------------------------------------------------------------------------
# Hypothesis evaluation
# ---------------------------------------------------------------------------
def _outcome_map(conn: sqlite3.Connection, run_id: str) -> dict[tuple[str, str], dict[str, Any]]:
    aid = analysis.current_analysis_id(conn, run_id)
    return {(o["experiment_id"], o["scope"]): o for o in rows(conn, """
        SELECT o.*, x.experiment_id FROM outcomes o JOIN executions x USING (execution_id) WHERE o.analysis_id = ?""", (aid,))}


def _check(name: str, passed: bool | None, detail: str) -> dict[str, Any]:
    return {"check": name, "passed": passed, "detail": detail}


def evaluate_hypothesis(conn: sqlite3.Connection, run_id: str, engine: DetectionEngine | None = None) -> dict[str, Any]:
    """Decide supported / rejected / inconclusive from stored outcomes, with the facts used."""
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    profile = expand(one(conn, "SELECT * FROM profiles WHERE profile_id = ?", (run["profile_id"],)))
    ref_id = run["parent_run_id"]
    V, B = _outcome_map(conn, run_id), _outcome_map(conn, ref_id)
    exps = sorted({k[0] for k in V})
    n = len(exps)
    checks: list[dict[str, Any]] = []
    pid = profile["profile_id"]

    def o(m, exp, scope):
        return (m.get((exp, scope)) or {}).get("outcome")

    def synthetic(exp, scope):
        return "synthetic_only" in ((B.get((exp, scope)) or {}).get("classification"),
                                    (V.get((exp, scope)) or {}).get("classification"))

    def same(exp, scope):
        return synthetic(exp, scope) or o(B, exp, scope) == o(V, exp, scope)

    if (run["params"] or {}).get("customised"):
        verdict = "inconclusive"
        checks.append(_check("predefined criterion applies", None,
                             "Variables were changed from the profile's defaults; the profile's hypothesis has no predefined test for this configuration."))
    elif pid == "VAR-A":
        compared = [(e, s) for (e, s) in V if not synthetic(e, s)]
        diffs = [(e, s, o(B, e, s), o(V, e, s)) for (e, s) in compared if o(B, e, s) != o(V, e, s)]
        checks.append(_check("every outcome identical to baseline", not diffs,
                             f"{len(compared) - len(diffs)} of {len(compared)} (execution, scope) outcomes identical "
                             f"({len(V) - len(compared)} cell(s) resting on synthetic records are not compared)." +
                             (f" First difference: {diffs[0]}" if diffs else "")))
        bd = {(d["rule_id"], d["execution_id"].split(":")[-1]) for d in rows(conn, "SELECT rule_id, execution_id FROM detections WHERE analysis_id = ? AND evidence_provenance != 'synthetic'", (analysis.current_analysis_id(conn, ref_id),)) if d["execution_id"]}
        vd = {(d["rule_id"], d["execution_id"].split(":")[-1]) for d in rows(conn, "SELECT rule_id, execution_id FROM detections WHERE analysis_id = ? AND evidence_provenance != 'synthetic'", (analysis.current_analysis_id(conn, run_id),)) if d["execution_id"]}
        vexp = {k[0] for k in V}
        bd = {x for x in bd if x[1] in vexp}
        checks.append(_check("same rules fire on the same executions", bd == vd,
                             f"{len(bd & vd)} (rule, execution) detections in common; {len(bd ^ vd)} differ."))
        if bd != vd:
            diffs.append(("detections", sorted(bd ^ vd)[:3]))
        verdict = "supported" if not diffs else "rejected"
    elif pid == "VAR-B":
        content = [s for s in ("tier1", "rule:squ-amsi-001", "rule:squ-amsi-005", "sensor:ps_4103") if any(k[1] == s for k in V)]
        bad = [(e, s, o(V, e, s)) for e in exps for s in content if o(V, e, s) not in ("missing", "unverified")]
        checks.append(_check("content rules unevaluable (missing), not scored as non-detections", not bad,
                             f"{len(exps) * len(content) - len(bad)} of {len(exps) * len(content)} content-scope outcomes are 'missing'." +
                             (f" Exceptions: {bad[:3]}" if bad else "")))
        a04, b02 = o(V, "A04", "rule:squ-amsi-007"), o(V, "B02", "rule:squ-amsi-007")
        if "missing" in (a04, b02) or a04 is None or b02 is None:
            checks.append(_check("process-level rule fires on both the simulation and its benign control", None,
                                 f"Process telemetry unavailable in the reference run (A04: {a04}, B02: {b02})."))
            verdict = "inconclusive"
        else:
            same = a04 == b02 == "detected"
            checks.append(_check("process-level rule fires on both the simulation and its benign control", same,
                                 f"squ-amsi-007 on A04 (benign control): {a04}; on B02 (simulation): {b02}."))
            verdict = "supported" if (same and not bad) else "rejected"
    elif pid == "VAR-C":
        t = [(e, o(B, e, "rule:squ-amsi-005"), o(V, e, "rule:squ-amsi-005")) for e in exps]
        unchanged = all(same(e, "rule:squ-amsi-005") for e in exps) and all(same(e, "tier1") for e in exps)
        checks.append(_check("content-based outcomes unchanged", unchanged,
                             "Tier 1 and squ-amsi-005 outcomes equal the baseline for every execution." if unchanged
                             else "A content-based outcome changed."))
        corr = [o(V, e, "rule:squ-amsi-004") for e in exps]
        all_missing = all(c == "missing" for c in corr)
        any_nd = any(c == "not_detected" for c in corr)
        checks.append(_check("standard cross-sensor rule reported as missing", all_missing,
                             f"squ-amsi-004 outcomes: { {c: corr.count(c) for c in set(corr)} }."))
        base_had = any(o(B, e, "rule:squ-amsi-004") in ("detected", "not_detected") for e in exps)
        verdict = ("inconclusive" if not base_had else
                   "supported" if (unchanged and all_missing) else "rejected" if any_nd or not unchanged else "inconclusive")
        if not base_had:
            checks.append(_check("baseline could evaluate the cross-sensor rule", None,
                                 "The reference run had no Sysmon telemetry either, so removing it changes nothing."))
    elif pid == "VAR-D":
        unchanged = all(same(e, "rule:squ-amsi-005") for e in exps)
        checks.append(_check("content-context rule (squ-amsi-005) unchanged", unchanged,
                             "squ-amsi-005 outcomes equal the baseline." if unchanged else "squ-amsi-005 changed."))
        b3, v3 = o(B, "B02", "rule:squ-amsi-004"), o(V, "B02", "rule:squ-amsi-004")
        b4, v4 = o(B, "B02", "rule:squ-amsi-009"), o(V, "B02", "rule:squ-amsi-009")
        if b3 != "detected" or b4 != "detected":
            checks.append(_check("baseline detected B02 at Tier 3 and Tier 4", None,
                                 f"Baseline: squ-amsi-004 {b3}, squ-amsi-009 {b4}. Nothing to remove."))
            verdict = "inconclusive"
        else:
            gone = v3 == "not_detected" and v4 == "not_detected"
            checks.append(_check("correlated and behavioural detections of B02 no longer fire", gone,
                                 f"squ-amsi-004: {b3} -> {v3}; squ-amsi-009: {b4} -> {v4}."))
            # The profile changes two things at once. Score each alone so the effect is not misattributed.
            engine = engine or analysis.get_engine(conn)
            pv = (run["params"] or {}).get("variables") or {}
            singles = {
                "timing shift alone": {"timing_profile": pv["timing_profile"], "timing_offset_s": pv["timing_offset_s"], "event_sequence": pv["event_sequence"]},
                "process relabelling alone": {"process_context": pv["process_context"]},
            }
            alone = {}
            for label, override in singles.items():
                o3, o4 = _single_factor(conn, ref_id, override, engine)
                alone[label] = (o3, o4)
                checks.append(_check(f"{label} removes them", o3 == "not_detected" and o4 == "not_detected",
                                     f"One variable changed, everything else as recorded: squ-amsi-004 {o3}, squ-amsi-009 {o4}."))
            verdict = "supported" if (gone and unchanged and all(a == ("not_detected", "not_detected") for a in alone.values())) else "rejected"
    elif pid == "VAR-E":
        engine = engine or analysis.get_engine(conn)
        events = analysis.load_events(conn, run_id)
        obs = analysis.load_observations(conn, run_id)
        execs = analysis.load_executions(conn, run_id)
        _, std = analysis.score(events, execs, obs, engine, "standard")
        std_b02 = next((x["outcome"] for x in std if x["execution_id"].endswith(":B02") and x["scope"] == "rule:squ-amsi-004"), None)
        enh_b02 = o(V, "B02", "rule:squ-amsi-004")
        proc = any(obs[x["execution_id"]].get("sec_4688", {}).get("basis") == "raw_events"
                   and obs[x["execution_id"]]["sec_4688"]["state"] != "missing" for x in execs)
        if not proc:
            checks.append(_check("Security 4688 available as the alternative process source", None,
                                 "The reference run has no Security 4688 telemetry; the enhanced strategy has nothing to use."))
            verdict = "inconclusive"
        else:
            checks.append(_check("standard strategy cannot evaluate the cross-sensor rule on this input", std_b02 == "missing",
                                 f"squ-amsi-004 on B02 under the standard strategy: {std_b02}."))
            checks.append(_check("enhanced strategy detects B02", enh_b02 == "detected",
                                 f"squ-amsi-004 on B02 under the enhanced strategy: {enh_b02}."))
            fps = [e for e in exps if (V.get((e, "rule:squ-amsi-004")) or {}).get("classification") == "FP"]
            checks.append(_check("no false positive on benign controls", not fps,
                                 f"{len(fps)} false positive(s) for squ-amsi-004 among {sum(1 for e in exps if catalog.BY_ID[e]['ground_truth'] == 'negative')} benign control(s)."))
            verdict = "supported" if (std_b02 == "missing" and enh_b02 == "detected" and not fps) else "rejected"
    else:
        verdict = "inconclusive"
        checks.append(_check("predefined criterion applies", None, "No criterion is defined for this profile."))

    result = {
        "run_id": run_id, "profile_id": pid, "hypothesis": profile["hypothesis"], "verdict": verdict, "checks": checks,
        "n_executions": n,
        "scope_of_claim": (f"Descriptive result on {n} replayed execution(s) from one lab run. It states what the detection "
                           "engine did on this dataset. It is not a statistical inference and does not describe any "
                           "real bypass technique or any commercial security product."),
    }
    sha = hashlib.sha256(dumps([run_id, analysis.current_analysis_id(conn, run_id), analysis.current_analysis_id(conn, ref_id)]).encode()).hexdigest()
    aid, _ = analysis._store_analysis(conn, "hypothesis", run_id, sha, None, {"profile_id": pid}, result)
    result["analysis_id"] = aid
    return result


def _single_factor(conn: sqlite3.Connection, ref_id: str, override: dict[str, Any], engine: DetectionEngine) -> tuple[str | None, str | None]:
    """Score the reference run with exactly one group of variables changed (in memory; nothing stored)."""
    v = validate_variables({**catalog.DEFAULT_VARS, **override})
    obs = analysis.load_observations(conn, ref_id)
    execs = [x for x in analysis.load_executions(conn, ref_id)
             if any(o["basis"] == "raw_events" for o in obs.get(x["execution_id"], {}).values())]
    ids = {x["execution_id"]: x["execution_id"] for x in execs}
    events, _ = transform([e for e in analysis.load_events(conn, ref_id) if e.get("execution_id") in ids], v, "probe", ids)
    _, outs = analysis.score(events, execs, obs, engine, v["correlation_strategy"])
    pick = lambda rule: next((o["outcome"] for o in outs if o["execution_id"].endswith(":B02") and o["scope"] == f"rule:{rule}"), None)
    return pick("squ-amsi-004"), pick("squ-amsi-009")


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------
_PRIORITY = ["detected", "not_detected", "unverified", "missing", "not_applicable"]


def _cell(outs: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate one (profile, sensor) heatmap cell over the positive executions."""
    pos = [x for x in outs if catalog.BY_ID[x["experiment_id"]]["ground_truth"] == "positive"]
    counts = {k: sum(1 for x in pos if x["outcome"] == k) for k in _PRIORITY}
    real_detected = sum(1 for x in pos if x["classification"] == "TP")
    evaluable = sum(1 for x in pos if x["classification"] in ("TP", "FN"))
    if real_detected:
        state = "detected"
    elif evaluable:
        state = "not_detected"
    else:
        state = max(("unverified", "missing", "not_applicable"), key=lambda k: counts[k]) if pos else "not_applicable"
    fps = sum(1 for x in outs if x["classification"] == "FP")
    return {"state": state, "detected": real_detected, "evaluable": evaluable, "positives": len(pos),
            "counts": counts, "false_positives": fps,
            "synthetic_only": sum(1 for x in pos if x["classification"] == "synthetic_only")}


def profile_summary(conn: sqlite3.Connection, run_id: str, experiments: list[str] | None = None) -> dict[str, Any]:
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    aid = analysis.current_analysis_id(conn, run_id)
    outs = rows(conn, """SELECT o.*, x.experiment_id FROM outcomes o JOIN executions x USING (execution_id)
                         WHERE o.analysis_id = ?""", (aid,))
    if experiments is not None:
        outs = [x for x in outs if x["experiment_id"] in experiments]
    by_scope: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in outs:
        by_scope[x["scope"]].append(x)
    ev = rows(conn, """SELECT sensor_id, provenance, COUNT(*) n FROM events WHERE run_id = ? AND duplicate_of IS NULL
                       AND is_harness = 0 AND execution_id IN (SELECT execution_id FROM executions WHERE run_id = ?)
                       GROUP BY sensor_id, provenance""", (run_id, run_id))
    volume: dict[str, int] = defaultdict(int)
    synthetic_events = 0
    exec_ids = {r["execution_id"] for r in rows(conn, "SELECT execution_id, experiment_id FROM executions WHERE run_id = ?", (run_id,))
                if experiments is None or r["experiment_id"] in experiments}
    for r in rows(conn, """SELECT sensor_id, provenance, execution_id FROM events WHERE run_id = ? AND duplicate_of IS NULL
                           AND is_harness = 0""", (run_id,)):
        if r["execution_id"] in exec_ids:
            if r["provenance"] == "synthetic":
                synthetic_events += 1
            else:
                volume[r["sensor_id"]] += 1
    hyp = one(conn, "SELECT results_json FROM analyses WHERE kind = 'hypothesis' AND scope = ? AND is_current = 1", (run_id,))
    dets = rows(conn, "SELECT rule_id, tier, execution_id, evidence_provenance, ts_utc FROM detections WHERE analysis_id = ?", (aid,))
    dets = [d for d in dets if d["execution_id"] in exec_ids]
    return {
        "run_id": run_id, "label": run["label"], "kind": run["kind"], "profile_id": run["profile_id"],
        "data_provenance": run["data_provenance"], "parent_run_id": run["parent_run_id"],
        "variables": (run["params"] or {}).get("variables"), "customised": (run["params"] or {}).get("customised", False),
        "analysis_id": aid, "notes": run["notes"],
        "metrics": {s: analysis.metrics_from_outcomes(by_scope[s]) for s in analysis.HEADLINE_SCOPES},
        "sensors": {s[7:]: _cell(by_scope[s]) for s in analysis.SENSOR_SCOPES},
        "rules": {s[5:]: _cell(by_scope[s]) for s in by_scope if s.startswith("rule:")},
        "outcomes": {s: {x["experiment_id"]: {"outcome": x["outcome"], "classification": x["classification"],
                                               "reason": x["reason"], "latency_ms": x["latency_ms"]} for x in by_scope[s]}
                     for s in analysis.HEADLINE_SCOPES + analysis.SENSOR_SCOPES},
        "event_volume": dict(volume), "event_total": sum(volume.values()), "synthetic_events": synthetic_events,
        "detections_total": sum(1 for d in dets if d["evidence_provenance"] != "synthetic"),
        "detections_synthetic_only": sum(1 for d in dets if d["evidence_provenance"] == "synthetic"),
        "hypothesis": loads(hyp["results_json"]) if hyp else None,
        "reference_duration_ms": one(conn, "SELECT SUM(duration_ms) s FROM executions WHERE run_id = ?", (run_id,))["s"],
        "processing_s": run["duration_s"] if run["kind"] == "variant_emulation" else None,
    }


def compare(conn: sqlite3.Connection, reference_run_id: str, run_ids: list[str]) -> dict[str, Any]:
    """Baseline versus profiles on the same executions, with paired tests and a footprint statement."""
    emu_exps: set[str] | None = None
    for rid in run_ids:
        e = {r["experiment_id"] for r in rows(conn, "SELECT experiment_id FROM executions WHERE run_id = ?", (rid,))}
        emu_exps = e if emu_exps is None else emu_exps & e
    ref_exps = {r["experiment_id"] for r in rows(conn, "SELECT experiment_id FROM executions WHERE run_id = ?", (reference_run_id,))}
    common = sorted((emu_exps if emu_exps is not None else ref_exps) & ref_exps)
    base = profile_summary(conn, reference_run_id, common)
    base["profile_id"], base["is_baseline"] = "BASELINE", True
    profiles = [base]
    for rid in run_ids:
        p = profile_summary(conn, rid, common)
        p["is_baseline"] = False
        paired = {}
        for scope in analysis.HEADLINE_SCOPES:
            b_only = v_only = both = neither = 0
            transitions: dict[str, int] = defaultdict(int)
            for exp in common:
                bo, vo = base["outcomes"][scope][exp], p["outcomes"][scope][exp]
                if "synthetic_only" in (bo["classification"], vo["classification"]):
                    continue        # never compare cells that rest on fabricated records
                if bo["outcome"] != vo["outcome"]:
                    transitions[f"{bo['outcome']} -> {vo['outcome']}"] += 1
                if bo["classification"] in ("TP", "FN", "FP", "TN") and vo["classification"] in ("TP", "FN", "FP", "TN"):
                    bd, vd = bo["outcome"] == "detected", vo["outcome"] == "detected"
                    both += bd and vd
                    neither += (not bd) and (not vd)
                    b_only += bd and not vd
                    v_only += vd and not bd
            paired[scope] = {"pairs_evaluable_in_both": both + neither + b_only + v_only,
                             "detected_in_both": both, "detected_in_neither": neither,
                             "baseline_only": b_only, "profile_only": v_only, "transitions": dict(transitions),
                             "mcnemar": stats.mcnemar_exact(b_only, v_only)}
        p["paired_vs_baseline"] = paired
        bm, pm = base["metrics"]["combined"], p["metrics"]["combined"]
        lost_to_missing = sum(n for t, n in paired["combined"]["transitions"].items()
                              if t.startswith("detected -> ") and t.split(" -> ")[1] in ("missing", "unverified", "not_applicable"))
        lost_to_nd = paired["combined"]["transitions"].get("detected -> not_detected", 0)
        tier_missing = sum(n for s in analysis.TIER_SCOPES for t, n in paired[s]["transitions"].items()
                           if t.split(" -> ")[1] in ("missing", "unverified"))
        tier_nd = sum(paired[s]["transitions"].get("detected -> not_detected", 0) for s in analysis.TIER_SCOPES)
        p["footprint"] = {
            "relevant_observations": pm["positives"], "confirmed_detections": pm["tp"], "missed_detections": pm["fn"],
            "false_positives": pm["fp"], "excluded": pm["excluded"],
            "delta_detections_total": p["detections_total"] - base["detections_total"],
            "delta_event_volume": p["event_total"] - base["event_total"],
            "combined_detections_lost_to_missing_telemetry": lost_to_missing,
            "combined_detections_lost_to_non_detection": lost_to_nd,
            "tier_outcomes_made_unevaluable": tier_missing, "tier_detections_lost_to_non_detection": tier_nd,
            "statement": _footprint_statement(p, base, tier_missing, tier_nd),
        }
        profiles.append(p)
    return {"reference_run_id": reference_run_id, "experiments": common, "n_executions": len(common),
            "positives": sum(1 for e in common if catalog.BY_ID[e]["ground_truth"] == "positive"),
            "negatives": sum(1 for e in common if catalog.BY_ID[e]["ground_truth"] == "negative"),
            "profiles": profiles,
            "reading_guide": ("Every profile is scored on the same executions as the baseline. A fall in detections is "
                              "split into outcomes that became unevaluable because telemetry was removed and outcomes "
                              "where the rules ran and did not fire. Only the second is a change in detection.")}


def _footprint_statement(p: dict[str, Any], base: dict[str, Any], tier_missing: int, tier_nd: int) -> str:
    dv = p["event_total"] - base["event_total"]
    dd = p["detections_total"] - base["detections_total"]
    parts = [f"Event volume {dv:+d}, rule detections {dd:+d} relative to the baseline."]
    if tier_missing and not tier_nd:
        parts.append(f"{tier_missing} tier outcome(s) became unevaluable because the profile removed their telemetry. "
                     "This is a loss of visibility, not evidence that anything went undetected.")
    elif tier_nd and not tier_missing:
        parts.append(f"{tier_nd} tier detection(s) present in the baseline did not fire although the rules could be evaluated. "
                     "This is a measured change in detection on this dataset.")
    elif tier_nd and tier_missing:
        parts.append(f"{tier_nd} tier detection(s) did not fire with rules evaluable; {tier_missing} tier outcome(s) became unevaluable. "
                     "Only the former is a change in detection.")
    else:
        parts.append("No tier outcome changed.")
    if dv < 0 and not tier_nd:
        parts.append("Fewer events were available; that alone is not reduced detection.")
    return " ".join(parts)


def run_default_profiles(conn: sqlite3.Connection, reference_run_id: str, engine: DetectionEngine | None = None,
                         paths: Paths | None = None, log: Any = None) -> list[dict[str, Any]]:
    engine = engine or analysis.get_engine(conn, paths)
    return [run_profile(conn, p["profile_id"], reference_run_id, None, engine, paths, log)
            for p in catalog.PROFILES if p["kind"] == "emulation"]
