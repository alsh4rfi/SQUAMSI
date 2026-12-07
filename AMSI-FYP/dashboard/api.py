"""JSON API (``/api/v1``). The web interface talks to the platform only through here.

Every list endpoint that can grow is paginated server-side. Nothing here
computes a research number that is not derived from stored data.
"""

from __future__ import annotations

import csv
import io
import json
import platform as _platform
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, g, jsonify, request, send_file

from arp import ANALYSIS_VERSION, SCHEMA_VERSION, __version__, analysis, catalog, correlation, evidence, ingest, live, pipeline, reports, rules_export, stats, variants
from arp.__main__ import primary_run
from arp.db import connect, dumps, expand, loads, one, rows, scalar, utcnow, write
from arp.detection import CONFIDENCE_CLASSES, TIER_NAMES, DetectionEngine, load_rules
from arp.paths import Paths

api = Blueprint("api", __name__, url_prefix="/api/v1")
MAX_PAGE = 200
EXPORT_CAP = 5000


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


@api.errorhandler(ApiError)
def _api_error(e: ApiError):
    return jsonify({"error": str(e)}), e.status


@api.errorhandler(KeyError)
def _key_error(e: KeyError):
    return jsonify({"error": f"not found: {e.args[0] if e.args else ''}"}), 404


@api.errorhandler(variants.VariantError)
def _variant_error(e: Exception):
    return jsonify({"error": str(e)}), 400


@api.errorhandler(ValueError)
def _value_error(e: ValueError):
    return jsonify({"error": str(e)}), 400


@api.errorhandler(Exception)
def _unexpected(e: Exception):
    current_app.logger.exception("API error")
    return jsonify({"error": f"{type(e).__name__}: {e}"}), 500


def P() -> Paths:
    return current_app.config["ARP_PATHS"]


def db():
    if "db" not in g:
        g.db = connect(P())
    return g.db


@api.teardown_app_request
def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def collector() -> live.LiveCollector:
    return current_app.config["ARP_LIVE"]


def _run_or_primary() -> str:
    rid = request.args.get("run_id") or primary_run(db())
    if not rid:
        raise ApiError("No runs have been ingested. Run: python -m arp bootstrap", 409)
    if not one(db(), "SELECT 1 FROM runs WHERE run_id = ?", (rid,)):
        raise ApiError(f"Unknown run {rid}", 404)
    return rid


def _body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("A JSON object body is required")
    return data


def _runs() -> list[dict[str, Any]]:
    out = []
    for r in rows(db(), """SELECT r.*, (SELECT COUNT(*) FROM executions x WHERE x.run_id = r.run_id) executions,
                                  (SELECT COUNT(*) FROM events e WHERE e.run_id = r.run_id AND e.duplicate_of IS NULL) events
                           FROM runs r ORDER BY CASE r.kind WHEN 'lab_collection' THEN 0 WHEN 'variant_emulation' THEN 1 ELSE 2 END,
                                    r.run_number, r.profile_id, r.started_utc"""):
        r = expand(r)
        r["analysis_id"] = analysis.current_analysis_id(db(), r["run_id"])
        out.append(r)
    return out


# ---------------------------------------------------------------------------
# Meta, notifications
# ---------------------------------------------------------------------------
@api.get("/meta")
def meta():
    runs = _runs()
    prim = primary_run(db())
    ls = collector().status()
    job = one(db(), "SELECT job_id, title, status FROM jobs WHERE status IN ('running','queued') ORDER BY created_utc DESC LIMIT 1")
    man = expand(one(db(), "SELECT manifest_json FROM environment_manifests WHERE run_id = ?", (prim,))) if prim else None
    return jsonify({
        "app": {"name": "AMSI Research & Evaluation Platform", "version": __version__, "analysis_version": ANALYSIS_VERSION},
        "project": {"title": "Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses",
                    "institution": "Sultan Qaboos University", "department": "Computer Science", "course": "COMP5900",
                    "supervisor": "Dr. Shadha Al Amri"},
        "primary_run": prim, "runs": runs,
        "lab": {"host": ((man or {}).get("manifest") or {}).get("hostname"),
                "os": ((man or {}).get("manifest") or {}).get("os_caption"),
                "build": ((man or {}).get("manifest") or {}).get("os_build")},
        "collection": {"mode": ls["mode"], "active": ls["active"], "statement": ls["statement"]},
        "job": job, "sensors": rows(db(), "SELECT * FROM sensors ORDER BY sort_order"),
        "evaluated_sensors": catalog.EVALUATED_SENSORS, "tiers": TIER_NAMES, "confidence_classes": CONFIDENCE_CLASSES,
        "scope_statement": ("Defensive research platform. No AMSI bypass is implemented or executed. Experimental "
                            "profiles are behavioural emulations over recorded telemetry."),
    })


@api.get("/notifications")
def notifications():
    out = []
    for r in rows(db(), "SELECT run_id, label, notes_json FROM runs WHERE kind = 'lab_collection' ORDER BY run_number"):
        for n in loads(r["notes_json"], []):
            out.append({"level": "warning" if any(w in n for w in ("no raw events", "truncat", "disagrees", "empty command line")) else "info",
                        "title": f"{r['label']}: data-quality note", "detail": n, "link": f"/lab-config?run_id={r['run_id']}"})
    for s in rows(db(), """SELECT st.run_id, r.label, st.sensor_id, st.state FROM sensor_status st JOIN runs r USING (run_id)
                           WHERE r.kind = 'lab_collection' AND st.state IN ('unverified','not_collected','unavailable','registered_only')
                             AND r.run_id = ?""", (primary_run(db()),)):
        out.append({"level": "warning", "title": f"{s['label']}: {s['sensor_id']} is {s['state'].replace('_', ' ')}",
                    "detail": "Outcomes for this sensor are excluded from metrics, not counted as non-detections.",
                    "link": f"/sensors?run_id={s['run_id']}"})
    for j in rows(db(), "SELECT job_id, title, status, result_json, finished_utc FROM jobs ORDER BY created_utc DESC LIMIT 5"):
        if j["status"] == "failed":
            out.append({"level": "error", "title": f"Job failed: {j['title']}", "detail": (loads(j["result_json"], {}) or {}).get("error", ""),
                        "link": f"/experiments?job={j['job_id']}"})
        elif j["status"] == "completed":
            out.append({"level": "success", "title": f"Job completed: {j['title']}", "detail": j["finished_utc"], "link": f"/experiments?job={j['job_id']}"})
    sup = scalar(db(), "SELECT COUNT(*) FROM analyses WHERE supersedes IS NOT NULL")
    if sup:
        out.append({"level": "info", "title": f"{sup} analysis version(s) supersede earlier results",
                    "detail": "Earlier results are preserved and listed under System Settings.", "link": "/settings"})
    return jsonify({"items": out, "count": len(out), "errors": sum(1 for o in out if o["level"] == "error")})


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------
def _sensor_metrics(run_id: str) -> dict[str, Any]:
    return analysis.run_metrics(db(), run_id, analysis.SENSOR_SCOPES)


def _insights(run_id: str, metrics: dict[str, Any], sens: dict[str, Any]) -> list[dict[str, Any]]:
    conn = db()
    names = {s[0]: s[1] for s in catalog.SENSORS}
    out = []
    cov = [(s[7:], m["recall"]) for s, m in sens.items() if m["recall"]["rate"] is not None]
    if cov:
        best = max(c[1]["rate"] for c in cov)
        top = [c for c in cov if c[1]["rate"] == best]
        r = top[0][1]
        out.append({"title": "Highest measured sensor coverage",
                    "value": ", ".join(names[c[0]] for c in top),
                    "detail": f"{r['successes']} of {r['n']} evaluable simulated-indicator executions produced a rule detection with evidence from this sensor "
                              f"(exact 95% CI {r['ci_exact'][0] * 100:.0f}-{r['ci_exact'][1] * 100:.0f}%)."
                              + (" Tied sensors are listed together." if len(top) > 1 else ""),
                    "basis": f"n = {r['n']}", "link": f"/statistics?run_id={run_id}"})
    fps = [(s[7:], m["fp"], m["negatives"]) for s, m in sens.items() if m["negatives"]]
    if fps and max(f[1] for f in fps) > 0:
        mx = max(f[1] for f in fps)
        top = [f for f in fps if f[1] == mx]
        out.append({"title": "Highest false-positive contribution", "value": ", ".join(names[f[0]] for f in top),
                    "detail": f"{mx} of {top[0][2]} benign control(s) produced a rule detection with evidence from this sensor.",
                    "basis": f"n = {top[0][2]} negatives", "link": f"/detections?run_id={run_id}"})
    elif fps:
        out.append({"title": "False positives", "value": "None measured",
                    "detail": f"No rule fired on any of the evaluable benign controls. With n this small that bounds the rate only loosely (rule of three upper bound {stats.rule_of_three(fps[0][2])}).",
                    "basis": f"n = {fps[0][2]} negatives", "link": f"/detections?run_id={run_id}"})
    act = rows(conn, """SELECT activity, COUNT(*) n FROM events WHERE run_id = ? AND duplicate_of IS NULL AND is_harness = 0
                        AND provenance != 'synthetic' GROUP BY activity ORDER BY n DESC""", (run_id,))
    if act:
        total = sum(a["n"] for a in act)
        out.append({"title": "Most frequent event category", "value": act[0]["activity"].replace("_", " "),
                    "detail": f"{act[0]['n']} of {total} non-synthetic events attributed to experiments.",
                    "basis": f"{total} events", "link": f"/telemetry?run_id={run_id}&activity={act[0]['activity']}"})
    m = metrics["combined"]
    if m["excluded_total"]:
        out.append({"title": "Executions with incomplete telemetry", "value": f"{m['excluded_total']} of {m['executions']}",
                    "detail": "Excluded from metrics rather than counted as non-detections: " +
                              ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in m["excluded"].items()) + ".",
                    "basis": f"{m['executions']} executions", "link": f"/experiments?run_id={run_id}"})
    emu = [r["run_id"] for r in rows(conn, "SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND parent_run_id = ? AND json_extract(params_json, '$.customised') = 0", (run_id,))]
    if emu:
        cmp = variants.compare(conn, run_id, emu)
        best = None
        for p in cmp["profiles"]:
            if p["is_baseline"]:
                continue
            f = p["footprint"]
            score = f["tier_detections_lost_to_non_detection"] * 100 + f["tier_outcomes_made_unevaluable"]
            if best is None or score > best[0]:
                best = (score, p)
        if best and best[0] > 0:
            p = best[1]
            out.append({"title": "Largest difference from baseline among profiles", "value": p["profile_id"],
                        "detail": p["footprint"]["statement"], "basis": f"{cmp['n_executions']} paired executions",
                        "link": f"/variant-lab?reference={run_id}"})
    return out


@api.get("/overview")
def overview():
    conn = db()
    run_id = _run_or_primary()
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    metrics = analysis.run_metrics(conn, run_id, analysis.HEADLINE_SCOPES)
    sens = _sensor_metrics(run_id)
    lab = rows(conn, "SELECT run_id, label, run_number FROM runs WHERE kind = 'lab_collection' ORDER BY run_number")
    prev = None
    if run["kind"] == "lab_collection":
        earlier = [r for r in lab if (r["run_number"] or 0) < (run["run_number"] or 0)]
        prev = earlier[-1] if earlier else None

    def ev_count(rid: str) -> int:
        return scalar(conn, "SELECT COUNT(*) FROM events WHERE run_id = ? AND duplicate_of IS NULL AND provenance IN ('observed','derived')", (rid,))

    def verified(rid: str) -> int:
        return scalar(conn, "SELECT COUNT(*) FROM sensor_status WHERE run_id = ? AND state IN ('verified','replayed') AND sensor_id != 'ps_aux'", (rid,))

    pm = analysis.run_metrics(conn, prev["run_id"], ["combined"])["combined"] if prev else None
    m = metrics["combined"]

    def delta(cur, old):
        return None if old is None else {"previous": old, "change": cur - old, "against": prev["label"]}

    total_lab_events = scalar(conn, """SELECT COUNT(*) FROM events e JOIN runs r USING (run_id)
                                       WHERE r.kind = 'lab_collection' AND e.duplicate_of IS NULL AND e.provenance = 'observed'""")
    executed = scalar(conn, "SELECT COUNT(DISTINCT x.experiment_id) FROM executions x JOIN runs r USING (run_id) WHERE r.kind = 'lab_collection'")
    profiles_run = scalar(conn, "SELECT COUNT(DISTINCT profile_id) FROM runs WHERE kind = 'variant_emulation'")
    rec = m["recall"]
    kpis = [
        {"key": "experiments", "label": "Total Experiments", "value": len(catalog.EXPERIMENTS),
         "description": "Defined in the executed matrix (Groups A-E)", "status": "neutral", "link": "/experiments"},
        {"key": "completed", "label": "Completed Experiments", "value": executed,
         "description": f"Executed in at least one lab run; {scalar(conn, 'SELECT COUNT(*) FROM executions WHERE run_id = ?', (run_id,))} in {run['label']}",
         "status": "good" if executed == len(catalog.EXPERIMENTS) else "warning", "link": f"/experiments?run_id={run_id}"},
        {"key": "events", "label": "Total Events Collected", "value": ev_count(run_id),
         "description": f"Unique, in {run['label']} · {total_lab_events} across all lab runs",
         "delta": delta(ev_count(run_id), ev_count(prev["run_id"]) if prev else None), "status": "neutral",
         "link": f"/telemetry?run_id={run_id}"},
        {"key": "detections", "label": "Confirmed Detections", "value": m["tp"],
         "description": f"Simulated-indicator executions detected by at least one rule ({m['tp']} of {m['positives']} evaluable)",
         "delta": delta(m["tp"], pm["tp"] if pm else None), "status": "neutral", "link": f"/detections?run_id={run_id}"},
        {"key": "coverage", "label": "Detection Coverage",
         "value": None if rec["rate"] is None else f"{rec['rate'] * 100:.0f}%",
         "description": ("No evaluable positives" if rec["rate"] is None else
                         f"{rec['successes']}/{rec['n']} · 95% CI {rec['ci_exact'][0] * 100:.0f}-{rec['ci_exact'][1] * 100:.0f}%"),
         "status": "warning", "link": f"/statistics?run_id={run_id}"},
        {"key": "fp", "label": "False Positives", "value": m["fp"],
         "description": f"Benign controls on which a rule fired ({m['fp']} of {m['negatives']} evaluable)",
         "delta": delta(m["fp"], pm["fp"] if pm else None), "status": "critical" if m["fp"] else "good",
         "link": f"/detections?run_id={run_id}&classification=FP"},
        {"key": "sensors", "label": "Active Sensors", "value": f"{verified(run_id)} / {len(catalog.EVALUATED_SENSORS)}",
         "description": "With events actually collected and parsed in this run",
         "delta": delta(verified(run_id), verified(prev["run_id"]) if prev else None),
         "status": "warning" if verified(run_id) < len(catalog.EVALUATED_SENSORS) else "good", "link": f"/sensors?run_id={run_id}"},
        {"key": "profiles", "label": "Experimental Profiles", "value": len(catalog.PROFILES),
         "description": f"{profiles_run} emulated against a lab run, plus the measured baseline", "status": "neutral", "link": "/variant-lab"},
    ]
    aid = analysis.current_analysis_id(conn, run_id)
    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ?", (aid,))]
    gt = {x["execution_id"]: x for x in analysis.load_executions(conn, run_id)}
    dist = {"severity": Counter(), "sensor": Counter(), "rule": Counter(), "group": Counter(), "activity": Counter()}
    ev_act = {e["event_uid"]: e["activity"] for e in rows(conn, "SELECT event_uid, activity FROM events WHERE run_id = ?", (run_id,))}
    for d in dets:
        if d["evidence_provenance"] == "synthetic":
            continue
        dist["severity"][d["severity"]] += 1
        dist["rule"][d["rule_id"]] += 1
        for s in d["sensors"]:
            dist["sensor"][s] += 1
        x = gt.get(d["execution_id"])
        dist["group"][x["group_id"] if x else "unattributed"] += 1
        for a in {ev_act.get(u, "other") for u in d["event_uids"]}:
            dist["activity"][a] += 1
    timeline = []
    for r in lab:
        timeline.append({"run_id": r["run_id"], "label": r["label"],
                         "started_utc": one(conn, "SELECT started_utc s FROM runs WHERE run_id = ?", (r["run_id"],))["s"],
                         "executions": scalar(conn, "SELECT COUNT(*) FROM executions WHERE run_id = ?", (r["run_id"],)),
                         "events": ev_count(r["run_id"]),
                         "by_sensor": {x["sensor_id"]: x["n"] for x in rows(conn, """SELECT sensor_id, COUNT(*) n FROM events WHERE run_id = ?
                                        AND duplicate_of IS NULL AND provenance = 'observed' GROUP BY sensor_id""", (r["run_id"],))}})
    emu = [r["run_id"] for r in rows(conn, "SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND parent_run_id = ? AND json_extract(params_json, '$.customised') = 0 ORDER BY profile_id", (run_id,))]
    cmp = variants.compare(conn, run_id, emu) if emu and run["kind"] == "lab_collection" else None
    recent = rows(conn, """SELECT event_uid, ts_utc, sensor_id, event_code, process_name, pid, activity, summary, provenance, execution_id
                           FROM events WHERE run_id = ? AND duplicate_of IS NULL AND is_harness = 0 ORDER BY ts_utc DESC LIMIT 12""", (run_id,))
    return jsonify({
        "run": run, "kpis": kpis, "metrics": metrics,
        "sensor_coverage": [{"sensor_id": s[7:], "recall": mm["recall"], "tp": mm["tp"], "fn": mm["fn"], "fp": mm["fp"],
                             "excluded": mm["excluded"], "excluded_total": mm["excluded_total"], "executions": mm["executions"]}
                            for s, mm in sens.items()],
        "distribution": {k: dict(v.most_common()) for k, v in dist.items()},
        "timeline": timeline,
        "comparison": None if not cmp else [{"profile_id": p["profile_id"], "run_id": p["run_id"], "label": p["label"],
                                             "metrics": {s: {k: p["metrics"][s][k] for k in ("tp", "fp", "tn", "fn", "excluded_total")}
                                                         for s in analysis.HEADLINE_SCOPES},
                                             "hypothesis": (p.get("hypothesis") or {}).get("verdict")} for p in cmp["profiles"]],
        "recent_events": recent, "insights": _insights(run_id, metrics, sens),
        "data_mode": collector().status()["mode"],
        "provenance": {"run": run["data_provenance"], "statement": reports.PROVENANCE_TEXT.get(run["data_provenance"], "")},
    })


# ---------------------------------------------------------------------------
# Runs, experiments, executions
# ---------------------------------------------------------------------------
@api.get("/runs")
def runs_list():
    return jsonify({"runs": _runs()})


@api.get("/runs/<run_id>")
def run_detail(run_id: str):
    r = expand(one(db(), "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    if not r:
        raise KeyError(run_id)
    r["manifest"] = (expand(one(db(), "SELECT manifest_json FROM environment_manifests WHERE run_id = ?", (run_id,))) or {}).get("manifest")
    r["sensor_status"] = rows(db(), "SELECT * FROM sensor_status WHERE run_id = ?", (run_id,))
    r["analysis_id"] = analysis.current_analysis_id(db(), run_id)
    return jsonify(r)


@api.get("/experiments")
def experiments():
    conn = db()
    run_id = _run_or_primary()
    aid = analysis.current_analysis_id(conn, run_id)
    execs = {x["experiment_id"]: x for x in analysis.load_executions(conn, run_id)}
    outs = defaultdict(dict)
    for o in rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ?", (aid,)):
        outs[o["execution_id"]][o["scope"]] = o
    obs = analysis.load_observations(conn, run_id)
    counts = {r["execution_id"]: r["n"] for r in rows(conn, """SELECT execution_id, COUNT(*) n FROM events WHERE run_id = ?
              AND duplicate_of IS NULL AND is_harness = 0 GROUP BY execution_id""", (run_id,))}
    runs_per = {r["experiment_id"]: r["n"] for r in rows(conn, """SELECT x.experiment_id, COUNT(*) n FROM executions x JOIN runs r USING (run_id)
                WHERE r.kind = 'lab_collection' GROUP BY x.experiment_id""")}
    items = []
    for e in rows(conn, "SELECT * FROM experiments ORDER BY experiment_id"):
        e = expand(e)
        x = execs.get(e["experiment_id"])
        item = {**e, "executed": bool(x), "lab_runs": runs_per.get(e["experiment_id"], 0)}
        if x:
            o = outs[x["execution_id"]]
            item.update({
                "execution_id": x["execution_id"], "started_utc": x["started_utc"], "duration_ms": x["duration_ms"],
                "exec_status": x["exec_status"], "event_count": counts.get(x["execution_id"], 0),
                "outcome": o.get("combined", {}).get("outcome"), "classification": o.get("combined", {}).get("classification"),
                "reason": o.get("combined", {}).get("reason"),
                "sensors": {s: {"observation": obs.get(x["execution_id"], {}).get(s, {}).get("state"),
                                "event_count": obs.get(x["execution_id"], {}).get(s, {}).get("event_count"),
                                "basis": obs.get(x["execution_id"], {}).get(s, {}).get("basis"),
                                "outcome": o.get(f"sensor:{s}", {}).get("outcome"),
                                "classification": o.get(f"sensor:{s}", {}).get("classification"),
                                "reason": o.get(f"sensor:{s}", {}).get("reason")} for s in catalog.EVALUATED_SENSORS},
                "tiers": {s: {"outcome": o.get(s, {}).get("outcome"), "classification": o.get(s, {}).get("classification"),
                              "reason": o.get(s, {}).get("reason")} for s in analysis.TIER_SCOPES},
            })
        items.append(item)
    return jsonify({"run_id": run_id, "analysis_id": aid, "groups": rows(conn, "SELECT * FROM experiment_groups ORDER BY group_id"),
                    "experiments": items,
                    "pass_fail_note": "Harness status 'passed' means the test's PowerShell block ran without throwing. It is not a detection result."})


@api.get("/experiments/<experiment_id>")
def experiment_detail(experiment_id: str):
    conn = db()
    e = expand(one(conn, "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,)))
    if not e:
        raise KeyError(experiment_id)
    execs = []
    n = 0
    for x in rows(conn, """SELECT x.*, r.kind, r.label, r.run_number, r.data_provenance, r.profile_id AS run_profile
                           FROM executions x JOIN runs r USING (run_id) WHERE x.experiment_id = ?
                           ORDER BY CASE r.kind WHEN 'lab_collection' THEN 0 ELSE 1 END, r.run_number, r.profile_id""", (experiment_id,)):
        aid = analysis.current_analysis_id(conn, x["run_id"])
        outs = {o["scope"]: o for o in rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? AND execution_id = ?", (aid, x["execution_id"]))}
        if x["kind"] == "lab_collection":
            n += 1
        execs.append({**expand(x), "run_sequence": n if x["kind"] == "lab_collection" else None, "analysis_id": aid,
                      "outcome": outs.get("combined", {}).get("outcome"), "classification": outs.get("combined", {}).get("classification"),
                      "reason": outs.get("combined", {}).get("reason"),
                      "tiers": {s: outs.get(s, {}).get("outcome") for s in analysis.TIER_SCOPES},
                      "sensors": {s: outs.get(f"sensor:{s}", {}).get("outcome") for s in catalog.EVALUATED_SENSORS},
                      "detections": scalar(conn, "SELECT COUNT(*) FROM detections WHERE analysis_id = ? AND execution_id = ?", (aid, x["execution_id"])),
                      "events": scalar(conn, "SELECT COUNT(*) FROM events WHERE execution_id = ? AND duplicate_of IS NULL AND is_harness = 0", (x["execution_id"],))})
    e["executions"] = execs
    e["group"] = one(conn, "SELECT * FROM experiment_groups WHERE group_id = ?", (e["group_id"],))
    e["rules_expected"] = [r["rule_id"] for r in rows(conn, "SELECT DISTINCT rule_id FROM detections WHERE execution_id LIKE ?", (f"%:{experiment_id}",))]
    return jsonify(e)


@api.get("/executions/<path:execution_id>")
def execution_detail(execution_id: str):
    conn = db()
    x = expand(one(conn, """SELECT x.*, e.name, e.ground_truth, e.hypothesis, e.description, e.design_notes, e.expected_json, e.group_id,
                                   e.safety_classification, e.variables_json, r.label, r.kind, r.data_provenance
                            FROM executions x JOIN experiments e USING (experiment_id) JOIN runs r USING (run_id)
                            WHERE x.execution_id = ?""", (execution_id,)))
    if not x:
        raise KeyError(execution_id)
    aid = analysis.current_analysis_id(conn, x["run_id"])
    events = [expand(e) for e in rows(conn, """SELECT event_uid, ts_utc, sensor_id, event_code, pid, ppid, process_name, parent_process_name,
                activity, severity, provenance, attribution, summary, content_withheld, fields_json FROM events
                WHERE execution_id = ? AND duplicate_of IS NULL AND is_harness = 0 ORDER BY ts_utc, event_pk""", (execution_id,))]
    obs = analysis.load_observations(conn, x["run_id"]).get(execution_id, {})
    outs = {o["scope"]: o for o in rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? AND execution_id = ?", (aid, execution_id))}
    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ? AND execution_id = ? ORDER BY tier, rule_id", (aid, execution_id))]
    tree = correlation.build_process_tree(events)
    for e in events:
        e["background"] = bool((e.get("fields") or {}).get("_background"))
        e.pop("fields", None)
    x.update({
        "analysis_id": aid, "events": events, "observations": obs, "outcomes": outs, "detections": dets, "process_tree": tree,
        "telemetry": [{"sensor_id": s, "expected": (x["expected"] or {}).get(s, "n/a"), **(obs.get(s) or {"state": "missing", "basis": "none", "event_count": None, "note": ""}),
                       "outcome": outs.get(f"sensor:{s}", {}).get("outcome"), "reason": outs.get(f"sensor:{s}", {}).get("reason")}
                      for s in catalog.EVALUATED_SENSORS],
        "gaps": correlation.telemetry_gaps(x["expected"] or {}, {s: o["state"] for s, o in obs.items()}),
    })
    return jsonify(x)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
_SORT = {"ts_utc": "ts_utc", "event_code": "event_code", "sensor_id": "sensor_id", "process_name": "process_name",
         "pid": "pid", "severity": "severity", "activity": "activity"}
_EVENT_COLS = """event_uid, run_id, execution_id, attribution, sensor_id, channel, event_code, record_id, ts_utc, pid, ppid,
                 process_name, parent_process_name, activity, severity, provenance, is_harness, duplicate_of, truncated,
                 content_withheld, summary"""


def _event_filter() -> tuple[str, list[Any]]:
    a = request.args
    where, params = ["1=1"], []
    if a.get("run_id"):
        where.append("run_id = ?")
        params.append(a["run_id"])
    for col, key in (("sensor_id", "sensor"), ("severity", "severity"), ("provenance", "provenance"), ("activity", "activity")):
        vals = [v for v in a.get(key, "").split(",") if v]
        if vals:
            where.append(f"{col} IN ({','.join('?' * len(vals))})")
            params.extend(vals)
    if a.get("event_code"):
        codes = [int(c) for c in a["event_code"].split(",") if c.strip().isdigit()]
        if codes:
            where.append(f"event_code IN ({','.join('?' * len(codes))})")
            params.extend(codes)
    if a.get("process"):
        where.append("(process_name LIKE ? OR parent_process_name LIKE ?)")
        params.extend([f"%{a['process']}%"] * 2)
    if a.get("pid", "").isdigit():
        where.append("(pid = ? OR ppid = ?)")
        params.extend([int(a["pid"])] * 2)
    if a.get("experiment"):
        where.append("execution_id LIKE ?")
        params.append(f"%:{a['experiment']}")
    if a.get("execution_id"):
        where.append("execution_id = ?")
        params.append(a["execution_id"])
    if a.get("from"):
        where.append("ts_utc >= ?")
        params.append(a["from"])
    if a.get("to"):
        where.append("ts_utc <= ?")
        params.append(a["to"])
    if a.get("q"):
        where.append("(summary LIKE ? OR fields_json LIKE ? OR process_name LIKE ? OR event_uid LIKE ?)")
        params.extend([f"%{a['q']}%"] * 4)
    if a.get("include_harness") != "1":
        where.append("is_harness = 0")
    if a.get("include_duplicates") != "1":
        where.append("duplicate_of IS NULL")
    if a.get("detected") in ("1", "0"):
        sub = "SELECT je.value FROM detections d, json_each(d.event_uids_json) je JOIN analyses an ON an.analysis_id = d.analysis_id WHERE an.is_current = 1"
        where.append(f"event_uid {'IN' if a['detected'] == '1' else 'NOT IN'} ({sub})")
    return " AND ".join(where), params


def _detected_uids(uids: list[str]) -> dict[str, list[str]]:
    if not uids:
        return {}
    out: dict[str, list[str]] = defaultdict(list)
    for d in rows(db(), """SELECT d.rule_id, d.event_uids_json FROM detections d JOIN analyses a USING (analysis_id)
                           WHERE a.is_current = 1 AND d.run_id IN (SELECT DISTINCT run_id FROM events WHERE event_uid IN (%s))"""
                  % ",".join("?" * len(uids)), uids):
        for u in loads(d["event_uids_json"], []):
            if d["rule_id"] not in out[u]:
                out[u].append(d["rule_id"])
    return out


@api.get("/events")
def events_list():
    a = request.args
    where, params = _event_filter()
    page = max(1, a.get("page", 1, type=int))
    size = min(MAX_PAGE, max(1, a.get("page_size", 50, type=int)))
    sort = _SORT.get(a.get("sort", "ts_utc"), "ts_utc")
    direction = "DESC" if a.get("dir", "asc").lower() == "desc" else "ASC"
    total = scalar(db(), f"SELECT COUNT(*) FROM events WHERE {where}", params)
    items = rows(db(), f"SELECT {_EVENT_COLS} FROM events WHERE {where} ORDER BY {sort} {direction}, event_pk {direction} LIMIT ? OFFSET ?",
                 params + [size, (page - 1) * size])
    det = _detected_uids([i["event_uid"] for i in items])
    for i in items:
        i["rules_matched"] = det.get(i["event_uid"], [])
    facets = {}
    if a.get("facets") == "1":
        for col in ("sensor_id", "event_code", "severity", "provenance", "activity", "process_name"):
            facets[col] = [{"value": r["v"], "count": r["n"]} for r in rows(
                db(), f"SELECT {col} v, COUNT(*) n FROM events WHERE {where} AND {col} IS NOT NULL GROUP BY {col} ORDER BY n DESC LIMIT 40", params)]
        rng = one(db(), f"SELECT MIN(ts_utc) lo, MAX(ts_utc) hi FROM events WHERE {where}", params)
        facets["time_range"] = rng
    return jsonify({"items": items, "total": total, "page": page, "page_size": size,
                    "pages": max(1, -(-total // size)), "facets": facets})


@api.get("/events/export")
def events_export():
    where, params = _event_filter()
    fmt = request.args.get("format", "csv")
    total = scalar(db(), f"SELECT COUNT(*) FROM events WHERE {where}", params)
    data = rows(db(), f"SELECT {_EVENT_COLS}, fields_json, raw_file, raw_index, derived_from FROM events WHERE {where} ORDER BY ts_utc LIMIT ?",
                params + [EXPORT_CAP])
    name = f"events_{request.args.get('run_id', 'all')}"
    if fmt == "json":
        for d in data:
            d["fields"] = loads(d.pop("fields_json"), {})
        body = json.dumps({"exported_utc": utcnow(), "filter": dict(request.args), "total_matching": total,
                           "truncated_to": EXPORT_CAP if total > EXPORT_CAP else None, "events": data}, indent=2, ensure_ascii=False)
        return Response(body, mimetype="application/json", headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    cols = [c.strip() for c in _EVENT_COLS.replace("\n", " ").split(",")] + ["raw_file", "raw_index", "derived_from"]
    w.writerow(cols)
    for d in data:
        w.writerow([d.get(c) for c in cols])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


@api.get("/events/<path:event_uid>")
def event_detail(event_uid: str):
    conn = db()
    e = expand(one(conn, "SELECT * FROM events WHERE event_uid = ?", (event_uid,)))
    if not e:
        raise KeyError(event_uid)
    raw = ingest.raw_record(P(), e["raw_file"], e["raw_index"])
    source_note = None
    if e["derived_from"]:
        src = one(conn, "SELECT raw_file, raw_index FROM events WHERE event_uid = ?", (e["derived_from"],))
        if raw is None and src:
            raw = ingest.raw_record(P(), src["raw_file"], src["raw_index"])
        source_note = (f"Derived event. This is the original record of {e['derived_from']}, the observed event it was derived from; "
                       "the profile's changes are visible in the normalised view only.")
    if raw is None and e["provenance"] == "live":
        source_note = "Live event: read directly from the local event channel; no file copy is kept. The normalised form below is the stored record."
    if raw is None and e["provenance"] == "synthetic" and not e["raw_file"]:
        source_note = "Synthetic record generated by the platform for a profile. It has no original Windows record."
    related = []
    if e["pid"] is not None:
        related = rows(conn, f"""SELECT {_EVENT_COLS} FROM events WHERE run_id = ? AND event_uid != ? AND duplicate_of IS NULL
                                 AND (pid = ? OR ppid = ? OR pid = ?) ORDER BY ABS(julianday(ts_utc) - julianday(?)) LIMIT 15""",
                       (e["run_id"], event_uid, e["pid"], e["pid"], e["ppid"] if e["ppid"] is not None else -1, e["ts_utc"]))
    elif e["execution_id"]:
        related = rows(conn, f"SELECT {_EVENT_COLS} FROM events WHERE execution_id = ? AND event_uid != ? AND duplicate_of IS NULL ORDER BY ts_utc LIMIT 15",
                       (e["execution_id"], event_uid))
    aid = analysis.current_analysis_id(conn, e["run_id"])
    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ?", (aid,)) if event_uid in loads(d["event_uids_json"], [])] if aid else []
    if e["provenance"] == "live" and collector().run_id == e["run_id"]:
        dets = [d for d in collector().detections if event_uid in d["event_uids"]]
    cors = [{"correlation_id": c["correlation_id"], "kind": c["kind"], "key": c["key"], "sensors": loads(c["sensors_json"], [])}
            for c in rows(conn, "SELECT * FROM correlations WHERE run_id = ? AND kind != 'process_tree'", (e["run_id"],))
            if event_uid in loads(c["event_uids_json"], [])]
    ef = one(conn, "SELECT rel_path, sha256, kind FROM evidence_files WHERE rel_path = ?", (e["raw_file"],)) if e["raw_file"] else None
    ex = None
    if e["execution_id"]:
        ex = one(conn, "SELECT x.execution_id, x.experiment_id, e.name, e.ground_truth FROM executions x JOIN experiments e USING (experiment_id) WHERE x.execution_id = ?", (e["execution_id"],))
    proc = [r for r in related if r["activity"] in ("process_create", "process_terminate") and r["pid"] == e["pid"]]
    parent = [r for r in related if r["activity"] == "process_create" and e["ppid"] is not None and r["pid"] == e["ppid"]]
    return jsonify({"event": e, "raw": raw, "raw_note": source_note, "related": related, "detections": dets,
                    "correlations": cors, "execution": ex,
                    "process": {"pid": e["pid"], "name": e["process_name"], "records": proc},
                    "parent": {"pid": e["ppid"], "name": e["parent_process_name"], "records": parent},
                    "evidence": {"file": e["raw_file"], "index": e["raw_index"], "sha256": ef["sha256"] if ef else None,
                                 "derived_from": e["derived_from"]}})


# ---------------------------------------------------------------------------
# Detections, matrix, timeline
# ---------------------------------------------------------------------------
@api.get("/detections")
def detections():
    conn = db()
    run_id = _run_or_primary()
    aid = analysis.current_analysis_id(conn, run_id)
    gt = {x["execution_id"]: x for x in analysis.load_executions(conn, run_id)}
    items = []
    for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ? ORDER BY ts_utc, tier", (aid,)):
        d = expand(d)
        x = gt.get(d["execution_id"])
        d["experiment_id"] = x["experiment_id"] if x else None
        d["ground_truth"] = x["ground_truth"] if x else None
        d["classification"] = ("synthetic_only" if d["evidence_provenance"] == "synthetic" else
                               "unattributed" if not x else "TP" if x["ground_truth"] == "positive" else "FP")
        items.append(d)
    a = request.args
    for key in ("tier", "rule_id", "severity", "classification", "experiment_id"):
        if a.get(key):
            items = [d for d in items if str(d.get(key)) == a[key]]
    if a.get("sensor"):
        items = [d for d in items if a["sensor"] in d["sensors"]]
    metrics = analysis.run_metrics(conn, run_id, analysis.HEADLINE_SCOPES)
    rules = analysis.run_metrics(conn, run_id, [f"rule:{r['rule_id']}" for r in rows(conn, "SELECT DISTINCT rule_id FROM detection_rules")])
    return jsonify({"run_id": run_id, "analysis_id": aid, "detections": items, "metrics": metrics,
                    "by_rule": {k[5:]: v for k, v in rules.items() if v.get("executions")},
                    "tiers": TIER_NAMES, "confidence_classes": CONFIDENCE_CLASSES,
                    "confidence_note": "Confidence class names the kind of evidence a rule rests on. It is not a measured probability; measured rates are shown with their sample sizes and intervals."})


@api.get("/detection-matrix")
def detection_matrix():
    """Heatmap data. mode=experiments: executions x sensors for one run. mode=profiles: profiles x sensors."""
    conn = db()
    run_id = _run_or_primary()
    mode = request.args.get("mode", "experiments")
    sensors = [{"sensor_id": s[0], "name": s[1]} for s in catalog.SENSORS if s[0] in catalog.EVALUATED_SENSORS]
    if mode == "profiles":
        ref = run_id if one(conn, "SELECT kind k FROM runs WHERE run_id = ?", (run_id,))["k"] == "lab_collection" else one(conn, "SELECT parent_run_id p FROM runs WHERE run_id = ?", (run_id,))["p"]
        wanted = [r for r in request.args.get("runs", "").split(",") if r]
        emu = wanted or [r["run_id"] for r in rows(conn, "SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND parent_run_id = ? AND json_extract(params_json, '$.customised') = 0 ORDER BY profile_id", (ref,))]
        cmp = variants.compare(conn, ref, emu)
        return jsonify({"mode": mode, "reference_run_id": ref, "sensors": sensors, "n_executions": cmp["n_executions"],
                        "positives": cmp["positives"],
                        "rows": [{"key": p["run_id"], "label": p["profile_id"], "sublabel": p["label"], "provenance": p["data_provenance"],
                                  "link": f"/variant-lab?reference={ref}&focus={p['run_id']}",
                                  "cells": {s: {**p["sensors"][s], "outcome": p["sensors"][s]["state"],
                                                "note": f"{p['sensors'][s]['detected']} detected of {p['sensors'][s]['evaluable']} evaluable positive executions"}
                                            for s in catalog.EVALUATED_SENSORS},
                                  "combined": p["metrics"]["combined"]} for p in cmp["profiles"]]})
    aid = analysis.current_analysis_id(conn, run_id)
    outs = defaultdict(dict)
    for o in rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ?", (aid,)):
        outs[o["execution_id"]][o["scope"]] = o
    obs = analysis.load_observations(conn, run_id)
    out_rows = []
    for x in analysis.load_executions(conn, run_id):
        o = outs[x["execution_id"]]
        out_rows.append({"key": x["execution_id"], "label": x["experiment_id"], "sublabel": x["experiment_name"],
                         "ground_truth": x["ground_truth"], "group": x["group_id"],
                         "link": f"/experiments?run_id={run_id}&execution={x['execution_id']}",
                         "cells": {s: {"outcome": o.get(f"sensor:{s}", {}).get("outcome"),
                                       "classification": o.get(f"sensor:{s}", {}).get("classification"),
                                       "note": o.get(f"sensor:{s}", {}).get("reason"),
                                       "observation": obs.get(x["execution_id"], {}).get(s, {}).get("state"),
                                       "event_count": obs.get(x["execution_id"], {}).get(s, {}).get("event_count"),
                                       "basis": obs.get(x["execution_id"], {}).get(s, {}).get("basis")} for s in catalog.EVALUATED_SENSORS},
                         "combined": {"outcome": o.get("combined", {}).get("outcome"), "classification": o.get("combined", {}).get("classification"),
                                      "note": o.get("combined", {}).get("reason")}})
    return jsonify({"mode": mode, "run_id": run_id, "analysis_id": aid, "sensors": sensors, "rows": out_rows})


@api.get("/timeline")
def timeline():
    conn = db()
    run_id = _run_or_primary()
    where, params = "run_id = ? AND duplicate_of IS NULL", [run_id]
    if request.args.get("execution_id"):
        where += " AND execution_id = ?"
        params.append(request.args["execution_id"])
    if request.args.get("include_harness") != "1":
        where += " AND is_harness = 0"
    total = scalar(conn, f"SELECT COUNT(*) FROM events WHERE {where}", params)
    evs = rows(conn, f"""SELECT event_uid, ts_utc, sensor_id, event_code, activity, process_name, pid, summary, provenance, execution_id, is_harness
                         FROM events WHERE {where} ORDER BY ts_utc LIMIT 2000""", params)
    det = _detected_uids([e["event_uid"] for e in evs])
    for e in evs:
        e["rules_matched"] = det.get(e["event_uid"], [])
    execs = rows(conn, """SELECT x.execution_id, x.experiment_id, x.started_utc, x.finished_utc, x.window_end_utc, e.ground_truth, e.name
                          FROM executions x JOIN experiments e USING (experiment_id) WHERE x.run_id = ? ORDER BY x.started_utc""", (run_id,))
    return jsonify({"run_id": run_id, "events": evs, "total": total, "truncated": total > len(evs), "executions": execs})


@api.get("/correlation")
def correlation_view():
    conn = db()
    run_id = _run_or_primary()
    cors = [expand(c) for c in rows(conn, "SELECT * FROM correlations WHERE run_id = ?", (run_id,))]
    if not cors:
        pipeline.store_correlations(conn, run_id)
        cors = [expand(c) for c in rows(conn, "SELECT * FROM correlations WHERE run_id = ?", (run_id,))]
    tree = next((c["details"] for c in cors if c["kind"] == "process_tree"), {"nodes": {}, "roots": []})
    aid = analysis.current_analysis_id(conn, run_id)
    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ?", (aid,))] if aid else []
    execs = {x["execution_id"]: x for x in analysis.load_executions(conn, run_id)}
    run = one(conn, "SELECT label, profile_id FROM runs WHERE run_id = ?", (run_id,))
    # graph: profile -> experiment -> process / rule -> sensor
    nodes: dict[str, dict[str, Any]] = {}
    links: list[dict[str, Any]] = []

    def node(nid, name, category, **extra):
        nodes.setdefault(nid, {"id": nid, "name": name, "category": category, **extra})

    def link(a, b, kind):
        if a in nodes and b in nodes and not any(l["source"] == a and l["target"] == b for l in links):
            links.append({"source": a, "target": b, "kind": kind})

    node("profile", run["profile_id"] or run["label"], "profile", link=f"/variant-lab")
    for d in dets:
        x = execs.get(d["execution_id"])
        if not x:
            continue
        en = f"exp:{x['experiment_id']}"
        node(en, x["experiment_id"], "experiment", detail=x["experiment_name"], truth=x["ground_truth"],
             link=f"/experiments?run_id={run_id}&execution={x['execution_id']}")
        link("profile", en, "ran")
        rn = f"rule:{d['rule_id']}"
        node(rn, d["rule_id"], "rule", detail=d["name"], tier=d["tier"], link=f"/rules?rule={d['rule_id']}")
        link(en, rn, "matched")
        for s in d["sensors"]:
            sn = f"sensor:{s}"
            node(sn, next(z[1] for z in catalog.SENSORS if z[0] == s), "sensor", link=f"/sensors?run_id={run_id}")
            link(rn, sn, "evidence from")
        procs = {e["process_name"] for e in rows(conn, "SELECT process_name FROM events WHERE event_uid IN (%s)" % ",".join("?" * len(d["event_uids"])), d["event_uids"]) if e["process_name"]}
        for pname in procs:
            pn = f"proc:{pname}"
            node(pn, pname, "process", link=f"/telemetry?run_id={run_id}&process={pname}")
            link(rn, pn, "involves")
    return jsonify({
        "run_id": run_id, "process_tree": tree,
        "cross_sensor": {"summary": next((c["details"] for c in cors if c["kind"] == "cross_sensor_summary"), None),
                         "matches": [c["details"] for c in cors if c["kind"] == "cross_sensor_match"]},
        "pid_reuse": [c["details"] for c in cors if c["kind"] == "pid_reuse"],
        "sessions": [{**c["details"], "key": c["key"], "sensors": c["sensors"]} for c in cors if c["kind"] == "host_session"],
        "gaps": [{"experiment_id": c["key"], **c["details"]} for c in cors if c["kind"] == "telemetry_gap"],
        "graph": {"nodes": list(nodes.values()), "links": links},
        "parameters": {"cross_sensor_tolerance_s": correlation.CROSS_SENSOR_TOLERANCE_S, "session_window_s": 30.0},
    })


# ---------------------------------------------------------------------------
# Sensors, statistics
# ---------------------------------------------------------------------------
@api.get("/sensors")
def sensors():
    conn = db()
    run_id = _run_or_primary()
    st = {s["sensor_id"]: s for s in rows(conn, "SELECT * FROM sensor_status WHERE run_id = ?", (run_id,))}
    items = []
    for s in rows(conn, "SELECT * FROM sensors ORDER BY sort_order"):
        status = st.get(s["sensor_id"], {})
        latest = one(conn, f"SELECT {_EVENT_COLS} FROM events WHERE run_id = ? AND sensor_id = ? AND duplicate_of IS NULL AND provenance != 'synthetic' ORDER BY ts_utc DESC LIMIT 1",
                     (run_id, s["sensor_id"]))
        items.append({**s, **{k: status.get(k) for k in ("provider_registered", "channel_enabled", "logging_configured",
                                                         "collection_attempted", "events_collected", "last_event_utc",
                                                         "state", "evidence", "errors")},
                      "latest_event": latest, "evaluated": s["sensor_id"] in catalog.EVALUATED_SENSORS,
                      "history": [{"run_id": r["run_id"], "label": r["label"], "state": r["state"], "events": r["events_collected"]}
                                  for r in rows(conn, """SELECT st.run_id, r.label, st.state, st.events_collected FROM sensor_status st
                                                         JOIN runs r USING (run_id) WHERE st.sensor_id = ? AND r.kind = 'lab_collection'
                                                         ORDER BY r.run_number""", (s["sensor_id"],))]})
    return jsonify({"run_id": run_id, "sensors": items, "live": collector().sensors(), "live_status": collector().status(),
                    "legend": {
                        "provider_registered": "The ETW provider or channel is registered with the system.",
                        "channel_enabled": "The event channel is enabled (preflight).",
                        "logging_configured": "The policy or service that produces the events is on (preflight).",
                        "collection_attempted": "The harness queried the sensor and saved a file.",
                        "verified": "Events were collected, parsed and stored for this run."}})


@api.get("/statistics")
def statistics():
    conn = db()
    run_id = _run_or_primary()
    metrics = analysis.run_metrics(conn, run_id)
    aid = analysis.current_analysis_id(conn, run_id)
    ab = one(conn, "SELECT results_json FROM analyses WHERE kind = 'ablation' AND scope = ? AND is_current = 1", (run_id,))
    cr = one(conn, "SELECT results_json FROM analyses WHERE kind = 'cross_run' AND scope = 'lab' AND is_current = 1")
    m = metrics["combined"]
    t2, t1 = metrics["tier2"], metrics["tier1"]
    tier_test = stats.fisher_exact(t1["fp"], t1["tn"], metrics["tier3"]["fp"], metrics["tier3"]["tn"],
                                   ["Tier 1: FP / TN", "Tier 3: FP / TN"])
    rule_metrics = analysis.run_metrics(conn, run_id, [f"rule:{r['rule_id']}" for r in rows(conn, "SELECT DISTINCT rule_id FROM detection_rules")])
    return jsonify({
        "run_id": run_id, "analysis_id": aid, "metrics": metrics,
        "rules": {k[5:]: v for k, v in rule_metrics.items() if v.get("executions")},
        "sensor_comparison": analysis.sensor_comparison(conn, run_id),
        "tier_false_positive_test": tier_test,
        "ablation": loads(ab["results_json"]) if ab else None,
        "cross_run": loads(cr["results_json"]) if cr else None,
        "definitions": {
            "unit_of_analysis": "One execution: an experiment in a run under a profile. Repeated events inside an execution are never counted as separate detections.",
            "ground_truth": "The harness's safety label recorded at execution time (benign = negative, simulation = positive), fixed before any rule was written.",
            "event_vs_experiment": "Event counts describe telemetry volume. Detection metrics are computed per execution only.",
            "missing": "Outcomes that are missing, unverified, not applicable or resting on synthetic records are excluded from every denominator and listed.",
            "intervals": "Exact (Clopper-Pearson) 95% binomial intervals; Wilson intervals are stored alongside.",
            "primary_metrics": "Precision, recall and specificity lead. Accuracy is shown last with the class balance.",
            "significance": "A test whose assumptions are not met reports 'insufficient data' instead of a significance verdict.",
            "in_sample": "Rules were written with this dataset in view; all rates are in-sample.",
        },
        "sample": {"executions": m["executions"], "evaluable": m["evaluable"], "positives": m["positives"],
                   "negatives": m["negatives"], "excluded": m["excluded"]},
    })


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
def _fixtures() -> dict[str, Any]:
    p = P().root / "tests" / "fixtures" / "labelled_rule_events.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"events": [], "description": "fixture file missing"}


@api.get("/rules")
def rules_list():
    conn = db()
    engine = analysis.get_engine(conn, P())
    conv = rules_export.load_index(P())
    lab = rows(conn, "SELECT run_id, label FROM runs WHERE kind = 'lab_collection' ORDER BY run_number")
    items = []
    for r in engine.rules:
        validation = []
        for run in lab:
            aid = analysis.current_analysis_id(conn, run["run_id"])
            outs = rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? AND scope = ?", (aid, f"rule:{r.ref}"))
            if not outs and r.building_block:
                validation.append({"run_id": run["run_id"], "label": run["label"], "building_block": True})
                continue
            mm = analysis.metrics_from_outcomes(outs)
            an = one(conn, "SELECT created_utc FROM analyses WHERE analysis_id = ?", (aid,))
            validation.append({"run_id": run["run_id"], "label": run["label"], "analysis_id": aid, "validated_utc": an["created_utc"] if an else None,
                               "tp": mm["tp"], "fp": mm["fp"], "tn": mm["tn"], "fn": mm["fn"], "excluded": mm["excluded"],
                               "evaluable": mm["evaluable"], "executions": mm["executions"]})
        evaluable = sum(v.get("evaluable", 0) for v in validation)
        fired = sum(v.get("tp", 0) + v.get("fp", 0) for v in validation)
        status = ("building block (used by correlation rules)" if r.building_block else
                  "no applicable telemetry in dataset" if evaluable == 0 else
                  "validated: fires on lab telemetry" if fired else "evaluated: never fired on lab telemetry")
        items.append({"rule_id": r.ref, "name": r.title, "sigma_name": r.name, "version": r.version, "tier": r.tier,
                      "tier_name": TIER_NAMES[r.tier], "severity": r.level, "confidence_class": r.confidence,
                      "description": r.description, "kind": r.kind, "status": status, "sigma_status": r.status,
                      "telemetry": r.sensors() if r.kind == "event" else sorted({s for b in r.base_rules for s in engine.by_name[b].sensors()}),
                      "base_rules": [engine.by_name[b].ref for b in r.base_rules], "timespan_s": r.timespan_s,
                      "falsepositives": r.falsepositives, "blind_spots": r.blind_spots, "changes": r.changes, "tags": r.tags,
                      "file": r.path, "sha256": r.sha256, "building_block": r.building_block, "validation": validation,
                      "last_validation": max((v.get("validated_utc") or "" for v in validation), default="") or None,
                      "conversions": ((conv or {}).get("rules", {}).get(r.ref) or {}).get("conversions")})
    hunting = []
    for rel, kind in (("detection-rules/hunting-queries/kql_amsi_hunt.md", "KQL hunting queries (hand-written, unvalidated)"),
                      ("detection-rules/windows/hunt_amsi_tampering.ps1", "PowerShell hunting script")):
        if (P().root / rel).exists():
            hunting.append({"path": rel, "kind": kind})
    return jsonify({"rules": items, "conversion": {k: (conv or {}).get(k) for k in ("generated_utc", "tooling", "status_note", "backends", "summary")} if conv else None,
                    "hunting": hunting, "archive": "detection-rules/archive/v1 (original four rules, unchanged)",
                    "datasets": [{"key": r["run_id"], "label": f"{r['label']} (lab telemetry)", "kind": "observed"} for r in lab] +
                                [{"key": "fixtures", "label": "Labelled synthetic fixtures", "kind": "synthetic"}]})


@api.get("/rules/<rule_id>/source")
def rule_source(rule_id: str):
    r = one(db(), "SELECT path FROM detection_rules WHERE rule_id = ? ORDER BY registered_utc DESC LIMIT 1", (rule_id,))
    if not r:
        raise KeyError(rule_id)
    return jsonify({"rule_id": rule_id, "file": r["path"], "yaml": (P().sigma / r["path"]).read_text(encoding="utf-8"),
                    "versions": rows(db(), "SELECT version, sha256, registered_utc FROM detection_rules WHERE rule_id = ? ORDER BY registered_utc", (rule_id,))})


@api.post("/rules/test")
def rules_test():
    """Evaluate the rule set against a lab run or the labelled synthetic fixtures."""
    body = _body()
    dataset = body.get("dataset")
    engine = analysis.get_engine(db(), P())
    only = body.get("rule_id")
    if dataset == "fixtures":
        fx = _fixtures()
        events = fx["events"]
        dets = engine.evaluate(events, body.get("strategy", "enhanced"))
        fired = defaultdict(set)
        for d in dets:
            for u in d["event_uids"]:
                fired[d["rule_id"]].add(u)
        results = []
        for r in engine.rules:
            if only and r.ref != only:
                continue
            cases = []
            for e in events:
                exp = e.get("expect", {})
                if r.ref not in exp:
                    continue
                got = (r.match(e) is not None) if r.kind == "event" else e["event_uid"] in fired.get(r.ref, set())
                cases.append({"event_uid": e["event_uid"], "label": e.get("label"), "expected": exp[r.ref], "matched": got,
                              "pass": got == exp[r.ref]})
            results.append({"rule_id": r.ref, "cases": cases, "passed": sum(c["pass"] for c in cases), "total": len(cases)})
        return jsonify({"dataset": "fixtures", "provenance": "synthetic", "description": fx.get("description"),
                        "statement": "Synthetic fixtures with known expected matches. A pass shows the rule logic behaves as written; it says nothing about real telemetry.",
                        "results": results, "detections": len(dets)})
    if not one(db(), "SELECT 1 FROM runs WHERE run_id = ?", (dataset,)):
        raise ApiError("dataset must be a run id or 'fixtures'")
    events = analysis.load_events(db(), dataset)
    execs = analysis.load_executions(db(), dataset)
    obs = analysis.load_observations(db(), dataset)
    dets, outs = analysis.score(events, execs, obs, engine, body.get("strategy", "standard"))
    by_exp = {x["execution_id"]: x for x in execs}
    results = []
    for r in engine.rules:
        if (only and r.ref != only) or r.building_block:
            continue
        ro = [o for o in outs if o["scope"] == f"rule:{r.ref}"]
        mm = analysis.metrics_from_outcomes(ro)
        results.append({"rule_id": r.ref, "tp": mm["tp"], "fp": mm["fp"], "tn": mm["tn"], "fn": mm["fn"], "excluded": mm["excluded"],
                        "cases": [{"experiment_id": by_exp[o["execution_id"]]["experiment_id"], "ground_truth": by_exp[o["execution_id"]]["ground_truth"],
                                   "outcome": o["outcome"], "classification": o["classification"], "reason": o["reason"]} for o in ro]})
    run = one(db(), "SELECT data_provenance, label FROM runs WHERE run_id = ?", (dataset,))
    return jsonify({"dataset": dataset, "provenance": run["data_provenance"], "description": run["label"],
                    "statement": "Scored against stored telemetry for this run with the current rule files. Nothing is saved; use Experiments to record an analysis.",
                    "results": results, "detections": len(dets)})


@api.post("/rules/convert")
def rules_convert():
    return jsonify(rules_export.convert_all(P()))


# ---------------------------------------------------------------------------
# Profiles / variant laboratory
# ---------------------------------------------------------------------------
@api.get("/profiles")
def profiles():
    conn = db()
    ref = request.args.get("reference") or primary_run(conn)
    items = []
    for p in rows(conn, "SELECT * FROM profiles ORDER BY sort_order"):
        p = expand(p)
        if p["kind"] == "reference":
            p["runs"] = [{"run_id": ref, "label": "measured baseline", "customised": False, "data_provenance": "observed",
                          "analysis_id": analysis.current_analysis_id(conn, ref), "hypothesis": None, "variables": None}] if ref else []
            p["execution_status"] = "measured in the lab"
            p["evidence"] = one(conn, "SELECT rel_path p FROM evidence_files WHERE run_id = ? AND kind = 'evidence_package_zip' ORDER BY file_id DESC LIMIT 1", (ref,))
        else:
            runs = []
            for r in rows(conn, "SELECT * FROM runs WHERE kind = 'variant_emulation' AND profile_id = ? AND parent_run_id = ? ORDER BY ingested_utc", (p["profile_id"], ref)):
                r = expand(r)
                h = one(conn, "SELECT results_json FROM analyses WHERE kind = 'hypothesis' AND scope = ? AND is_current = 1", (r["run_id"],))
                runs.append({"run_id": r["run_id"], "label": r["label"], "customised": (r["params"] or {}).get("customised", False),
                             "variables": (r["params"] or {}).get("variables"), "data_provenance": r["data_provenance"],
                             "analysis_id": analysis.current_analysis_id(conn, r["run_id"]), "created_utc": r["ingested_utc"],
                             "hypothesis": loads(h["results_json"]) if h else None, "log": r["notes"]})
            p["runs"] = runs
            p["execution_status"] = f"emulated ({len(runs)} run(s))" if runs else "not yet run against this reference"
            dflt = next((r for r in runs if not r["customised"]), None)
            p["evidence"] = one(conn, "SELECT rel_path p FROM evidence_files WHERE run_id = ? AND kind = 'evidence_package_zip' ORDER BY file_id DESC LIMIT 1", (dflt["run_id"],)) if dflt else None
        p["ground_truth"] = "Inherited from the experiments replayed (harness safety labels)."
        items.append(p)
    return jsonify({"reference_run_id": ref, "profiles": items,
                    "references": rows(conn, "SELECT run_id, label FROM runs WHERE kind = 'lab_collection' ORDER BY run_number"),
                    "variables": {"defaults": catalog.DEFAULT_VARS, "choices": catalog.VARIABLE_CHOICES, "help": catalog.VARIABLE_HELP},
                    "statement": variants.__doc__.split("What this is not")[1].split("Rules that keep")[0].replace("-", "").strip()})


@api.get("/profiles/compare")
def profiles_compare():
    conn = db()
    ref = request.args.get("reference") or primary_run(conn)
    wanted = [r for r in request.args.get("runs", "").split(",") if r]
    if not wanted:
        wanted = [r["run_id"] for r in rows(conn, "SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND parent_run_id = ? AND json_extract(params_json, '$.customised') = 0 ORDER BY profile_id", (ref,))]
    for w in wanted:
        r = one(conn, "SELECT parent_run_id p FROM runs WHERE run_id = ? AND kind = 'variant_emulation'", (w,))
        if not r or r["p"] != ref:
            raise ApiError(f"{w} is not an emulated run of reference {ref}")
    return jsonify(variants.compare(conn, ref, wanted))


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------
@api.post("/jobs")
def jobs_create():
    body = _body()
    run_id = body.get("run_id")
    r = one(db(), "SELECT kind FROM runs WHERE run_id = ?", (run_id,))
    if not r or r["kind"] != "lab_collection":
        raise ApiError("run_id must be an ingested lab run")
    profile = body.get("profile_id") or "BASELINE"
    if profile not in catalog.PROFILE_BY_ID:
        raise ApiError(f"Unknown profile {profile}")
    if body.get("experiment_id") and body["experiment_id"] not in catalog.BY_ID:
        raise ApiError(f"Unknown experiment {body['experiment_id']}")
    variables = body.get("variables") or None
    if profile != "BASELINE":
        variants.validate_variables({**catalog.PROFILE_BY_ID[profile]["variables"], **(variables or {})})
    elif variables:
        raise ApiError("The baseline is the lab measurement and takes no variables")
    if one(db(), "SELECT 1 FROM jobs WHERE status IN ('running','queued')"):
        raise ApiError("Another job is running. Wait for it to finish.", 409)
    job_id = pipeline.submit(db(), "replay", {"run_id": run_id, "profile_id": profile, "variables": variables,
                                              "experiment_id": body.get("experiment_id")}, P())
    return jsonify({"job_id": job_id}), 202


@api.get("/jobs")
def jobs_list():
    return jsonify({"jobs": [expand(j) | {"log": None} for j in rows(db(), "SELECT * FROM jobs ORDER BY created_utc DESC LIMIT 30")],
                    "stages": [{"key": k, "name": n} for k, n in pipeline.STAGES], "modes": pipeline.__doc__.split("Stages")[0].split("\n\n", 1)[1].strip()})


@api.get("/jobs/<job_id>")
def jobs_get(job_id: str):
    j = pipeline.get_job(db(), job_id)
    if not j:
        raise KeyError(job_id)
    return jsonify(j)


# ---------------------------------------------------------------------------
# Evidence, reports, downloads, notes
# ---------------------------------------------------------------------------
_DOWNLOAD_ROOTS = ("results", "detection-rules", "reports", "docs", "config")


def _safe_path(rel: str) -> Path:
    root = P().root.resolve()
    p = (root / rel).resolve()
    if root not in p.parents or p.relative_to(root).parts[0] not in _DOWNLOAD_ROOTS or not p.is_file():
        raise ApiError("File not available for download", 404)
    return p


@api.get("/download")
def download():
    p = _safe_path(request.args.get("path", ""))
    return send_file(str(p), as_attachment=request.args.get("inline") != "1", download_name=p.name)


@api.get("/evidence")
def evidence_list():
    conn = db()
    out = []
    for r in _runs():
        if r["kind"] == "live_session":
            continue
        files = rows(conn, "SELECT rel_path, kind, sha256, size, provenance, registered_utc FROM evidence_files WHERE run_id = ? ORDER BY kind, rel_path", (r["run_id"],))
        pkg = next((f for f in reversed(files) if f["kind"] == "evidence_package_zip" and r["analysis_id"] and r["analysis_id"] in f["rel_path"]), None)
        contents = []
        if pkg:
            man = P().root / pkg["rel_path"].replace(".zip", "") / "manifest.json"
            if man.exists():
                contents = json.loads(man.read_text(encoding="utf-8"))["files"]
        out.append({"run_id": r["run_id"], "label": r["label"], "kind": r["kind"], "data_provenance": r["data_provenance"],
                    "dataset_sha256": r["dataset_sha256"], "analysis_id": r["analysis_id"], "package": pkg,
                    "package_contents": contents, "package_current": bool(pkg),
                    "files": [f for f in files if f["kind"] not in ("evidence_package_zip", "evidence_manifest") and not f["kind"].startswith("report_")]})
    return jsonify({"runs": out, "required_contents": ["experiment_configuration.json", "environment_manifest.json", "sensor_configuration.json",
                                                       "execution_timestamps.csv", "raw/", "normalized_events.jsonl", "detections.json",
                                                       "outcomes.csv", "statistics.json", "execution_log.txt", "checksums.sha256", "rules/"]})


@api.post("/evidence/build")
def evidence_build():
    rid = _body().get("run_id")
    if not one(db(), "SELECT 1 FROM runs WHERE run_id = ?", (rid,)):
        raise KeyError(rid)
    return jsonify(evidence.build_package(db(), rid, P()))


@api.post("/evidence/verify")
def evidence_verify():
    body = _body()
    if body.get("package"):
        p = (P().root / body["package"]).resolve()
        if P().evidence.resolve() not in p.parents:
            raise ApiError("Not an evidence package path")
        res = evidence.reproduce(p) if body.get("reproduce") else evidence.verify(p)
        return jsonify(res)
    return jsonify(ingest.verify_checksums(db(), P(), body.get("run_id")))


@api.get("/reports")
def reports_list():
    conn = db()
    gen = rows(conn, """SELECT f.run_id, f.rel_path, f.kind, f.sha256, f.size, f.registered_utc, r.label, r.data_provenance
                        FROM evidence_files f JOIN runs r USING (run_id) WHERE f.kind LIKE 'report_%' ORDER BY f.file_id DESC""")
    gen = [g_ for g_ in gen if (P().root / g_["rel_path"]).exists()]
    seen, latest = set(), []
    for g_ in gen:
        if g_["rel_path"] not in seen:
            seen.add(g_["rel_path"])
            latest.append(g_)
    legacy = []
    rd = P().root / "reports"
    if rd.exists():
        for f in sorted(rd.iterdir()):
            if f.is_file():
                legacy.append({"rel_path": P().rel(f), "name": f.name, "size": f.stat().st_size})
    notes = {n["note_key"]: n for n in rows(conn, "SELECT * FROM author_notes")}
    return jsonify({"generated": latest, "legacy": legacy, "notes": notes,
                    "legacy_warning": ("Files in reports/ were produced before the 2026-11-23 audit. Several state figures the audit found "
                                       "to be invalid (77% multi-source probability, 66.67% Sysmon contribution, Cochran's Q on pass/fail). "
                                       "They are kept as historical artefacts and are not regenerated."),
                    "sections": ["Experiment overview", "Research hypothesis", "Methodology", "Laboratory configuration", "Experimental conditions",
                                 "Detection matrix", "Statistical findings", "Limitations", "Interpretation (author-entered)", "Evidence references"]})


@api.post("/reports/generate")
def reports_generate():
    b = _body()
    fmts = b.get("formats") or [b.get("format", "html")]
    out = []
    for f in fmts:
        if b.get("kind") == "comparison":
            ref = b.get("reference_run_id") or primary_run(db())
            runs = b.get("run_ids") or [r["run_id"] for r in rows(db(), "SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND parent_run_id = ? AND json_extract(params_json, '$.customised') = 0 ORDER BY profile_id", (ref,))]
            out.append(reports.generate(db(), f, reference_run_id=ref, compare_run_ids=runs, paths=P()))
        else:
            out.append(reports.generate(db(), f, run_id=b.get("run_id"), paths=P()))
    return jsonify({"reports": out})


@api.get("/notes/<path:key>")
def note_get(key: str):
    return jsonify(one(db(), "SELECT * FROM author_notes WHERE note_key = ?", (key,)) or {"note_key": key, "text": "", "author": "", "updated_utc": None})


@api.put("/notes/<path:key>")
def note_put(key: str):
    b = _body()
    text, author = str(b.get("text", ""))[:20000], str(b.get("author", ""))[:120]
    with write(db()):
        db().execute("""INSERT INTO author_notes VALUES (?,?,?,?) ON CONFLICT(note_key) DO UPDATE SET text = excluded.text,
                        author = excluded.author, updated_utc = excluded.updated_utc""", (key, text, author, utcnow()))
    return jsonify(one(db(), "SELECT * FROM author_notes WHERE note_key = ?", (key,)))


# ---------------------------------------------------------------------------
# Live monitoring
# ---------------------------------------------------------------------------
@api.get("/live/status")
def live_status():
    st = collector().status()
    st["sensors"] = collector().sensors()
    st["last_session"] = live.last_session(db())
    return jsonify(st)


@api.post("/live/start")
def live_start():
    try:
        return jsonify(collector().start(_body().get("channels") or []))
    except (RuntimeError, ValueError) as exc:
        raise ApiError(str(exc), 409) from exc


@api.post("/live/stop")
def live_stop():
    return jsonify(collector().stop())


@api.delete("/live/session/<run_id>")
def live_delete(run_id: str):
    if collector().active and collector().run_id == run_id:
        raise ApiError("Stop the session before deleting it", 409)
    try:
        n = live.delete_session(db(), run_id)
    except ValueError as exc:
        raise ApiError(str(exc)) from exc
    if collector().run_id == run_id:
        collector().reset()
    return jsonify({"deleted_events": n})


# ---------------------------------------------------------------------------
# Lab configuration, settings, system
# ---------------------------------------------------------------------------
@api.get("/lab-config")
def lab_config():
    conn = db()
    run_id = _run_or_primary()
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    env_run = run_id if run["kind"] == "lab_collection" else run["parent_run_id"]
    man = expand(one(conn, "SELECT * FROM environment_manifests WHERE run_id = ?", (env_run,)))
    configs = []
    for f in sorted(P().config.glob("*.yaml")):
        configs.append({"name": f.name, "path": P().rel(f), "sha256": ingest.sha256_file(f), "content": f.read_text(encoding="utf-8"),
                        "role": {"experiments.yaml": "Planned matrix (24 entries). NOT what was executed; see the executed matrix in Experiments.",
                                 "collectors.yaml": "Collector settings for the src/ library layer (not used by the lab harness).",
                                 "detection.yaml": "Detection settings for the src/ library layer.",
                                 "lab.example.yaml": "Template for lab connection settings."}.get(f.name, "")})
    harness = []
    for rel, role in (("scripts/preflight/full_lab_run.ps1", "Harness v1: produced Runs 1-3. Collects telemetry before Groups C-E run."),
                      ("scripts/lab/lab_run_v2.ps1", "Harness v2: collects after every group, records per-sensor query status, saves full messages. Not yet run in the lab.")):
        f = P().root / rel
        if f.exists():
            harness.append({"path": rel, "role": role, "sha256": ingest.sha256_file(f), "size": f.stat().st_size})
    envs = []
    for r in rows(conn, "SELECT run_id, label FROM runs WHERE kind = 'lab_collection' ORDER BY run_number"):
        m = (expand(one(conn, "SELECT manifest_json FROM environment_manifests WHERE run_id = ?", (r["run_id"],))) or {}).get("manifest") or {}
        envs.append({"run_id": r["run_id"], "label": r["label"], **{k: m.get(k) for k in (
            "hostname", "os_caption", "os_build", "ps_version", "is_admin", "defender_realtime", "defender_signature_version",
            "defender_tamper_protection", "sysmon_installed", "sysmon_status", "scriptblock_logging", "module_logging", "timezone", "utc_offset")}})
    return jsonify({"run": run, "manifest_run": env_run, "manifest": (man or {}).get("manifest"), "manifest_sha256": (man or {}).get("sha256"),
                    "environments": envs, "configs": configs, "harness": harness,
                    "config_versions": rows(conn, "SELECT config_id, created_utc, name, sha256 FROM config_versions ORDER BY created_utc DESC LIMIT 20"),
                    "safety": ["No AMSI function is modified and no scanning is disabled by any script in this repository.",
                               "Memory operations in A04 and B02 act on a 4 KB dummy heap page holding one data byte; it is never executed.",
                               "Emulation profiles replay recorded telemetry; they run nothing on any host."]})


_SETTING_DEFAULTS = {"author_name": "", "table_page_size": 50, "live_poll_interval_s": 4, "live_channels": ["ps_operational"]}


@api.get("/settings")
def settings_get():
    stored = {r["key"]: loads(r["value_json"]) for r in rows(db(), "SELECT * FROM settings")}
    return jsonify({**_SETTING_DEFAULTS, **stored})


@api.put("/settings")
def settings_put():
    b = _body()
    clean = {}
    if "author_name" in b:
        clean["author_name"] = str(b["author_name"])[:120]
    if "table_page_size" in b:
        if b["table_page_size"] not in (25, 50, 100, 200):
            raise ApiError("table_page_size must be 25, 50, 100 or 200")
        clean["table_page_size"] = b["table_page_size"]
    if "live_poll_interval_s" in b:
        v = b["live_poll_interval_s"]
        if not isinstance(v, (int, float)) or not 2 <= v <= 60:
            raise ApiError("live_poll_interval_s must be between 2 and 60")
        clean["live_poll_interval_s"] = v
        collector().interval_s = float(v)
    if "live_channels" in b:
        if not isinstance(b["live_channels"], list) or any(c not in live.CHANNELS for c in b["live_channels"]):
            raise ApiError("live_channels contains an unknown channel")
        clean["live_channels"] = b["live_channels"]
    with write(db()):
        for k, v in clean.items():
            db().execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json", (k, dumps(v)))
    return settings_get()


@api.get("/system")
def system():
    conn = db()
    tables = ["experiments", "profiles", "runs", "executions", "events", "observations", "detection_rules", "analyses",
              "detections", "outcomes", "correlations", "evidence_files", "jobs"]
    hist = [expand(a) | {"results": None} for a in rows(conn, """SELECT analysis_id, kind, scope, created_utc, analysis_version, ruleset_sha256,
                    input_sha256, supersedes, change_note, is_current, params_json FROM analyses ORDER BY created_utc DESC LIMIT 200""")]
    from importlib.metadata import PackageNotFoundError, version
    deps = {}
    for pkg in ("flask", "scipy", "pyyaml", "reportlab", "pysigma"):
        try:
            deps[pkg] = version(pkg)
        except PackageNotFoundError:
            deps[pkg] = "not installed"
    return jsonify({
        "versions": {"platform": __version__, "analysis": ANALYSIS_VERSION, "schema": SCHEMA_VERSION,
                     "python": sys.version.split()[0], "os": _platform.platform(), "dependencies": deps},
        "database": {"path": P().rel(P().db), "size": P().db.stat().st_size if P().db.exists() else 0,
                     "tables": {t: scalar(conn, f"SELECT COUNT(*) FROM {t}") for t in tables},
                     "legacy": "data/metadata.sqlite (2026-11-21 dashboard database; untouched, not used)"},
        "provenance_counts": {r["provenance"]: r["n"] for r in rows(conn, "SELECT provenance, COUNT(*) n FROM events WHERE duplicate_of IS NULL GROUP BY provenance")},
        "analysis_history": hist,
        "paths": {"root": str(P().root), "lab_runs": P().rel(P().runs), "platform_outputs": P().rel(P().derived), "rules": P().rel(P().sigma)},
    })


@api.post("/system/ingest")
def system_ingest():
    """Pick up new lab run directories. Never deletes or replaces anything."""
    conn = db()
    res = ingest.ingest_all(conn, P())
    engine = analysis.get_engine(conn, P())
    for r in res:
        if r["status"] == "ingested":
            analysis.analyse_run(conn, r["run_id"], engine, P())
            pipeline.store_correlations(conn, r["run_id"])
            analysis.ablation(conn, r["run_id"], engine, P())
    if any(r["status"] == "ingested" for r in res):
        analysis.cross_run(conn)
    return jsonify({"results": res})
