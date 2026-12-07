"""Scoring: events + rules + ground truth -> detections, outcomes, metrics.

Definitions
-----------
Unit of analysis   one execution (experiment x run x profile).
Ground truth       ``experiments.ground_truth`` (the harness's own safety label).
Outcome            five-valued, per execution and scope:
                     detected        a rule fired on non-synthetic evidence
                     not_detected    at least one rule in scope could be evaluated and none fired
                     missing         the telemetry the rules need was not collected
                     unverified      telemetry may exist but no events were saved to evaluate
                     not_applicable  the sensor was not part of the test by design
Classification     TP / FP / TN / FN only for detected / not_detected. Everything
                   else is ``excluded`` and reported, never counted as a miss or a pass.
Scopes             combined, tier1..tier4, sensor:<id>, rule:<ref>.

Analyses are immutable. Re-running with identical inputs returns the same
analysis id; any change of rules, data, parameters or code version creates a
new analysis that names the one it supersedes.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections import defaultdict
from typing import Any

from . import ANALYSIS_VERSION, catalog, stats
from .db import dumps, expand, loads, one, rows, utcnow, write
from .detection import DetectionEngine, Rule, load_rules, register_rules, ruleset_checksum
from .parsing import parse_ts
from .paths import Paths, get_paths

TIER_SCOPES = ["tier1", "tier2", "tier3", "tier4"]
SENSOR_SCOPES = [f"sensor:{s}" for s in catalog.EVALUATED_SENSORS]
HEADLINE_SCOPES = ["combined"] + TIER_SCOPES


def get_engine(conn: sqlite3.Connection, paths: Paths | None = None) -> DetectionEngine:
    paths = paths or get_paths()
    rules = load_rules(paths.sigma)
    register_rules(conn, rules)
    return DetectionEngine(rules)


def load_events(conn: sqlite3.Connection, run_id: str) -> list[dict[str, Any]]:
    out = []
    for r in rows(conn, """SELECT * FROM events WHERE run_id = ? AND duplicate_of IS NULL AND is_harness = 0
                           ORDER BY ts_utc, event_pk""", (run_id,)):
        r["fields"] = loads(r.pop("fields_json"), {})
        out.append(r)
    return out


def load_observations(conn: sqlite3.Connection, run_id: str) -> dict[str, dict[str, dict[str, Any]]]:
    out: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in rows(conn, "SELECT * FROM observations WHERE run_id = ?", (run_id,)):
        out[r["execution_id"]][r["sensor_id"]] = {"state": r["state"], "basis": r["basis"],
                                                  "event_count": r["event_count"], "note": r["note"]}
    return out


def load_executions(conn: sqlite3.Connection, run_id: str) -> list[dict[str, Any]]:
    return rows(conn, """SELECT x.*, e.ground_truth, e.group_id, e.name AS experiment_name, e.variables_json
                         FROM executions x JOIN experiments e USING (experiment_id)
                         WHERE x.run_id = ? ORDER BY x.started_utc, x.experiment_id""", (run_id,))


def _rules_in_scope(engine: DetectionEngine, scope: str) -> list[Rule]:
    live = [r for r in engine.rules if not r.building_block]
    if scope == "combined":
        return live
    if scope.startswith("tier"):
        return [r for r in live if r.tier == int(scope[4:])]
    if scope.startswith("rule:"):
        return [r for r in engine.rules if r.ref == scope[5:]]
    if scope.startswith("sensor:"):
        s = scope[7:]
        return [r for r in live if r.kind == "event" and s in r.sensors()]
    raise ValueError(scope)


def _classify(ground_truth: str, outcome: str) -> str:
    if outcome == "detected":
        return "TP" if ground_truth == "positive" else "FP"
    if outcome == "not_detected":
        return "FN" if ground_truth == "positive" else "TN"
    return "excluded"


def score(events: list[dict[str, Any]], executions: list[dict[str, Any]],
          observations: dict[str, dict[str, dict[str, Any]]], engine: DetectionEngine,
          strategy: str = "standard", withheld: set[str] | None = None) -> tuple[list[dict], list[dict]]:
    """Pure scoring. Returns (detections, outcomes)."""
    withheld = withheld or set()
    detections = engine.evaluate(events, strategy=strategy)
    run_codes: dict[str, set[int]] = defaultdict(set)
    for e in events:
        if e.get("event_code") is not None and e.get("provenance") != "synthetic":
            run_codes[e["sensor_id"]].add(int(e["event_code"]))
    by_exec: dict[str, list[dict]] = defaultdict(list)
    for d in detections:
        if d["execution_id"]:
            by_exec[d["execution_id"]].append(d)

    scopes = HEADLINE_SCOPES + SENSOR_SCOPES + [f"rule:{r.ref}" for r in engine.rules if not r.building_block]
    outcomes = []
    for x in executions:
        obs = observations.get(x["execution_id"], {})
        dets = by_exec.get(x["execution_id"], [])
        start = parse_ts(x["started_utc"]) if x.get("started_utc") else None
        indicator = (loads(x.get("variables_json"), {}) or {}).get("indicator")
        for scope in scopes:
            in_scope_rules = _rules_in_scope(engine, scope)
            refs = {r.ref for r in in_scope_rules}
            if scope.startswith("sensor:"):
                sid = scope[7:]
                hits = [d for d in dets if sid in d["sensors"]]
            else:
                hits = [d for d in dets if d["rule_id"] in refs]
            real = [d for d in hits if d["evidence_provenance"] != "synthetic"]
            reason, outcome, cls = "", "", ""
            if real:
                outcome = "detected"
                cls = _classify(x["ground_truth"], outcome)
                reason = ", ".join(sorted({d["rule_id"] for d in real}))
            elif hits:
                outcome, cls = "detected", "synthetic_only"
                reason = "Rule matched a synthetic record only; excluded from measured metrics."
            elif scope.startswith("sensor:"):
                sid = scope[7:]
                o = obs.get(sid)
                if o is None or o["state"] == "missing":
                    outcome, reason = "missing", (o or {}).get("note") or "Sensor not collected."
                elif o["state"] == "unverified":
                    outcome, reason = "unverified", o["note"]
                elif o["state"] == "not_applicable":
                    outcome, reason = "not_applicable", o["note"]
                elif o["basis"] != "raw_events":
                    outcome, reason = "unverified", "Only a channel count exists; no events were saved, so no rule could be evaluated."
                elif not in_scope_rules:
                    outcome, reason = "unverified", "No rule in the rule set evaluates this sensor."
                elif all(r.needs_content and sid in withheld for r in in_scope_rules):
                    outcome, reason = "missing", "Script content withheld; content rules cannot be evaluated."
                else:
                    outcome, reason = "not_detected", "Events collected and evaluated; no rule matched."
            else:
                checks = [(r, *engine.evaluable(r, obs, run_codes, withheld, strategy)) for r in in_scope_rules]
                ok = [c for c in checks if c[1]]
                bad = [c for c in checks if not c[1]]
                if ok:
                    outcome = "not_detected"
                    reason = "No rule matched."
                    if bad and scope != "combined":
                        reason += " Not evaluable: " + "; ".join(f"{c[0].ref} ({c[2]})" for c in bad)
                    elif bad:
                        reason += f" {len(bad)} of {len(checks)} rule(s) could not be evaluated for lack of telemetry."
                elif bad:
                    order = ["unverified", "missing", "not_applicable"]
                    outcome = next(k for k in order if any(c[2] == k for c in bad))
                    reason = "; ".join(f"{c[0].ref}: {c[3]}" for c in bad[:3])
                else:
                    outcome, reason = "not_applicable", "No rule in this scope."
            if not cls:
                cls = _classify(x["ground_truth"], outcome)
            if indicator == "synthetic" and cls in ("TP", "FN"):
                # The experiment's only "behaviour" is a fabricated record: nothing real to detect or miss.
                cls = "synthetic_only"
                reason = (reason + " " if reason else "") + "Experiment consists of a synthetic record only; excluded from measured metrics."
            if cls == "FN" and indicator in ("none_generated", "script_keyword") and scope in HEADLINE_SCOPES:
                reason += (" The experiment produced no observable for any sensor (see its design notes)."
                           if indicator == "none_generated" else
                           " The keywords were never written to a logged script block (see design notes).")
            first = min((d["ts_utc"] for d in real), default=None)
            latency = None
            if first and start:
                latency = round((parse_ts(first) - start).total_seconds() * 1000, 1)
            outcomes.append({"execution_id": x["execution_id"], "run_id": x["run_id"], "scope": scope,
                             "outcome": outcome, "classification": cls, "reason": reason.strip(),
                             "detection_count": len(real), "first_detection_utc": first, "latency_ms": latency})
    return detections, outcomes


def _input_checksum(events: list[dict[str, Any]], observations: dict[str, Any], executions: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for e in events:
        h.update(e["event_uid"].encode())
        h.update(dumps(e["fields"]).encode())
        h.update(str(e["ts_utc"]).encode())
    h.update(dumps(observations).encode())
    h.update(dumps([(x["execution_id"], x["ground_truth"]) for x in executions]).encode())
    return h.hexdigest()


def _store_analysis(conn: sqlite3.Connection, kind: str, scope: str, input_sha: str, ruleset_sha: str | None,
                    params: dict[str, Any], results: dict[str, Any], note: str = "") -> tuple[str, bool]:
    """Insert an immutable analysis. Returns (analysis_id, created)."""
    ident = hashlib.sha256(dumps([kind, scope, input_sha, ruleset_sha, params, ANALYSIS_VERSION]).encode()).hexdigest()[:12]
    analysis_id = f"AN-{kind}-{ident}"
    if one(conn, "SELECT 1 FROM analyses WHERE analysis_id = ?", (analysis_id,)):
        with write(conn):
            conn.execute("UPDATE analyses SET is_current = 0 WHERE kind = ? AND scope = ? AND analysis_id != ?", (kind, scope, analysis_id))
            conn.execute("UPDATE analyses SET is_current = 1 WHERE analysis_id = ?", (analysis_id,))
        return analysis_id, False
    prev = one(conn, "SELECT * FROM analyses WHERE kind = ? AND scope = ? AND is_current = 1", (kind, scope))
    change = note
    if prev and not change:
        why = []
        if prev["ruleset_sha256"] != ruleset_sha:
            why.append("rule set changed")
        if prev["input_sha256"] != input_sha:
            why.append("input data changed")
        if prev["analysis_version"] != ANALYSIS_VERSION:
            why.append(f"analysis code {prev['analysis_version']} -> {ANALYSIS_VERSION}")
        if prev["params_json"] != dumps(params):
            why.append("parameters changed")
        change = "Supersedes earlier analysis: " + (", ".join(why) or "re-run") + "."
    with write(conn):
        if prev:
            conn.execute("UPDATE analyses SET is_current = 0 WHERE analysis_id = ?", (prev["analysis_id"],))
        conn.execute("INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",
                     (analysis_id, kind, scope, utcnow(), ANALYSIS_VERSION, ruleset_sha, input_sha,
                      dumps(params), dumps(results), prev["analysis_id"] if prev else None, change))
    return analysis_id, True


def analyse_run(conn: sqlite3.Connection, run_id: str, engine: DetectionEngine | None = None,
                paths: Paths | None = None, note: str = "") -> dict[str, Any]:
    """Score one run and store detections and outcomes under a versioned analysis."""
    engine = engine or get_engine(conn, paths)
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    if not run:
        raise KeyError(run_id)
    params = run.get("params") or {}
    variables = params.get("variables") or {}
    strategy = variables.get("correlation_strategy", "standard")
    withheld = set(variables.get("content_withheld_sensors") or []) if variables.get("script_content") == "withheld" else set()
    events = load_events(conn, run_id)
    observations = load_observations(conn, run_id)
    executions = load_executions(conn, run_id)
    detections, outcomes = score(events, executions, observations, engine, strategy, withheld)
    rs = ruleset_checksum(engine.rules)
    input_sha = _input_checksum(events, observations, executions)
    a_params = {"strategy": strategy, "withheld": sorted(withheld),
                "rules": {r.ref: r.version for r in engine.rules}}
    summary = {"detections": len(detections), "executions": len(executions),
               "metrics": {s: metrics_from_outcomes([o for o in outcomes if o["scope"] == s]) for s in HEADLINE_SCOPES}}
    analysis_id, created = _store_analysis(conn, "detection", run_id, input_sha, rs, a_params, summary, note)
    if created:
        with write(conn):
            for i, d in enumerate(detections, 1):
                conn.execute("INSERT INTO detections VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (f"{analysis_id}:D{i:03d}", analysis_id, run_id, d["execution_id"], d["rule_id"],
                              d["rule_version"], d["name"], d["tier"], d["severity"], d["confidence_class"],
                              d["description"], d["ts_utc"], dumps(d["matched"]), dumps(d["sensors"]),
                              dumps(d["event_uids"]), d["evidence_provenance"]))
            conn.executemany(
                "INSERT INTO outcomes VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(analysis_id, o["run_id"], o["execution_id"], o["scope"], o["outcome"], o["classification"],
                  o["reason"], o["detection_count"], o["first_detection_utc"], o["latency_ms"]) for o in outcomes])
    return {"analysis_id": analysis_id, "created": created, "detections": len(detections), **summary}


def current_analysis_id(conn: sqlite3.Connection, run_id: str, kind: str = "detection") -> str | None:
    r = one(conn, "SELECT analysis_id FROM analyses WHERE kind = ? AND scope = ? AND is_current = 1", (kind, run_id))
    return r["analysis_id"] if r else None


def metrics_from_outcomes(outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    """Confusion metrics plus an explicit account of what was left out and why."""
    c = defaultdict(int)
    for o in outcomes:
        c[o["classification"]] += 1
    excluded = defaultdict(int)
    for o in outcomes:
        if o["classification"] == "excluded":
            excluded[o["outcome"]] += 1
        elif o["classification"] == "synthetic_only":
            excluded["synthetic_only"] += 1
    m = stats.confusion_metrics(c["TP"], c["FP"], c["TN"], c["FN"])
    lat = [o["latency_ms"] for o in outcomes if o["classification"] == "TP" and o["latency_ms"] is not None]
    m.update({
        "executions": len(outcomes), "evaluable": c["TP"] + c["FP"] + c["TN"] + c["FN"],
        "excluded": dict(excluded), "excluded_total": sum(excluded.values()),
        "missed_detections": c["FN"], "confirmed_detections": c["TP"],
        "time_to_detect_ms": stats.summarise(lat),
    })
    return m


def run_metrics(conn: sqlite3.Connection, run_id: str, scopes: list[str] | None = None) -> dict[str, Any]:
    aid = current_analysis_id(conn, run_id)
    if not aid:
        return {}
    scopes = scopes or (HEADLINE_SCOPES + SENSOR_SCOPES)
    out = {}
    for s in scopes:
        out[s] = metrics_from_outcomes(rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? AND scope = ?", (aid, s)))
    return out


# ---------------------------------------------------------------------------
# Ablation: withhold one sensor from the detector and re-score the same events
# ---------------------------------------------------------------------------
def ablation(conn: sqlite3.Connection, run_id: str, engine: DetectionEngine | None = None,
             paths: Paths | None = None) -> dict[str, Any]:
    engine = engine or get_engine(conn, paths)
    events = [e for e in load_events(conn, run_id) if e["provenance"] != "synthetic"]
    observations = load_observations(conn, run_id)
    executions = load_executions(conn, run_id)
    run = expand(one(conn, "SELECT params_json FROM runs WHERE run_id = ?", (run_id,))) or {}
    strategy = ((run.get("params") or {}).get("variables") or {}).get("correlation_strategy", "standard")
    base_dets, base_out = score(events, executions, observations, engine, strategy)
    base = {(o["execution_id"], o["scope"]): o for o in base_out}
    collected = sorted({e["sensor_id"] for e in events if e["provenance"] != "synthetic"} & set(catalog.EVALUATED_SENSORS))
    result = {"run_id": run_id, "strategy": strategy, "baseline_detections": len(base_dets), "sensors": {}}
    for sid in collected:
        ev2 = [e for e in events if e["sensor_id"] != sid]
        obs2 = {x: {s: ({"state": "missing", "basis": "none", "event_count": None, "note": "Withheld for ablation."}
                        if s == sid else o) for s, o in so.items()} for x, so in observations.items()}
        dets, outs = score(ev2, executions, obs2, engine, strategy)
        changes = []
        for o in outs:
            if o["scope"] not in HEADLINE_SCOPES:
                continue
            b = base[(o["execution_id"], o["scope"])]
            if b["outcome"] != o["outcome"]:
                changes.append({"execution_id": o["execution_id"], "scope": o["scope"],
                                "from": b["outcome"], "to": o["outcome"]})
        lost_rules = sorted({d["rule_id"] for d in base_dets if sid in d["sensors"]}
                            - {d["rule_id"] for d in dets})
        result["sensors"][sid] = {
            "detections_with": len(base_dets), "detections_without": len(dets),
            "detections_lost": len(base_dets) - len(dets),
            "evidence_contributed_to": sum(1 for d in base_dets if sid in d["sensors"]),
            "rules_lost_entirely": lost_rules,
            "outcome_changes": changes,
            "combined_changes": sum(1 for c in changes if c["scope"] == "combined"),
            "became_unevaluable": sum(1 for c in changes if c["to"] in ("missing", "unverified")),
            "became_not_detected": sum(1 for c in changes if c["to"] == "not_detected"),
        }
    input_sha = _input_checksum(events, observations, executions)
    aid, _ = _store_analysis(conn, "ablation", run_id, input_sha, ruleset_checksum(engine.rules),
                             {"strategy": strategy}, result)
    result["analysis_id"] = aid
    return result


# ---------------------------------------------------------------------------
# Cross-run consistency (repeated executions of the same experiments)
# ---------------------------------------------------------------------------
def cross_run(conn: sqlite3.Connection) -> dict[str, Any]:
    runs = rows(conn, "SELECT run_id, label, run_number, host FROM runs WHERE kind = 'lab_collection' ORDER BY run_number")
    aids = {r["run_id"]: current_analysis_id(conn, r["run_id"]) for r in runs}
    run_ids = [r["run_id"] for r in runs if aids[r["run_id"]]]
    table: dict[str, dict[str, dict[str, dict]]] = defaultdict(lambda: defaultdict(dict))
    for rid in run_ids:
        for o in rows(conn, """SELECT o.*, x.experiment_id FROM outcomes o JOIN executions x USING (execution_id)
                               WHERE o.analysis_id = ?""", (aids[rid],)):
            table[o["scope"]][o["experiment_id"]][rid] = {"outcome": o["outcome"], "classification": o["classification"],
                                                          "reason": o["reason"]}
    scopes = {}
    for scope in HEADLINE_SCOPES + SENSOR_SCOPES:
        per_exp = table.get(scope, {})
        common = [e for e in catalog.EXPERIMENT_IDS if all(r in per_exp.get(e, {}) for r in run_ids)]
        complete = [e for e in common if all(per_exp[e][r]["outcome"] in ("detected", "not_detected") for r in run_ids)]
        matrix = [[1 if per_exp[e][r]["outcome"] == "detected" else 0 for r in run_ids] for e in complete]
        same = sum(1 for e in complete if len({per_exp[e][r]["outcome"] for r in run_ids}) == 1)
        scopes[scope] = {
            "common_experiments": common, "complete_experiments": complete,
            "outcomes": {e: {r: per_exp[e][r]["outcome"] for r in run_ids} for e in common},
            "reasons": {e: {r: per_exp[e][r]["reason"] for r in run_ids} for e in common
                        if len({per_exp[e][r]["outcome"] for r in run_ids}) > 1},
            "identical_outcome": same, "compared": len(complete), "not_comparable": len(common) - len(complete),
            "agreement": stats.proportion(same, len(complete), "identical outcome across runs") if complete else None,
            "cochrans_q": stats.cochrans_q(matrix) if len(run_ids) >= 2 and matrix else None,
            "excluded_for_missing": [e for e in common if e not in complete],
        }
    counts = {s: {r["run_id"]: r["n"] for r in rows(conn, """
        SELECT run_id, COUNT(*) n FROM events WHERE sensor_id = ? AND duplicate_of IS NULL AND is_harness = 0
          AND provenance = 'observed' GROUP BY run_id""", (s,))} for s in catalog.EVALUATED_SENSORS}
    status = {(r["run_id"], r["sensor_id"]): r["state"] for r in rows(conn, "SELECT run_id, sensor_id, state FROM sensor_status")}
    blocks = [s for s in catalog.EVALUATED_SENSORS if all(status.get((r, s)) == "verified" for r in run_ids)]
    fr = stats.friedman([[counts[s].get(r, 0) for r in run_ids] for s in blocks]) if len(run_ids) >= 3 else None
    env = []
    for r in runs:
        m = expand(one(conn, "SELECT manifest_json FROM environment_manifests WHERE run_id = ?", (r["run_id"],))) or {}
        man = m.get("manifest") or {}
        env.append({"run_id": r["run_id"], "label": r["label"],
                    "sysmon_installed": man.get("sysmon_installed"), "os_build": man.get("os_build"),
                    "defender_signature_version": man.get("defender_signature_version"),
                    "sensor_states": {s: status.get((r["run_id"], s)) for s in catalog.EVALUATED_SENSORS}})
    differing = sorted({k for e in env for k in ("sysmon_installed", "os_build", "defender_signature_version")
                        if len({str(x[k]) for x in env}) > 1})
    result = {
        "runs": runs, "scopes": scopes,
        "event_counts": {s: [counts[s].get(r) if status.get((r, s)) == "verified" else None for r in run_ids]
                         for s in catalog.EVALUATED_SENSORS},
        "event_count_blocks": blocks, "friedman_event_counts": fr,
        "environments": env, "environment_differences": differing,
        "independence_note": ("The runs repeat the same harness on one host within one session. They are repeated "
                              "measures, not independent samples: agreement between them shows the harness is "
                              "deterministic, not that a result generalises."),
    }
    sha = hashlib.sha256(dumps([aids[r] for r in run_ids]).encode()).hexdigest()
    aid, _ = _store_analysis(conn, "cross_run", "lab", sha, None, {"runs": run_ids}, result)
    result["analysis_id"] = aid
    return result


def sensor_comparison(conn: sqlite3.Connection, run_id: str) -> dict[str, Any]:
    """Per-sensor rule outcomes for one run, with a test of whether the sensors differ."""
    aid = current_analysis_id(conn, run_id)
    per = {}
    for s in catalog.EVALUATED_SENSORS:
        outs = rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? AND scope = ?", (aid, f"sensor:{s}"))
        pos = [o for o in outs if o["classification"] in ("TP", "FN")]
        per[s] = {"metrics": metrics_from_outcomes(outs),
                  "states": {k: sum(1 for o in outs if o["outcome"] == k)
                             for k in ("detected", "not_detected", "missing", "unverified", "not_applicable")},
                  "positives_detected": sum(1 for o in pos if o["classification"] == "TP"), "positives_evaluable": len(pos)}
    usable = [s for s in catalog.EVALUATED_SENSORS if per[s]["positives_evaluable"] > 0]
    table = [[per[s]["positives_detected"], per[s]["positives_evaluable"] - per[s]["positives_detected"]] for s in usable]
    return {"run_id": run_id, "analysis_id": aid, "sensors": per, "compared_sensors": usable,
            "chi_squared": stats.chi_squared(table, usable) if len(usable) >= 2 else None,
            "note": ("Sensors observe the same executions, so their outcomes are not independent samples; "
                     "the chi-squared result is descriptive at best.")}
