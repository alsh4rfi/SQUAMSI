"""Evidence packages: everything needed to re-check one run's analysis.

A package is a directory (and a zip of it) holding the configuration, the
environment manifest, sensor state, raw telemetry, normalised events, the rule
files used, detections, outcomes, statistics, logs and a SHA-256 manifest.

``verify`` re-hashes a package. ``reproduce`` re-scores the packaged events
with the packaged rules and compares the result with the packaged outcomes, so
a past analysis can be re-derived from its own inputs without the database.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import shutil
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

from . import ANALYSIS_VERSION, __version__, analysis
from .db import expand, loads, one, rows, utcnow, write
from .detection import DetectionEngine, load_rules
from .ingest import sha256_file
from .paths import Paths, get_paths


def _write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True, default=str), encoding="utf-8", newline="\n")


def _write_csv(path: Path, header: list[str], data: list[list[Any]]) -> None:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(data)
    path.write_text(buf.getvalue(), encoding="utf-8", newline="")


def package_dir(paths: Paths, run_id: str, analysis_id: str) -> Path:
    return paths.evidence / run_id / analysis_id


def build_package(conn: sqlite3.Connection, run_id: str, paths: Paths | None = None,
                  job_log: str = "") -> dict[str, Any]:
    paths = paths or get_paths()
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    if not run:
        raise KeyError(run_id)
    aid = analysis.current_analysis_id(conn, run_id)
    if not aid:
        raise ValueError(f"{run_id} has not been analysed")
    out = package_dir(paths, run_id, aid)
    zip_path = out.with_suffix(".zip")
    if (out / "manifest.json").exists() and zip_path.exists():
        return {"run_id": run_id, "analysis_id": aid, "path": paths.rel(out), "zip": paths.rel(zip_path), "created": False}
    if out.exists():
        shutil.rmtree(out)
    (out / "raw").mkdir(parents=True)
    (out / "rules").mkdir()

    an = expand(one(conn, "SELECT * FROM analyses WHERE analysis_id = ?", (aid,)))
    execs = analysis.load_executions(conn, run_id)
    exps = {e["experiment_id"]: expand(e) for e in rows(conn, "SELECT * FROM experiments")}
    profile = expand(one(conn, "SELECT * FROM profiles WHERE profile_id = ?", (run["profile_id"],))) if run["profile_id"] else None

    _write_json(out / "experiment_configuration.json", {
        "run": {k: run[k] for k in ("run_id", "kind", "label", "run_number", "profile_id", "parent_run_id", "harness",
                                    "data_provenance", "dataset_sha256", "params", "notes")},
        "profile": profile,
        "experiments": [exps[x["experiment_id"]] for x in execs],
        "unit_of_analysis": "execution (experiment x run x profile)",
        "ground_truth_source": "harness safety label recorded at execution time (benign -> negative, simulation -> positive)",
    })
    env_run = run_id if run["kind"] == "lab_collection" else run["parent_run_id"]
    man = expand(one(conn, "SELECT * FROM environment_manifests WHERE run_id = ?", (env_run,)))
    _write_json(out / "environment_manifest.json", {
        "collected_for_run": env_run,
        "note": "" if run["kind"] == "lab_collection" else "Emulated run: this is the manifest of the lab run whose telemetry was replayed. Nothing was executed for the emulation.",
        "manifest": (man or {}).get("manifest"), "sha256": (man or {}).get("sha256")})
    _write_json(out / "sensor_configuration.json", rows(conn, """
        SELECT s.sensor_id, s.name, s.channel, s.event_ids, st.provider_registered, st.channel_enabled,
               st.logging_configured, st.collection_attempted, st.events_collected, st.last_event_utc, st.state, st.evidence, st.errors
        FROM sensors s LEFT JOIN sensor_status st ON st.sensor_id = s.sensor_id AND st.run_id = ? ORDER BY s.sort_order""", (run_id,)))
    _write_csv(out / "execution_timestamps.csv",
               ["execution_id", "experiment_id", "ground_truth", "started_utc", "finished_utc", "window_end_utc", "duration_ms", "status", "output"],
               [[x["execution_id"], x["experiment_id"], x["ground_truth"], x["started_utc"], x["finished_utc"],
                 x["window_end_utc"], x["duration_ms"], x["exec_status"], x["output_raw"]] for x in execs])

    for f in rows(conn, "SELECT rel_path, kind, provenance FROM evidence_files WHERE run_id = ? ORDER BY rel_path", (run_id,)):
        src = paths.root / f["rel_path"]
        if src.exists() and f["kind"] != "legacy_analysis_output":
            shutil.copy2(src, out / "raw" / src.name)
    if run["kind"] != "lab_collection":
        (out / "raw" / "SOURCE.txt").write_text(
            f"Derived from lab run {run['parent_run_id']} (dataset sha256 {one(conn, 'SELECT dataset_sha256 d FROM runs WHERE run_id = ?', (run['parent_run_id'],))['d']}).\n"
            "The original raw telemetry is in that run's evidence package.\n", encoding="utf-8")

    with open(out / "normalized_events.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for e in rows(conn, "SELECT * FROM events WHERE run_id = ? ORDER BY ts_utc, event_pk", (run_id,)):
            e["fields"] = loads(e.pop("fields_json"), {})
            e.pop("event_pk", None)
            fh.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
    _write_json(out / "observations.json", analysis.load_observations(conn, run_id))

    for r in rows(conn, "SELECT rule_id, version, path FROM detection_rules"):
        if an["params"]["rules"].get(r["rule_id"]) == r["version"] and r["path"] and (paths.sigma / r["path"]).exists():
            shutil.copy2(paths.sigma / r["path"], out / "rules" / r["path"])

    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ? ORDER BY detection_id", (aid,))]
    _write_json(out / "detections.json", dets)
    outs = rows(conn, """SELECT o.execution_id, x.experiment_id, o.scope, o.outcome, o.classification, o.detection_count,
                                o.first_detection_utc, o.latency_ms, o.reason
                         FROM outcomes o JOIN executions x USING (execution_id) WHERE o.analysis_id = ?
                         ORDER BY x.experiment_id, o.scope""", (aid,))
    _write_csv(out / "outcomes.csv", list(outs[0].keys()) if outs else [], [list(o.values()) for o in outs])

    extra = {}
    for kind in ("ablation", "hypothesis"):
        r = one(conn, "SELECT analysis_id, results_json FROM analyses WHERE kind = ? AND scope = ? AND is_current = 1", (kind, run_id))
        if r:
            extra[kind] = {"analysis_id": r["analysis_id"], "results": loads(r["results_json"])}
    _write_json(out / "statistics.json", {
        "analysis": {k: an[k] for k in ("analysis_id", "kind", "scope", "created_utc", "analysis_version",
                                        "ruleset_sha256", "input_sha256", "params", "supersedes", "change_note")},
        "metrics_by_scope": analysis.run_metrics(conn, run_id), **extra,
        "notes": ["Rates are reported with exact (Clopper-Pearson) 95 % intervals.",
                  "Outcomes classified 'excluded' or 'synthetic_only' are not in any denominator.",
                  "Rules were written with this dataset in view; metrics are in-sample."]})
    (out / "execution_log.txt").write_text(
        f"run {run_id} ({run['kind']})\ningested {run['ingested_utc']}\nanalysis {aid} created {an['created_utc']}\n\n"
        "Data-quality notes recorded at ingestion:\n" + "\n".join(f"  - {n}" for n in (run["notes"] or [])) +
        ("\n\nPipeline job log:\n" + job_log if job_log else "") + "\n", encoding="utf-8")
    (out / "README.txt").write_text(
        f"Evidence package for {run_id}, analysis {aid}\n"
        f"Platform {__version__}, analysis code {ANALYSIS_VERSION}\n\n"
        f"Data provenance: {run['data_provenance']}\n"
        + ("This run is a behavioural emulation derived from recorded telemetry. It is not a lab measurement\n"
           "and not a bypass. Nothing was executed on any host to produce it.\n" if run["kind"] != "lab_collection" else
           "This run was collected on the lab VM by the PowerShell harness.\n") +
        "\nVerify integrity:   python -m arp verify-package <this directory>\n"
        "Reproduce scoring:  python -m arp reproduce <this directory>\n"
        "  (re-scores normalized_events.jsonl with rules/ and compares against outcomes.csv)\n", encoding="utf-8")

    files = sorted(p for p in out.rglob("*") if p.is_file())
    entries = [{"path": p.relative_to(out).as_posix(), "sha256": sha256_file(p), "size": p.stat().st_size} for p in files]
    (out / "checksums.sha256").write_text("".join(f"{e['sha256']}  {e['path']}\n" for e in entries), encoding="utf-8", newline="\n")
    _write_json(out / "manifest.json", {
        "run_id": run_id, "analysis_id": aid, "generated_utc": utcnow(), "platform_version": __version__,
        "analysis_version": ANALYSIS_VERSION, "data_provenance": run["data_provenance"],
        "dataset_sha256": run["dataset_sha256"], "ruleset_sha256": an["ruleset_sha256"],
        "files": entries, "package_sha256": hashlib.sha256("".join(e["sha256"] for e in entries).encode()).hexdigest()})

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(q for q in out.rglob("*") if q.is_file()):
            z.write(p, p.relative_to(out).as_posix())
    now = utcnow()
    with write(conn):
        for p, kind in ((zip_path, "evidence_package_zip"), (out / "manifest.json", "evidence_manifest")):
            conn.execute("INSERT OR IGNORE INTO evidence_files (run_id, rel_path, kind, sha256, size, provenance, registered_utc) VALUES (?,?,?,?,?,?,?)",
                         (run_id, paths.rel(p), kind, sha256_file(p), p.stat().st_size, "derived", now))
    return {"run_id": run_id, "analysis_id": aid, "path": paths.rel(out), "zip": paths.rel(zip_path),
            "files": len(entries) + 2, "created": True}


def verify(package: Path) -> dict[str, Any]:
    """Re-hash every file listed in a package's checksums."""
    listing = package / "checksums.sha256"
    if not listing.exists():
        return {"ok": False, "error": "checksums.sha256 not found", "checked": 0, "failed": []}
    failed, checked = [], 0
    for line in listing.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        p = package / rel
        checked += 1
        if not p.exists():
            failed.append({"path": rel, "problem": "missing"})
        elif sha256_file(p) != digest:
            failed.append({"path": rel, "problem": "checksum mismatch"})
    return {"ok": not failed, "checked": checked, "failed": failed}


def reproduce(package: Path) -> dict[str, Any]:
    """Re-score a package from its own events and rules; compare with its stored outcomes."""
    check = verify(package)
    cfg = json.loads((package / "experiment_configuration.json").read_text(encoding="utf-8"))
    stats_doc = json.loads((package / "statistics.json").read_text(encoding="utf-8"))
    params = stats_doc["analysis"]["params"]
    events = []
    for line in (package / "normalized_events.jsonl").read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if not e.get("duplicate_of") and not e.get("is_harness"):
            events.append(e)
    observations = json.loads((package / "observations.json").read_text(encoding="utf-8"))
    gt = {e["experiment_id"]: e for e in cfg["experiments"]}
    executions = []
    with open(package / "execution_timestamps.csv", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            ex = gt[r["experiment_id"]]
            executions.append({"execution_id": r["execution_id"], "run_id": cfg["run"]["run_id"],
                               "experiment_id": r["experiment_id"], "ground_truth": r["ground_truth"],
                               "started_utc": r["started_utc"] or None,
                               "variables_json": json.dumps(ex.get("variables") or {})})
    engine = DetectionEngine(load_rules(package / "rules"))
    _, outcomes = analysis.score(events, executions, observations, engine, params.get("strategy", "standard"),
                                 set(params.get("withheld") or []))
    now = {(o["execution_id"], o["scope"]): (o["outcome"], o["classification"]) for o in outcomes}
    stored = {}
    with open(package / "outcomes.csv", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            stored[(r["execution_id"], r["scope"])] = (r["outcome"], r["classification"])
    diffs = [{"execution_id": k[0], "scope": k[1], "stored": stored.get(k), "recomputed": now.get(k)}
             for k in sorted(set(stored) | set(now)) if stored.get(k) != now.get(k)]
    return {"package": str(package), "integrity": check, "analysis_id": stats_doc["analysis"]["analysis_id"],
            "packaged_analysis_version": stats_doc["analysis"]["analysis_version"], "current_analysis_version": ANALYSIS_VERSION,
            "outcomes_compared": len(stored), "differences": diffs, "reproduced": check["ok"] and not diffs}
