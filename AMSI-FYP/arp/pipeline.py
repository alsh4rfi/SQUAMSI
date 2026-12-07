"""Background jobs with ten recorded stages.

Two execution modes exist and the interface names which one ran:

``replay``   Re-processes telemetry that a lab run already recorded, optionally
             through a variant profile. Runs anywhere. Executes nothing on any host.
``lab``      Collection on the lab VM by ``scripts/lab/lab_run_v2.ps1``. Not
             started from here: the platform ingests the directory the harness
             produces. A job never pretends to have collected telemetry.

Stages (all recorded with status, timing and messages):
 1 preflight  2 environment  3 preparation  4 execution  5 telemetry collection
 6 normalisation  7 correlation  8 detection analysis  9 statistics  10 evidence
"""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
import traceback
import uuid
from typing import Any, Callable

from . import analysis, catalog, correlation, evidence, ingest, variants
from .db import connect, dumps, expand, loads, one, rows, utcnow, write
from .parsing import normalise
from .paths import Paths, get_paths

STAGES = [
    ("preflight", "Preflight checks"),
    ("environment", "Environment verification"),
    ("preparation", "Experiment preparation"),
    ("execution", "Execution"),
    ("collection", "Telemetry collection"),
    ("normalisation", "Event normalisation"),
    ("correlation", "Correlation"),
    ("detection", "Detection analysis"),
    ("statistics", "Statistical processing"),
    ("evidence", "Evidence generation"),
]
_threads: dict[str, threading.Thread] = {}


class StageFailure(RuntimeError):
    pass


class Job:
    def __init__(self, conn: sqlite3.Connection, job_id: str):
        self.conn, self.job_id = conn, job_id
        self.stages = [{"key": k, "name": n, "status": "pending", "started_utc": None, "finished_utc": None,
                        "duration_ms": None, "detail": ""} for k, n in STAGES]
        self.lines: list[str] = []

    def log(self, msg: str) -> None:
        self.lines.append(f"{utcnow()}  {msg}")
        self._save()

    def _save(self, status: str | None = None, result: dict[str, Any] | None = None) -> None:
        with write(self.conn):
            self.conn.execute("UPDATE jobs SET stages_json = ?, log = ? WHERE job_id = ?",
                              (dumps(self.stages), "\n".join(self.lines), self.job_id))
            if status:
                self.conn.execute("UPDATE jobs SET status = ?, finished_utc = ?, result_json = ? WHERE job_id = ?",
                                  (status, utcnow() if status in ("completed", "failed") else None, dumps(result or {}), self.job_id))

    def stage(self, key: str, fn: Callable[[], str]) -> None:
        st = next(s for s in self.stages if s["key"] == key)
        st["status"], st["started_utc"] = "running", utcnow()
        self.log(f"[{st['name']}] started")
        t0 = time.perf_counter()
        try:
            st["detail"] = fn() or ""
            st["status"] = "completed"
        except Exception as exc:  # noqa: BLE001 - recorded, then re-raised to stop the job
            st["status"], st["detail"] = "failed", f"{type(exc).__name__}: {exc}"
            raise StageFailure(st["detail"]) from exc
        finally:
            st["finished_utc"] = utcnow()
            st["duration_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            self.log(f"[{st['name']}] {st['status']}: {st['detail']}")

    def skip_rest(self) -> None:
        for s in self.stages:
            if s["status"] == "pending":
                s["status"] = "skipped"


def store_correlations(conn: sqlite3.Connection, run_id: str) -> dict[str, int]:
    """Compute and persist correlation artefacts for a run (replaces that run's rows)."""
    events = analysis.load_events(conn, run_id)
    tree = correlation.build_process_tree(events)
    xs = correlation.cross_sensor_matches(events)
    params = (expand(one(conn, "SELECT params_json FROM runs WHERE run_id = ?", (run_id,))) or {}).get("params") or {}
    strategy = (params.get("variables") or {}).get("correlation_strategy", "standard")
    sessions = correlation.host_sessions(events, 30.0, strategy)
    obs = analysis.load_observations(conn, run_id)
    out_rows = [(f"{run_id}:tree", run_id, "process_tree", "run",
                 dumps(sorted({u for n in tree["nodes"].values() for u in n["event_uids"]})),
                 dumps(sorted({s for n in tree["nodes"].values() for s in n["sensors"]})), dumps(tree))]
    for i, m in enumerate(xs["matched"]):
        out_rows.append((f"{run_id}:xs:{i}", run_id, "cross_sensor_match", f"pid {m['pid']} {m['image']}",
                         dumps([m["sec_4688"], m["sysmon"]]), dumps(["sec_4688", "sysmon"]), dumps(m)))
    out_rows.append((f"{run_id}:xs:summary", run_id, "cross_sensor_summary", "sec_4688 vs sysmon",
                     dumps(xs["only_sec_4688"] + xs["only_sysmon"]), dumps(["sec_4688", "sysmon"]),
                     dumps({k: v for k, v in xs.items() if k != "matched"} | {"matched_count": len(xs["matched"])})))
    for i, r in enumerate(tree["pid_reuse"]):
        out_rows.append((f"{run_id}:reuse:{i}", run_id, "pid_reuse", f"pid {r['pid']}", dumps(r["event_uids"]), dumps([]), dumps(r)))
    for i, s in enumerate(sessions):
        out_rows.append((f"{run_id}:sess:{i}", run_id, "host_session", f"{(s['execution_id'] or '-').split(':')[-1]} / pid {s['host_pid']}",
                         dumps(s["content_uids"] + s["process_uids"]), dumps(s["sensors"]),
                         dumps({k: s[k] for k in ("execution_id", "host_pid", "strategy", "window_s", "content_uids",
                                                  "process_uids", "out_of_window_uids")} |
                               {"sequence": [correlation.token(e) for e in s["events"]]})))
    gaps = 0
    for x in analysis.load_executions(conn, run_id):
        g = correlation.telemetry_gaps(catalog.BY_ID[x["experiment_id"]]["expected"],
                                       {s: o["state"] for s, o in obs.get(x["execution_id"], {}).items()})
        if g:
            gaps += len(g)
            out_rows.append((f"{run_id}:gap:{x['experiment_id']}", run_id, "telemetry_gap", x["experiment_id"],
                             dumps([]), dumps(sorted({i["sensor"] for i in g})), dumps({"execution_id": x["execution_id"], "gaps": g})))
    with write(conn):
        conn.execute("DELETE FROM correlations WHERE run_id = ?", (run_id,))
        conn.executemany("INSERT INTO correlations VALUES (?,?,?,?,?,?,?)", out_rows)
    return {"process_instances": tree["instance_count"], "cross_sensor_matches": len(xs["matched"]),
            "pid_reuse": len(tree["pid_reuse"]), "host_sessions": len(sessions), "telemetry_gaps": gaps}


def _run(job_id: str, kind: str, params: dict[str, Any], paths: Paths) -> None:
    conn = connect(paths)
    job = Job(conn, job_id)
    result: dict[str, Any] = {}
    try:
        with write(conn):
            conn.execute("UPDATE jobs SET status = 'running' WHERE job_id = ?", (job_id,))
        ref_id = params["run_id"]
        profile_id = params.get("profile_id") or "BASELINE"
        state: dict[str, Any] = {"target": ref_id}
        ref = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (ref_id,)))

        def preflight() -> str:
            if not ref or ref["kind"] != "lab_collection":
                raise ValueError(f"{ref_id} is not an ingested lab run")
            if not (paths.root / ref["source_dir"]).exists():
                raise FileNotFoundError(f"source directory {ref['source_dir']} is missing")
            state["engine"] = analysis.get_engine(conn, paths)
            if profile_id != "BASELINE":
                variants.validate_variables({**catalog.PROFILE_BY_ID[profile_id]["variables"], **(params.get("variables") or {})})
            return (f"mode: replay of recorded telemetry (nothing is executed on any host); reference {ref['label']}; "
                    f"profile {profile_id}; {len(state['engine'].rules)} rule(s) loaded")

        def environment() -> str:
            res = ingest.verify_checksums(conn, paths, ref_id, dataset_only=True)
            if res["failed"]:
                raise ValueError(f"{len(res['failed'])} raw file(s) fail checksum verification: {res['failed'][0]}")
            if ingest.dataset_checksum(paths.root / ref["source_dir"]) != ref["dataset_sha256"]:
                raise ValueError("dataset checksum differs from the value recorded at ingestion")
            man = one(conn, "SELECT sha256 FROM environment_manifests WHERE run_id = ?", (ref_id,))
            return f"{res['verified']} file checksum(s) verified; environment manifest {'present' if man else 'ABSENT'}"

        def preparation() -> str:
            execs = analysis.load_executions(conn, ref_id)
            only = params.get("experiment_id")
            if only and not any(x["experiment_id"] == only for x in execs):
                raise ValueError(f"{only} was not executed in {ref_id}")
            cfg = dumps({"run_id": ref_id, "profile_id": profile_id, "variables": params.get("variables") or {},
                         "rules": {r.ref: r.version for r in state["engine"].rules}})
            cid = "CFG-" + hashlib.sha256(cfg.encode()).hexdigest()[:12]
            with write(conn):
                conn.execute("INSERT OR IGNORE INTO config_versions VALUES (?,?,?,?,?)",
                             (cid, utcnow(), f"job configuration ({kind})", hashlib.sha256(cfg.encode()).hexdigest(), cfg))
            state["config_id"] = cid
            return f"{len(execs)} execution(s) in scope; configuration snapshot {cid}" + (f"; focus {only}" if only else "")

        def execution() -> str:
            if profile_id == "BASELINE":
                return ("no new execution: the lab harness already ran these experiments on "
                        f"{ref['started_utc']}; this job re-processes what it recorded")
            r = variants.run_profile(conn, profile_id, ref_id, params.get("variables"), state["engine"], paths, job.log)
            state["target"], state["profile_result"] = r["run_id"], r
            return f"emulated run {r['run_id']} ({'created' if r['created'] else 'already existed; reused'})"

        def collection() -> str:
            n = one(conn, "SELECT COUNT(*) n, SUM(provenance='synthetic') s, SUM(provenance='derived') d FROM events WHERE run_id = ? AND duplicate_of IS NULL", (state["target"],))
            states = rows(conn, "SELECT sensor_id, state FROM sensor_status WHERE run_id = ?", (state["target"],))
            return (f"{n['n']} stored event(s) ({n['d'] or 0} derived, {n['s'] or 0} synthetic); sensor states: " +
                    ", ".join(f"{s['sensor_id']}={s['state']}" for s in states))

        def normalisation() -> str:
            if state["target"] != ref_id:
                return "derived events are stored in normalised form; nothing to re-normalise"
            checked = diff = 0
            for e in rows(conn, "SELECT event_uid, raw_file, raw_index, channel, fields_json FROM events WHERE run_id = ? AND provenance = 'observed' AND duplicate_of IS NULL", (ref_id,)):
                raw = ingest.raw_record(paths, e["raw_file"], e["raw_index"])
                if raw is None:
                    raise ValueError(f"raw record for {e['event_uid']} not found")
                fresh = normalise(raw, e["channel"])["fields"]
                stored = {k: v for k, v in loads(e["fields_json"], {}).items() if not k.startswith("_")}
                checked += 1
                diff += fresh != stored
            if diff:
                raise ValueError(f"{diff} of {checked} event(s) normalise differently from the stored form")
            return f"{checked} event(s) re-normalised from raw files; all match the stored form"

        def correlate() -> str:
            c = store_correlations(conn, state["target"])
            return ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in c.items())

        def detect() -> str:
            r = analysis.analyse_run(conn, state["target"], state["engine"], paths)
            state["analysis"] = r
            m = r["metrics"]["combined"]
            return (f"analysis {r['analysis_id']} ({'new' if r['created'] else 'identical to stored; reused'}); "
                    f"{r['detections']} detection(s); combined TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} excluded={m['excluded_total']}")

        def statistics() -> str:
            ab = analysis.ablation(conn, state["target"], state["engine"], paths)
            cr = analysis.cross_run(conn)
            return f"ablation over {len(ab['sensors'])} sensor(s); cross-run consistency across {len(cr['runs'])} lab run(s)"

        def package() -> str:
            p = evidence.build_package(conn, state["target"], paths, "\n".join(job.lines))
            state["package"] = p
            return f"{p['zip']} ({'created' if p['created'] else 'already current'})"

        for key, fn in zip([s[0] for s in STAGES], [preflight, environment, preparation, execution, collection,
                                                    normalisation, correlate, detect, statistics, package]):
            job.stage(key, fn)
        result = {"run_id": state["target"], "reference_run_id": ref_id, "profile_id": profile_id,
                  "experiment_id": params.get("experiment_id"), "analysis_id": state["analysis"]["analysis_id"],
                  "package": state["package"]["zip"], "config_id": state.get("config_id"),
                  "hypothesis": (state.get("profile_result") or {}).get("hypothesis", {}).get("verdict")}
        job.log("job completed")
        job._save("completed", result)
    except StageFailure as exc:
        job.skip_rest()
        job.log(f"job failed: {exc}")
        job._save("failed", {"error": str(exc)})
    except Exception as exc:  # noqa: BLE001 - last-resort record so the job never hangs as 'running'
        job.skip_rest()
        job.log("unexpected error:\n" + traceback.format_exc())
        job._save("failed", {"error": f"{type(exc).__name__}: {exc}"})
    finally:
        conn.close()


def submit(conn: sqlite3.Connection, kind: str, params: dict[str, Any], paths: Paths | None = None,
           background: bool = True) -> str:
    paths = paths or get_paths()
    job_id = "JOB-" + uuid.uuid4().hex[:10]
    profile = params.get("profile_id") or "BASELINE"
    title = f"{'Re-analyse' if profile == 'BASELINE' else 'Run ' + profile + ' on'} {params.get('run_id')}"
    if params.get("experiment_id"):
        title += f" (focus {params['experiment_id']})"
    with write(conn):
        conn.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (job_id, kind, title, "queued", utcnow(), None, dumps(params),
                      dumps([{"key": k, "name": n, "status": "pending"} for k, n in STAGES]), "", "{}"))
    if background:
        t = threading.Thread(target=_run, args=(job_id, kind, params, paths), name=job_id, daemon=True)
        _threads[job_id] = t
        t.start()
    else:
        _run(job_id, kind, params, paths)
    return job_id


def get_job(conn: sqlite3.Connection, job_id: str) -> dict[str, Any] | None:
    return expand(one(conn, "SELECT * FROM jobs WHERE job_id = ?", (job_id,)))


def recover_stale(conn: sqlite3.Connection) -> int:
    """Jobs left 'running' by a previous process can never finish; mark them so."""
    with write(conn):
        cur = conn.execute("""UPDATE jobs SET status = 'failed', finished_utc = ?,
                              result_json = '{"error": "interrupted: the application stopped while this job was running"}'
                              WHERE status IN ('running', 'queued')""", (utcnow(),))
    return cur.rowcount
