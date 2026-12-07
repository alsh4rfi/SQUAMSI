"""Command line: ``python -m arp <command>``.

    bootstrap           create the database, ingest every lab run, analyse, run the default profiles
    ingest              ingest any new lab run directories
    analyse [RUN]       score a run (default: all)
    profiles [RUN]      run the default emulation profiles against a lab run (default: latest full run)
    package RUN         build the evidence package for a run
    verify              re-check SHA-256 of every registered evidence file
    verify-package DIR  re-hash an evidence package
    reproduce DIR       re-score an evidence package from its own contents
    convert-rules       convert Sigma rules with pySigma (Splunk, Elastic, KQL)
    report RUN FMT      generate a report (html | pdf | csv | json)
    serve [--port N]    start the web application
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import analysis, catalog, db, evidence, ingest, pipeline, reports, rules_export, variants
from .paths import get_paths


def primary_run(conn) -> str | None:
    """The lab run with the most executions (ties: latest)."""
    r = db.one(conn, """SELECT r.run_id FROM runs r JOIN executions x USING (run_id) WHERE r.kind = 'lab_collection'
                        GROUP BY r.run_id ORDER BY COUNT(*) DESC, r.started_utc DESC LIMIT 1""")
    return r["run_id"] if r else None


def bootstrap(conn, paths, say=print) -> dict:
    db.init_db(conn)
    catalog.seed(conn)
    for r in ingest.ingest_all(conn, paths):
        say(f"ingest  {r['run_id']}: {r['status']}" + (f" ({r['error']})" if r.get("error") else ""))
    engine = analysis.get_engine(conn, paths)
    lab = [r["run_id"] for r in db.rows(conn, "SELECT run_id FROM runs WHERE kind = 'lab_collection' ORDER BY run_number")]
    for rid in lab:
        a = analysis.analyse_run(conn, rid, engine, paths)
        pipeline.store_correlations(conn, rid)
        analysis.ablation(conn, rid, engine, paths)
        say(f"analyse {rid}: {a['analysis_id']} ({a['detections']} detections)")
    ref = primary_run(conn)
    emulated = []
    if ref:
        for r in variants.run_default_profiles(conn, ref, engine, paths):
            pipeline.store_correlations(conn, r["run_id"])
            emulated.append(r["run_id"])
            say(f"profile {r['profile_id']}: {r['run_id']} -> hypothesis {r['hypothesis']['verdict']}")
    analysis.cross_run(conn)
    for rid in lab + emulated:
        p = evidence.build_package(conn, rid, paths)
        say(f"package {rid}: {p['zip']}")
    try:
        c = rules_export.convert_all(paths)
        say("convert " + ", ".join(f"{k}: {v['converted']} ok / {v['failed']} failed" for k, v in c["summary"].items()))
    except Exception as exc:  # noqa: BLE001 - conversion tooling is optional
        say(f"convert skipped: {exc}")
    return {"lab_runs": lab, "reference": ref, "emulated": emulated}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m arp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--root", default=None)
    ns = ap.parse_args(argv)
    paths = get_paths(ns.root)
    conn = db.connect(paths)
    db.init_db(conn)
    catalog.seed(conn)
    cmd, a = ns.command, ns.args
    if cmd == "bootstrap":
        bootstrap(conn, paths)
    elif cmd == "ingest":
        print(json.dumps(ingest.ingest_all(conn, paths), indent=2))
    elif cmd == "analyse":
        eng = analysis.get_engine(conn, paths)
        for rid in (a or [r["run_id"] for r in db.rows(conn, "SELECT run_id FROM runs WHERE kind != 'live_session'")]):
            r = analysis.analyse_run(conn, rid, eng, paths)
            print(rid, r["analysis_id"], "new" if r["created"] else "unchanged")
    elif cmd == "profiles":
        ref = a[0] if a else primary_run(conn)
        for r in variants.run_default_profiles(conn, ref, None, paths, print):
            print(r["profile_id"], r["run_id"], r["hypothesis"]["verdict"])
    elif cmd == "package":
        print(json.dumps(evidence.build_package(conn, a[0], paths), indent=2))
    elif cmd == "verify":
        r = ingest.verify_checksums(conn, paths)
        print(json.dumps(r, indent=2))
        return 0 if not r["failed"] else 1
    elif cmd == "verify-package":
        r = evidence.verify(Path(a[0]))
        print(json.dumps(r, indent=2))
        return 0 if r["ok"] else 1
    elif cmd == "reproduce":
        r = evidence.reproduce(Path(a[0]))
        print(json.dumps(r, indent=2))
        return 0 if r["reproduced"] else 1
    elif cmd == "convert-rules":
        print(json.dumps(rules_export.convert_all(paths)["summary"], indent=2))
    elif cmd == "report":
        print(json.dumps(reports.generate(conn, a[1], run_id=a[0], paths=paths), indent=2))
    elif cmd == "serve":
        from dashboard.app import create_app
        create_app(paths).run(host="127.0.0.1", port=ns.port, debug=False, threaded=True)
    else:
        ap.error(f"unknown command {cmd!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
