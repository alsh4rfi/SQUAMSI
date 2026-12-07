"""AMSI Research & Evaluation Platform - web application.

    python -m dashboard.app [--port 5000]
    python -m arp serve

One HTML shell is served for every page route; the interface is an ES-module
client that reads everything from the JSON API in ``dashboard/api.py``.
"""

from __future__ import annotations

import argparse

from flask import Flask, jsonify, render_template, request

from arp import __version__, catalog, db, live, pipeline
from arp.__main__ import bootstrap, primary_run
from arp.paths import Paths, get_paths

from .api import api

PAGES = [
    ("overview", "/", "Overview", "Research"),
    ("live", "/live", "Live Monitoring", "Research"),
    ("experiments", "/experiments", "Experiments", "Research"),
    ("variant-lab", "/variant-lab", "Variant Laboratory", "Research"),
    ("detections", "/detections", "Detection Analysis", "Analysis"),
    ("telemetry", "/telemetry", "Telemetry Explorer", "Analysis"),
    ("correlation", "/correlation", "Event Correlation", "Analysis"),
    ("sensors", "/sensors", "Sensor Management", "Analysis"),
    ("statistics", "/statistics", "Statistical Analysis", "Analysis"),
    ("rules", "/rules", "Detection Rules", "Outputs"),
    ("reports", "/reports", "Reports", "Outputs"),
    ("evidence", "/evidence", "Evidence Repository", "Outputs"),
    ("lab-config", "/lab-config", "Laboratory Configuration", "System"),
    ("settings", "/settings", "System Settings", "System"),
    ("demo", "/demo", "Bypass Comparison", "Outputs"),
]


def create_app(paths: Paths | None = None, auto_bootstrap: bool = True) -> Flask:
    paths = paths or get_paths()
    app = Flask(__name__)
    app.config["ARP_PATHS"] = paths
    app.config["JSON_SORT_KEYS"] = False
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.json.sort_keys = False

    conn = db.connect(paths)
    db.init_db(conn)
    catalog.seed(conn)
    pipeline.recover_stale(conn)
    conn.execute("UPDATE runs SET status = 'interrupted' WHERE kind = 'live_session' AND status = 'running'")
    conn.commit()
    if auto_bootstrap and primary_run(conn) is None and paths.runs.exists():
        bootstrap(conn, paths, say=app.logger.info)
    interval = db.one(conn, "SELECT value_json v FROM settings WHERE key = 'live_poll_interval_s'")
    conn.close()
    app.config["ARP_LIVE"] = live.LiveCollector(paths, float(db.loads(interval["v"], 4)) if interval else 4.0)
    app.register_blueprint(api)

    def shell():
        return render_template("shell.html", pages=PAGES, version=__version__)

    for key, route, _title, _group in PAGES:
        app.add_url_rule(route, endpoint=f"page_{key}", view_func=shell)

    @app.errorhandler(404)
    def not_found(_e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "not found"}), 404
        return render_template("shell.html", pages=PAGES, version=__version__), 404

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return app


def main() -> None:
    ap = argparse.ArgumentParser(description="AMSI Research & Evaluation Platform")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--root", default=None, help="project root (default: this repository)")
    args = ap.parse_args()
    app = create_app(get_paths(args.root))
    print(f"AMSI Research & Evaluation Platform {__version__}  ->  http://127.0.0.1:{args.port}")
    app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
