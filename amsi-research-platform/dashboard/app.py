"""AMSI Research Platform — Professional Dark-Themed Flask Dashboard.

Provides experiment review, sensor comparison, detection-rule status,
telemetry exploration, event correlation, statistical analysis,
evidence management, and laboratory configuration.

Usage:
    python -m dashboard.app [--port 5000] [--data-dir data] [--results-dir results]
"""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from flask import Flask, render_template, request, send_file, abort, jsonify, redirect, url_for

app = Flask(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"
DB_PATH = DATA_DIR / "metadata.sqlite"


# ------------------------------------------------------------------
# Database helpers
# ------------------------------------------------------------------

def _get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS experiments (
            run_id TEXT PRIMARY KEY,
            started_utc TEXT,
            finished_utc TEXT,
            status TEXT DEFAULT 'pending',
            test_count INTEGER DEFAULT 0,
            events_collected INTEGER DEFAULT 0,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS test_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT,
            test_case_id TEXT,
            ground_truth TEXT,
            detected INTEGER,
            sensor TEXT,
            collection_status TEXT DEFAULT 'ok',
            timestamp_utc TEXT,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS detection_rules (
            rule_id TEXT PRIMARY KEY,
            title TEXT,
            tp INTEGER DEFAULT 0,
            fp INTEGER DEFAULT 0,
            fn INTEGER DEFAULT 0,
            validated INTEGER DEFAULT 0,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS sensors (
            name TEXT PRIMARY KEY,
            available INTEGER DEFAULT 0,
            notes TEXT DEFAULT ''
        );
    """)
    conn.commit()


def _auto_import(conn: sqlite3.Connection) -> None:
    """Auto-import real run data if the database has no experiments loaded."""
    count = conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0]
    if count == 0:
        loader = PROJECT_ROOT / "scripts" / "load_dashboard_data.py"
        if loader.exists():
            try:
                subprocess.run(
                    [sys.executable, "-I", str(loader),
                     "--data-dir", str(DATA_DIR),
                     "--results-dir", str(RESULTS_DIR),
                     "--clean"],
                    capture_output=True, text=True, timeout=30
                )
            except (subprocess.TimeoutExpired, OSError):
                pass

    rule_count = conn.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0]
    if rule_count == 0:
        _load_sigma_rules(conn)


def _load_sigma_rules(conn: sqlite3.Connection) -> None:
    """Load Sigma detection rules from YAML files into the database."""
    sigma_dir = PROJECT_ROOT / "detection-rules" / "sigma"
    if not sigma_dir.exists():
        return
    for rule_file in sorted(sigma_dir.glob("*.yml")) + sorted(sigma_dir.glob("*.yaml")):
        rule_id = rule_file.stem.upper()
        title = rule_file.stem.replace("_", " ").replace("-", " ").title()
        conn.execute(
            "INSERT OR IGNORE INTO detection_rules VALUES (?, ?, 0, 0, 0, 0, ?)",
            (rule_id, title, f"From {rule_file.name}"),
        )
    runs_dir = RESULTS_DIR / "amsi-research-output"
    if runs_dir.exists():
        for run_dir in sorted(runs_dir.iterdir(), reverse=True):
            sigma_report = run_dir / "sigma_validation_report.json"
            if sigma_report.exists():
                try:
                    report = json.loads(sigma_report.read_text(encoding="utf-8-sig"))
                    entries = report if isinstance(report, list) else report.get("results", report.get("rules", []))
                    for entry in entries:
                        rid = entry.get("rule_id", entry.get("id", ""))
                        title = entry.get("title", entry.get("name", rid))
                        tp = int(entry.get("true_positives", entry.get("tp", 0)))
                        fp = int(entry.get("false_positives", entry.get("fp", 0)))
                        fn = int(entry.get("false_negatives", entry.get("fn", 0)))
                        validated = 1 if tp > 0 or entry.get("validated", False) else 0
                        conn.execute(
                            "INSERT OR REPLACE INTO detection_rules VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (rid, title, tp, fp, fn, validated, f"From {run_dir.name}"),
                        )
                except (json.JSONDecodeError, OSError):
                    pass
                break
    conn.commit()


# ------------------------------------------------------------------
# File-loading helpers
# ------------------------------------------------------------------

def _load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return records


def _load_json(path: Path) -> Any:
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


# ------------------------------------------------------------------
# Query helpers
# ------------------------------------------------------------------

def _query_experiments(
    conn: sqlite3.Connection,
    run_id: Optional[str] = None,
    status: Optional[str] = None,
) -> list[dict]:
    sql = "SELECT * FROM experiments WHERE 1=1"
    params: list[Any] = []
    if run_id:
        sql += " AND run_id = ?"
        params.append(run_id)
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY started_utc DESC"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _query_test_results(
    conn: sqlite3.Connection,
    run_id: Optional[str] = None,
    sensor: Optional[str] = None,
    outcome: Optional[str] = None,
) -> list[dict]:
    sql = "SELECT * FROM test_results WHERE 1=1"
    params: list[Any] = []
    if run_id:
        sql += " AND run_id = ?"
        params.append(run_id)
    if sensor:
        sql += " AND sensor = ?"
        params.append(sensor)
    if outcome == "detected":
        sql += " AND detected = 1"
    elif outcome == "missed":
        sql += " AND detected = 0"
    sql += " ORDER BY timestamp_utc DESC"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _wilson_ci(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    if trials == 0:
        return (0.0, 0.0)
    p_hat = successes / trials
    denom = 1 + z**2 / trials
    centre = p_hat + z**2 / (2 * trials)
    margin = z * math.sqrt((p_hat * (1 - p_hat) + z**2 / (4 * trials)) / trials)
    lo = max(0.0, (centre - margin) / denom)
    hi = min(1.0, (centre + margin) / denom)
    return (round(lo, 4), round(hi, 4))


def _data_source(conn: sqlite3.Connection) -> str:
    """Determine whether the DB holds real imported data or synthetic demo data."""
    rows = conn.execute("SELECT run_id FROM experiments ORDER BY run_id").fetchall()
    if not rows:
        return "NO DATA LOADED"
    run_ids = [r["run_id"] for r in rows]
    # Real runs start with "run_" followed by a timestamp
    real_runs = [rid for rid in run_ids if rid.startswith("run_")]
    if real_runs:
        count = len(real_runs)
        return f"REAL DATA (Runs 1-{count})"
    return "SYNTHETIC DEMO DATA"


def _overview_stats(conn: sqlite3.Connection) -> dict:
    """Compute overview statistics used by the index page and /api/stats."""
    total_tests = conn.execute("SELECT COUNT(*) FROM test_results").fetchone()[0]
    total_events = conn.execute("SELECT SUM(events_collected) FROM experiments").fetchone()[0] or 0
    total_runs = conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0]
    total_rules = conn.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0]

    tp = conn.execute("SELECT COUNT(*) FROM test_results WHERE ground_truth='positive' AND detected=1").fetchone()[0]
    fp = conn.execute("SELECT COUNT(*) FROM test_results WHERE ground_truth='negative' AND detected=1").fetchone()[0]
    fn = conn.execute("SELECT COUNT(*) FROM test_results WHERE ground_truth='positive' AND detected=0").fetchone()[0]
    tn = conn.execute("SELECT COUNT(*) FROM test_results WHERE ground_truth='negative' AND detected=0").fetchone()[0]

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    accuracy = round((tp + tn) / (tp + fp + fn + tn), 4) if (tp + fp + fn + tn) > 0 else 0.0

    return {
        "total_experiments": total_runs,
        "total_tests": total_tests,
        "total_events": total_events,
        "total_rules": total_rules,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "detection_rate": round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0,
    }


# ------------------------------------------------------------------
# Routes — existing (kept intact)
# ------------------------------------------------------------------

@app.route("/")
def index():
    conn = _get_db()
    _ensure_tables(conn)
    _auto_import(conn)

    experiments = conn.execute("SELECT * FROM experiments ORDER BY started_utc DESC LIMIT 20").fetchall()
    sensors = conn.execute("SELECT * FROM sensors ORDER BY name").fetchall()
    rules = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()

    stats = _overview_stats(conn)

    events_by_sensor = conn.execute(
        "SELECT sensor, COUNT(*) as cnt, SUM(detected) as detected_cnt FROM test_results GROUP BY sensor ORDER BY cnt DESC"
    ).fetchall()

    recent_detections = conn.execute(
        "SELECT * FROM test_results WHERE detected=1 ORDER BY timestamp_utc DESC LIMIT 10"
    ).fetchall()

    data_source = _data_source(conn)
    conn.close()
    return render_template(
        "index.html",
        experiments=experiments,
        sensors=sensors,
        rules=rules,
        total_tests=stats["total_tests"],
        total_events=stats["total_events"],
        total_runs=stats["total_experiments"],
        tp=stats["tp"], fp=stats["fp"], fn=stats["fn"], tn=stats["tn"],
        precision=stats["precision"], recall=stats["recall"],
        f1=stats["f1"], accuracy=stats["accuracy"],
        events_by_sensor=events_by_sensor,
        recent_detections=recent_detections,
        data_source=data_source,
    )


@app.route("/experiments")
def experiments():
    conn = _get_db()
    _ensure_tables(conn)
    rows = _query_experiments(conn, request.args.get("run_id"), request.args.get("status"))
    data_source = _data_source(conn)
    conn.close()
    return render_template("experiments.html", experiments=rows, filters=request.args,
                           data_source=data_source)


@app.route("/experiments/<run_id>")
def experiment_detail(run_id: str):
    conn = _get_db()
    _ensure_tables(conn)

    exp = conn.execute("SELECT * FROM experiments WHERE run_id = ?", (run_id,)).fetchone()
    if not exp:
        conn.close()
        abort(404)

    sensor = request.args.get("sensor")
    outcome = request.args.get("outcome")
    results = _query_test_results(conn, run_id, sensor, outcome)
    sensors_list = conn.execute(
        "SELECT DISTINCT sensor FROM test_results WHERE run_id = ?", (run_id,)
    ).fetchall()

    data_source = _data_source(conn)
    conn.close()
    return render_template(
        "experiment_detail.html",
        experiment=dict(exp),
        results=results,
        sensors=[s["sensor"] for s in sensors_list],
        filters=request.args,
        data_source=data_source,
    )


@app.route("/sensors")
def sensors():
    conn = _get_db()
    _ensure_tables(conn)

    sensor_stats = conn.execute("""
        SELECT sensor,
               COUNT(*) as total,
               SUM(CASE WHEN ground_truth='positive' AND detected=1 THEN 1 ELSE 0 END) as tp,
               SUM(CASE WHEN ground_truth='negative' AND detected=1 THEN 1 ELSE 0 END) as fp,
               SUM(CASE WHEN ground_truth='positive' AND detected=0 THEN 1 ELSE 0 END) as fn,
               SUM(CASE WHEN ground_truth='negative' AND detected=0 THEN 1 ELSE 0 END) as tn
        FROM test_results GROUP BY sensor ORDER BY sensor
    """).fetchall()

    available = conn.execute("SELECT * FROM sensors ORDER BY name").fetchall()
    data_source = _data_source(conn)
    conn.close()
    return render_template("sensors.html", sensor_stats=sensor_stats, available=available,
                           wilson_ci=_wilson_ci, data_source=data_source)


@app.route("/detections")
def detections():
    conn = _get_db()
    _ensure_tables(conn)
    rules = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()
    data_source = _data_source(conn)
    conn.close()
    return render_template("detections.html", rules=rules, data_source=data_source)


@app.route("/compare")
def compare_runs():
    conn = _get_db()
    _ensure_tables(conn)

    experiments = [dict(r) for r in conn.execute(
        "SELECT * FROM experiments ORDER BY started_utc"
    ).fetchall()]

    run_details = []
    for exp in experiments:
        rid = exp["run_id"]
        results = [dict(r) for r in conn.execute(
            "SELECT * FROM test_results WHERE run_id = ?", (rid,)
        ).fetchall()]

        categories: dict[str, dict] = {}
        for r in results:
            tc = r["test_case_id"]
            prefix = tc[0] if tc else "?"
            cat_map = {"A": "Baseline", "B": "Suspicious", "C": "Sensor",
                       "D": "Detection", "E": "Ablation"}
            cat = cat_map.get(prefix, "Other")
            if cat not in categories:
                categories[cat] = {"total": 0, "detected": 0}
            categories[cat]["total"] += 1
            categories[cat]["detected"] += r.get("detected", 0)

        run_details.append({
            "experiment": exp,
            "total_results": len(results),
            "categories": categories,
        })

    data_source = _data_source(conn)
    conn.close()
    return render_template("compare.html", run_details=run_details, data_source=data_source)


@app.route("/sensor-data")
def sensor_data():
    conn = _get_db()
    _ensure_tables(conn)

    sensor_results = [dict(r) for r in conn.execute(
        "SELECT * FROM test_results WHERE test_case_id LIKE 'C%' ORDER BY run_id, test_case_id, sensor"
    ).fetchall()]

    runs: dict[str, dict] = {}
    for r in sensor_results:
        rid = r["run_id"]
        if rid not in runs:
            runs[rid] = {}
        tcid = r["test_case_id"]
        if tcid not in runs[rid]:
            runs[rid][tcid] = {}
        runs[rid][tcid][r["sensor"]] = r

    all_sensors = sorted(set(r["sensor"] for r in sensor_results))
    all_test_ids = sorted(set(r["test_case_id"] for r in sensor_results))

    data_source = _data_source(conn)
    conn.close()
    return render_template("sensor_data.html", runs=runs, all_sensors=all_sensors,
                           all_test_ids=all_test_ids, data_source=data_source)


@app.route("/ablation")
def ablation():
    conn = _get_db()
    _ensure_tables(conn)

    ablation_results = [dict(r) for r in conn.execute(
        "SELECT * FROM test_results WHERE test_case_id LIKE 'E%' ORDER BY run_id, test_case_id"
    ).fetchall()]

    runs: dict[str, dict] = {}
    for r in ablation_results:
        rid = r["run_id"]
        if rid not in runs:
            runs[rid] = {}
        tcid = r["test_case_id"]
        if tcid not in runs[rid]:
            runs[rid][tcid] = {"results": [], "notes": r.get("notes", "")}
        runs[rid][tcid]["results"].append(r)

    all_test_ids = sorted(set(r["test_case_id"] for r in ablation_results))

    data_source = _data_source(conn)
    conn.close()
    return render_template("ablation.html", runs=runs, all_test_ids=all_test_ids,
                           data_source=data_source)


@app.route("/charts")
def charts():
    figures_dir = PROJECT_ROOT / "reports" / "figures"
    chart_files = []
    if figures_dir.is_dir():
        chart_files = sorted([f.name for f in figures_dir.glob("*.png")])
    return render_template("charts.html", chart_files=chart_files, data_source="REAL DATA")


@app.route("/chart-image/<filename>")
def chart_image(filename: str):
    figures_dir = PROJECT_ROOT / "reports" / "figures"
    fpath = figures_dir / filename
    if not fpath.exists() or not fpath.suffix == ".png":
        abort(404)
    return send_file(str(fpath), mimetype="image/png")


@app.route("/export/<run_id>")
def export_bundle(run_id: str):
    bundle_dir = RESULTS_DIR / "bundles"
    if bundle_dir.is_dir():
        for f in bundle_dir.glob(f"evidence_{run_id}_*.zip"):
            return send_file(str(f), as_attachment=True)
    abort(404)


# ------------------------------------------------------------------
# Routes — new
# ------------------------------------------------------------------

@app.route("/live-monitoring")
def live_monitoring():
    """Placeholder page for future real-time event monitoring."""
    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()
    return render_template("live_monitoring.html", data_source=data_source)


@app.route("/variant-lab")
def variant_lab():
    """Variant laboratory — generates test variants across 5 profiles."""
    import sys
    sys.path.insert(0, str(PROJECT_ROOT / "src"))
    from experiments.variant_engine import VariantEngine, VariantProfile
    from experiments.test_case import TestCase, TestCategory, SafetyClassification

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)

    base_tests_rows = conn.execute(
        "SELECT DISTINCT test_case_id, run_id FROM test_results ORDER BY test_case_id"
    ).fetchall()
    conn.close()

    base_ids = sorted({r["test_case_id"] for r in base_tests_rows})

    sample_tests = []
    for tid in base_ids[:6]:
        sample_tests.append(TestCase(
            test_id=tid,
            name=f"Test {tid}",
            description=f"Imported test case {tid}",
            hypothesis=f"Detection hypothesis for {tid}",
            command=f"Write-Host 'Test {tid}: checking AmsiScanBuffer'; Get-Process",
            command_type="powershell",
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SIMULATION,
        ))

    engine = VariantEngine()
    all_variants = engine.generate_matrix(sample_tests)
    summary = engine.get_summary()

    variant_data = []
    for v in all_variants:
        variant_data.append({
            "base_test_id": v.base_test_id,
            "variant_id": v.variant_id,
            "profile": v.variant_spec.profile.value,
            "description": v.variant_spec.description,
            "command_preview": v.test_case.command[:120],
            "provenance_hash": v.provenance_hash,
        })

    profiles = [p.value for p in VariantProfile]
    return render_template("variant_lab.html", variants=variant_data,
                           summary=summary, profiles=profiles,
                           base_ids=base_ids, data_source=data_source)


@app.route("/detection-analysis")
def detection_analysis():
    """Alias for detections with extra context from statistical analysis."""
    conn = _get_db()
    _ensure_tables(conn)
    rules = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()

    # Load statistical analysis for extra detection context
    stats_path = PROJECT_ROOT / "reports" / "statistical_analysis.json"
    stats = _load_json(stats_path)

    # Compute per-rule detection summaries
    rule_details = []
    for rule in rules:
        r = dict(rule)
        total = r["tp"] + r["fp"] + r["fn"]
        r["precision"] = round(r["tp"] / (r["tp"] + r["fp"]), 4) if (r["tp"] + r["fp"]) > 0 else 0.0
        r["recall"] = round(r["tp"] / (r["tp"] + r["fn"]), 4) if (r["tp"] + r["fn"]) > 0 else 0.0
        r["total_evaluated"] = total
        rule_details.append(r)

    # Extract sensor detection rates from stats if available
    sensor_ci = {}
    if stats and "a_sensor_detection_rates" in stats:
        sensor_ci = stats["a_sensor_detection_rates"].get("confidence_intervals", {})

    data_source = _data_source(conn)
    conn.close()
    return render_template("detection_analysis.html", rules=rule_details,
                           sensor_ci=sensor_ci, stats=stats, data_source=data_source)


@app.route("/telemetry")
def telemetry():
    """Browse raw telemetry events from run sensor output files."""
    run_dirs = []
    output_dir = RESULTS_DIR / "amsi-research-output"
    if output_dir.exists():
        for d in sorted(output_dir.iterdir()):
            if d.is_dir() and d.name.startswith("run_"):
                summary = _load_json(d / "run_summary.json")
                sensors_files = {}
                for sf in ["scriptblock_4104.json", "module_4103.json", "security_4688.json",
                           "sysmon.json", "powershell_operational.json", "powershell_classic.json"]:
                    p = d / sf
                    if p.exists():
                        data = _load_json(p)
                        sensors_files[sf.replace(".json", "")] = len(data) if isinstance(data, list) else 0
                run_dirs.append({"name": d.name, "summary": summary, "sensors": sensors_files})

    selected_run = request.args.get("run")
    selected_sensor = request.args.get("sensor")
    events = []

    if selected_run and selected_sensor:
        sensor_file = output_dir / selected_run / f"{selected_sensor}.json"
        raw = _load_json(sensor_file)
        if isinstance(raw, list):
            events = raw[:200]

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("telemetry.html",
                           run_dirs=run_dirs, events=events,
                           selected_run=selected_run, selected_sensor=selected_sensor,
                           data_source=data_source)


@app.route("/correlation")
def correlation():
    """Event correlation engine showing cross-sensor detection groupings."""
    conn = _get_db()
    _ensure_tables(conn)

    test_results = [dict(r) for r in conn.execute(
        "SELECT * FROM test_results ORDER BY run_id, test_case_id, sensor"
    ).fetchall()]

    groups: dict[str, dict] = {}
    for r in test_results:
        key = f"{r['run_id']}:{r['test_case_id']}"
        if key not in groups:
            groups[key] = {
                "run_id": r["run_id"], "test_case_id": r["test_case_id"],
                "sensors": [], "detected_count": 0, "total_count": 0,
            }
        groups[key]["sensors"].append({"sensor": r["sensor"], "detected": r["detected"]})
        groups[key]["total_count"] += 1
        groups[key]["detected_count"] += r["detected"]

    data_source = _data_source(conn)
    conn.close()
    return render_template("correlation.html", groups=list(groups.values()),
                           data_source=data_source)


@app.route("/statistics")
def statistics():
    """Display statistical analysis results from the analysis JSON report."""
    stats_path = PROJECT_ROOT / "reports" / "statistical_analysis.json"
    stats = _load_json(stats_path)

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("statistics.html", stats=stats, data_source=data_source)


@app.route("/detection-rules")
def detection_rules_page():
    """Load and display Sigma YAML detection rule files."""
    sigma_dir = PROJECT_ROOT / "detection-rules" / "sigma"
    rules = []
    if sigma_dir.exists():
        for f in sorted(sigma_dir.glob("*.yml")):
            content = ""
            try:
                content = f.read_text(encoding="utf-8")
            except OSError:
                content = "(unable to read file)"
            rules.append({
                "filename": f.name,
                "stem": f.stem,
                "size": f.stat().st_size,
                "content": content,
            })
        # Also check .yaml extension
        for f in sorted(sigma_dir.glob("*.yaml")):
            content = ""
            try:
                content = f.read_text(encoding="utf-8")
            except OSError:
                content = "(unable to read file)"
            rules.append({
                "filename": f.name,
                "stem": f.stem,
                "size": f.stat().st_size,
                "content": content,
            })

    # Also load rules from DB for cross-reference
    conn = _get_db()
    _ensure_tables(conn)
    db_rules = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()
    data_source = _data_source(conn)
    conn.close()

    return render_template("detection_rules.html", sigma_files=rules,
                           rules=db_rules, data_source=data_source)


@app.route("/reports")
def reports():
    """List available report files in the reports/ directory."""
    reports_dir = PROJECT_ROOT / "reports"
    report_files = []
    if reports_dir.exists():
        for f in sorted(reports_dir.iterdir()):
            if f.is_file() and f.suffix in (".html", ".md", ".json", ".csv", ".pdf", ".pptx", ".docx", ".png"):
                report_files.append({
                    "name": f.name,
                    "size": f.stat().st_size,
                    "modified": datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                    "type": f.suffix.lstrip(".").upper(),
                })

    figures_dir = reports_dir / "figures"
    figures = []
    if figures_dir.exists():
        figures = sorted([f.name for f in figures_dir.glob("*.png")])

    tables_dir = reports_dir / "tables"
    tables = []
    if tables_dir.exists():
        for f in sorted(tables_dir.iterdir()):
            if f.is_file():
                tables.append({
                    "name": f.name,
                    "size": f.stat().st_size,
                    "type": f.suffix.lstrip(".").upper(),
                })

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("reports.html", report_files=report_files, figures=figures,
                           tables=tables, data_source=data_source)


@app.route("/evidence")
def evidence():
    """List evidence files and bundles from results."""
    bundles_dir = RESULTS_DIR / "bundles"
    bundles = []
    if bundles_dir.exists():
        for f in sorted(bundles_dir.glob("*.zip")):
            bundles.append({"name": f.name, "size": f.stat().st_size})

    output_dir = RESULTS_DIR / "amsi-research-output"
    runs_data = []
    if output_dir.exists():
        for d in sorted(output_dir.iterdir()):
            if d.is_dir() and d.name.startswith("run_"):
                files = [f.name for f in d.iterdir() if f.is_file()]
                total_size = sum(f.stat().st_size for f in d.iterdir() if f.is_file())
                runs_data.append({
                    "name": d.name,
                    "files": files,
                    "file_count": len(files),
                    "total_size": total_size,
                })

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("evidence.html", bundles=bundles, runs_data=runs_data,
                           data_source=data_source)


@app.route("/lab-config")
def lab_config():
    """Show current lab configuration from config files and preflight data."""
    config_path = PROJECT_ROOT / "config" / "experiments.yaml"
    config_text = ""
    if config_path.exists():
        config_text = config_path.read_text(encoding="utf-8")

    preflight = None
    output_dir = RESULTS_DIR / "amsi-research-output"
    if output_dir.exists():
        for d in sorted(output_dir.iterdir(), reverse=True):
            pf = d / "preflight.json"
            if pf.exists():
                preflight = _load_json(pf)
                break

    lab_setup = ""
    lab_path = PROJECT_ROOT / "docs" / "lab_setup.md"
    if lab_path.exists():
        lab_setup = lab_path.read_text(encoding="utf-8")

    # Load additional config files if present
    collectors_config = ""
    collectors_path = PROJECT_ROOT / "config" / "collectors.yaml"
    if collectors_path.exists():
        collectors_config = collectors_path.read_text(encoding="utf-8")

    detection_config = ""
    detection_path = PROJECT_ROOT / "config" / "detection.yaml"
    if detection_path.exists():
        detection_config = detection_path.read_text(encoding="utf-8")

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("lab_config.html", config_text=config_text, preflight=preflight,
                           lab_setup=lab_setup, collectors_config=collectors_config,
                           detection_config=detection_config, data_source=data_source)


@app.route("/settings")
def settings():
    """System settings and configuration overview."""
    sigma_dir = PROJECT_ROOT / "detection-rules" / "sigma"
    sigma_rules = []
    if sigma_dir.exists():
        for f in sorted(sigma_dir.glob("*.yml")):
            sigma_rules.append({"name": f.stem, "path": str(f.relative_to(PROJECT_ROOT))})
        for f in sorted(sigma_dir.glob("*.yaml")):
            sigma_rules.append({"name": f.stem, "path": str(f.relative_to(PROJECT_ROOT))})

    conn = _get_db()
    _ensure_tables(conn)
    data_source = _data_source(conn)
    conn.close()

    return render_template("settings.html", sigma_rules=sigma_rules,
                           data_dir=str(DATA_DIR), results_dir=str(RESULTS_DIR),
                           db_path=str(DB_PATH), data_source=data_source)


# ------------------------------------------------------------------
# API endpoints
# ------------------------------------------------------------------

@app.route("/api/stats")
def api_stats():
    """JSON endpoint returning overview statistics."""
    conn = _get_db()
    _ensure_tables(conn)
    _auto_import(conn)

    stats = _overview_stats(conn)
    stats["data_source"] = _data_source(conn)
    conn.close()
    return jsonify(stats)


@app.route("/api/reimport", methods=["POST"])
def api_reimport():
    loader = PROJECT_ROOT / "scripts" / "load_dashboard_data.py"
    if not loader.exists():
        return jsonify({"status": "error", "message": "Loader script not found"}), 404
    try:
        result = subprocess.run(
            [sys.executable, "-I", str(loader),
             "--data-dir", str(DATA_DIR),
             "--results-dir", str(RESULTS_DIR),
             "--clean"],
            capture_output=True, text=True, timeout=30
        )
        return jsonify({"status": "ok", "output": result.stdout})
    except (subprocess.TimeoutExpired, OSError) as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------

def main() -> None:
    global DATA_DIR, RESULTS_DIR, DB_PATH

    parser = argparse.ArgumentParser(description="AMSI Research Dashboard")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--data-dir", default=str(DATA_DIR))
    parser.add_argument("--results-dir", default=str(RESULTS_DIR))
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    DATA_DIR = Path(args.data_dir)
    RESULTS_DIR = Path(args.results_dir)
    DB_PATH = DATA_DIR / "metadata.sqlite"

    app.run(host="127.0.0.1", port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
