"""Load experiment run data into the Flask dashboard's SQLite database.

Reads all run directories under results/amsi-research-output/ and populates
the experiments, test_results, sensors, and detection_rules tables that the
dashboard app expects.

Usage:
    python -I scripts/load_dashboard_data.py [--data-dir data] [--results-dir results]
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results"

# Maps category prefixes to ground-truth labels used in the dashboard
CATEGORY_GROUND_TRUTH = {
    "group_a_baseline": "negative",   # benign tests
    "group_b_suspicious": "positive", # suspicious-pattern simulations
    "group_c_sensor": "positive",     # sensor visibility tests
    "group_d_detection": "positive",  # detection-method tests
    "group_e_ablation": "positive",   # ablation tests
}

# Sensor names extracted from Group C / E output JSON keys
KNOWN_SENSORS = {
    "scriptblock_4104": ("ScriptBlock-4104", "PowerShell ScriptBlock Logging (Event ID 4104)"),
    "module_4103": ("Module-4103", "PowerShell Module Logging (Event ID 4103)"),
    "security_4688": ("Security-4688", "Process Creation Auditing (Event ID 4688)"),
    "sysmon": ("Sysmon", "System Monitor (Sysmon) events"),
    "defender": ("Defender-Operational", "Microsoft Defender Operational log"),
}


def _ensure_tables(conn: sqlite3.Connection) -> None:
    """Create the schema the dashboard expects."""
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


def _parse_sensor_output(output_str: str | None) -> dict:
    """Parse sensor count JSON from test output field."""
    if not output_str:
        return {}
    try:
        return json.loads(output_str)
    except (json.JSONDecodeError, TypeError):
        return {}


def _count_events_in_file(path: Path) -> int:
    """Count events in a sensor JSON file (array of objects)."""
    if not path.exists():
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, list):
            return len(data)
    except (json.JSONDecodeError, OSError):
        pass
    return 0


def load_run(conn: sqlite3.Connection, run_dir: Path) -> None:
    """Load a single run directory into the database."""
    summary_path = run_dir / "run_summary.json"
    if not summary_path.exists():
        print(f"  Skipping {run_dir.name}: no run_summary.json")
        return

    summary = json.loads(summary_path.read_text(encoding="utf-8-sig"))
    run_id = summary.get("run_id", run_dir.name)

    # Check if already loaded
    existing = conn.execute(
        "SELECT run_id FROM experiments WHERE run_id = ?", (run_id,)
    ).fetchone()
    if existing:
        print(f"  Run {run_id} already loaded, replacing...")
        conn.execute("DELETE FROM experiments WHERE run_id = ?", (run_id,))
        conn.execute("DELETE FROM test_results WHERE run_id = ?", (run_id,))

    # Count total events from sensor files
    total_events = 0
    sensor_files = [
        "scriptblock_4104.json", "module_4103.json", "security_4688.json",
        "sysmon.json", "powershell_operational.json", "powershell_classic.json",
        "synthetic_events.json",
    ]
    for sf in sensor_files:
        total_events += _count_events_in_file(run_dir / sf)

    # Determine groups present
    categories_present = set()
    for t in summary.get("test_results", []):
        categories_present.add(t.get("category", ""))

    group_labels = []
    for cat in sorted(categories_present):
        letter = cat.replace("group_", "").split("_")[0].upper() if "group_" in cat else cat
        group_labels.append(letter)
    notes = f"Groups: {', '.join(group_labels)}" if group_labels else ""

    # Insert experiment
    conn.execute(
        "INSERT INTO experiments VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            run_id,
            summary.get("start_time", ""),
            summary.get("end_time", ""),
            "completed" if summary.get("failed", 0) == 0 else "partial",
            summary.get("total_tests", 0),
            total_events,
            notes,
        ),
    )

    # Insert test results
    # For each test, create one or more test_result rows per sensor that observed it
    for test in summary.get("test_results", []):
        test_id = test.get("test_id", "")
        category = test.get("category", "")
        ground_truth = CATEGORY_GROUND_TRUTH.get(category, "negative")
        timestamp = test.get("end", test.get("start", ""))
        test_name = test.get("name", "")
        test_output = test.get("output", "")

        # Parse sensor data from output (Groups C and E have JSON output)
        sensor_counts = _parse_sensor_output(test_output)

        if sensor_counts:
            # This test has per-sensor data; create a row per sensor
            for sensor_key, count in sensor_counts.items():
                sensor_name = KNOWN_SENSORS.get(sensor_key, (sensor_key, ""))[0]
                detected = 1 if (isinstance(count, (int, float)) and count > 0) else 0
                if isinstance(count, bool):
                    detected = 1 if count else 0

                conn.execute(
                    """INSERT INTO test_results
                       (run_id, test_case_id, ground_truth, detected, sensor,
                        collection_status, timestamp_utc, notes)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        test_id,
                        ground_truth,
                        detected,
                        sensor_name,
                        "ok",
                        timestamp,
                        f"{test_name}: {test_output}",
                    ),
                )
        else:
            # Tests without sensor breakdown (Groups A, B basic tests)
            # Determine detected based on whether test is benign or suspicious
            if category == "group_a_baseline":
                # Benign tests: "detected" means a false positive (should not trigger)
                detected = 0  # benign tests should not be detected
            else:
                # Suspicious/simulation tests: status=passed means the test completed
                detected = 0  # no specific sensor data available

            conn.execute(
                """INSERT INTO test_results
                   (run_id, test_case_id, ground_truth, detected, sensor,
                    collection_status, timestamp_utc, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    test_id,
                    ground_truth,
                    detected,
                    "General",
                    "ok",
                    timestamp,
                    f"{test_name}: {test_output}" if test_output else test_name,
                ),
            )

    conn.commit()
    print(f"  Loaded {run_id}: {summary.get('total_tests', 0)} tests, {total_events} events")


def load_sensors(conn: sqlite3.Connection, results_dir: Path) -> None:
    """Populate the sensors table based on available sensor files across all runs."""
    # Find which sensors have data files
    runs_dir = results_dir / "amsi-research-output"
    if not runs_dir.exists():
        return

    sensor_availability: dict[str, bool] = {}
    for run_dir in sorted(runs_dir.iterdir()):
        if not run_dir.is_dir() or not run_dir.name.startswith("run_"):
            continue
        for file_key, (sensor_name, sensor_desc) in KNOWN_SENSORS.items():
            fpath = run_dir / f"{file_key}.json"
            if fpath.exists():
                count = _count_events_in_file(fpath)
                if count > 0:
                    sensor_availability[sensor_name] = True
                elif sensor_name not in sensor_availability:
                    sensor_availability[sensor_name] = False

    # Also add sensors from known list that might not have files
    for file_key, (sensor_name, sensor_desc) in KNOWN_SENSORS.items():
        available = 1 if sensor_availability.get(sensor_name, False) else 0
        conn.execute(
            "INSERT OR REPLACE INTO sensors VALUES (?, ?, ?)",
            (sensor_name, available, sensor_desc),
        )

    conn.commit()
    print(f"  Loaded {len(KNOWN_SENSORS)} sensors")


def load_detection_rules(conn: sqlite3.Connection, results_dir: Path) -> None:
    """Load detection rules from sigma validation reports if present."""
    # Check for sigma validation report in the latest run
    runs_dir = results_dir / "amsi-research-output"
    if not runs_dir.exists():
        return

    # Also check detection-rules directory
    rules_dir = results_dir.parent / "detection-rules" / "sigma"
    if rules_dir.exists():
        for rule_file in sorted(rules_dir.glob("*.yml")) + sorted(rules_dir.glob("*.yaml")):
            rule_id = rule_file.stem.upper()
            conn.execute(
                "INSERT OR IGNORE INTO detection_rules VALUES (?, ?, 0, 0, 0, 0, ?)",
                (rule_id, rule_file.stem.replace("_", " ").replace("-", " ").title(), f"From {rule_file.name}"),
            )

    # Load sigma validation report if present
    for run_dir in sorted(runs_dir.iterdir(), reverse=True):
        sigma_report = run_dir / "sigma_validation_report.json"
        if sigma_report.exists():
            try:
                report = json.loads(sigma_report.read_text(encoding="utf-8-sig"))
                entries: list[dict] = []
                if isinstance(report, list):
                    entries = report
                elif isinstance(report, dict) and "results" in report:
                    entries = report["results"]
                elif isinstance(report, dict):
                    entries = [{"rule_id": k, **v} for k, v in report.items() if isinstance(v, dict)]

                for entry in entries:
                    rule_id = entry.get("rule_id", entry.get("id", ""))
                    if not rule_id:
                        continue
                    title = entry.get("title", entry.get("name", rule_id))
                    fired = entry.get("fired", False)
                    match_count = entry.get("match_count", 0)
                    validated = 1 if fired else 0
                    tp = entry.get("tp", match_count if fired else 0) or 0
                    fp = entry.get("fp", 0) or 0
                    fn = entry.get("fn", 0 if fired else 1) or 0
                    conn.execute(
                        "INSERT OR REPLACE INTO detection_rules VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (rule_id, title, tp, fp, fn, validated, f"From {run_dir.name}"),
                    )
            except (json.JSONDecodeError, OSError) as exc:
                print(f"  Warning: could not parse {sigma_report}: {exc}")
            break  # only process the newest run's sigma report

    conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Load run data into dashboard SQLite")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR))
    parser.add_argument("--results-dir", default=str(DEFAULT_RESULTS_DIR))
    parser.add_argument("--clean", action="store_true", help="Drop and recreate all tables")
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    results_dir = Path(args.results_dir)
    db_path = data_dir / "metadata.sqlite"

    data_dir.mkdir(parents=True, exist_ok=True)

    print(f"Database: {db_path}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row

    if args.clean:
        print("Cleaning existing data...")
        conn.executescript("""
            DROP TABLE IF EXISTS experiments;
            DROP TABLE IF EXISTS test_results;
            DROP TABLE IF EXISTS detection_rules;
            DROP TABLE IF EXISTS sensors;
        """)

    _ensure_tables(conn)

    # Load all runs
    runs_dir = results_dir / "amsi-research-output"
    if runs_dir.exists():
        run_dirs = sorted(
            [d for d in runs_dir.iterdir() if d.is_dir() and d.name.startswith("run_")]
        )
        print(f"\nFound {len(run_dirs)} run(s) in {runs_dir}")
        for run_dir in run_dirs:
            print(f"\nLoading {run_dir.name}...")
            load_run(conn, run_dir)
    else:
        print(f"Warning: {runs_dir} does not exist")

    # Load sensors
    print("\nLoading sensors...")
    load_sensors(conn, results_dir)

    # Load detection rules
    print("\nLoading detection rules...")
    load_detection_rules(conn, results_dir)

    # Summary
    print("\n--- Summary ---")
    for table in ("experiments", "test_results", "detection_rules", "sensors"):
        count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        print(f"  {table}: {count} rows")

    conn.close()
    print("\nDone.")


if __name__ == "__main__":
    main()
