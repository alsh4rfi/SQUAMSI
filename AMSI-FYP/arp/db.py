"""SQLite schema and connection helpers.

Design rules
------------
* All timestamps are UTC ISO-8601 strings ending in ``Z``.
* Raw telemetry stays in files. ``events`` holds the normalised projection plus a
  ``raw_ref`` (file, index) pointing back at the original record.
* ``analyses`` rows are immutable. A corrected analysis is a new row that names
  the row it supersedes; nothing is updated in place.
* Every event carries ``provenance``:
    observed   collected from a Windows event channel on the lab host
    synthetic  fabricated by a harness or by the platform, labelled as such
    derived    an observed event transformed by a variant profile
    live       read from a local channel by the opt-in live collector
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import SCHEMA_VERSION
from .paths import Paths, get_paths

OUTCOME_STATES = ("detected", "not_detected", "not_applicable", "missing", "unverified")
OBSERVATION_STATES = ("observed", "not_observed", "not_applicable", "missing", "unverified")
PROVENANCE = ("observed", "synthetic", "derived", "live")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS experiment_groups (
    group_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS experiments (
    experiment_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL REFERENCES experiment_groups(group_id),
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    activity TEXT NOT NULL,
    ground_truth TEXT NOT NULL CHECK (ground_truth IN ('positive','negative')),
    ground_truth_rationale TEXT NOT NULL,
    safety_classification TEXT NOT NULL,
    variables_json TEXT NOT NULL DEFAULT '{}',
    expected_json TEXT NOT NULL DEFAULT '{}',
    planned_id TEXT,
    design_notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    variables_json TEXT NOT NULL,
    expected_json TEXT NOT NULL,
    safety_classification TEXT NOT NULL,
    kind TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sensors (
    sensor_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    channel TEXT NOT NULL,
    event_ids TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('lab_collection','variant_emulation','live_session')),
    label TEXT NOT NULL,
    run_number INTEGER,
    profile_id TEXT REFERENCES profiles(profile_id),
    parent_run_id TEXT REFERENCES runs(run_id),
    started_utc TEXT, finished_utc TEXT, duration_s REAL,
    host TEXT,
    source_dir TEXT,
    harness TEXT,
    status TEXT NOT NULL,
    data_provenance TEXT NOT NULL,
    dataset_sha256 TEXT,
    config_id TEXT,
    params_json TEXT NOT NULL DEFAULT '{}',
    notes_json TEXT NOT NULL DEFAULT '[]',
    ingested_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS environment_manifests (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
    manifest_json TEXT NOT NULL, sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_versions (
    config_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL,
    name TEXT NOT NULL, sha256 TEXT NOT NULL, content TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
    execution_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    experiment_id TEXT NOT NULL REFERENCES experiments(experiment_id),
    profile_id TEXT REFERENCES profiles(profile_id),
    started_utc TEXT, finished_utc TEXT, window_end_utc TEXT,
    duration_ms REAL,
    exec_status TEXT NOT NULL,
    output_raw TEXT,
    params_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE (run_id, experiment_id)
);
CREATE INDEX IF NOT EXISTS ix_exec_run ON executions(run_id);
CREATE INDEX IF NOT EXISTS ix_exec_exp ON executions(experiment_id);

CREATE TABLE IF NOT EXISTS sensor_status (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    sensor_id TEXT NOT NULL REFERENCES sensors(sensor_id),
    provider_registered INTEGER,
    channel_enabled INTEGER,
    logging_configured INTEGER,
    collection_attempted INTEGER,
    events_collected INTEGER NOT NULL DEFAULT 0,
    last_event_utc TEXT,
    state TEXT NOT NULL,
    evidence TEXT NOT NULL,
    errors TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, sensor_id)
);

CREATE TABLE IF NOT EXISTS events (
    event_pk INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    execution_id TEXT REFERENCES executions(execution_id),
    attribution TEXT NOT NULL,
    sensor_id TEXT NOT NULL REFERENCES sensors(sensor_id),
    channel TEXT NOT NULL,
    event_code INTEGER,
    record_id TEXT,
    ts_utc TEXT NOT NULL,
    pid INTEGER, ppid INTEGER,
    process_name TEXT, parent_process_name TEXT,
    process_guid TEXT,
    activity TEXT NOT NULL,
    severity TEXT NOT NULL,
    provenance TEXT NOT NULL CHECK (provenance IN ('observed','synthetic','derived','live')),
    is_harness INTEGER NOT NULL DEFAULT 0,
    duplicate_of TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    content_withheld INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    fields_json TEXT NOT NULL,
    raw_file TEXT, raw_index INTEGER,
    derived_from TEXT
);
CREATE INDEX IF NOT EXISTS ix_ev_run_ts ON events(run_id, ts_utc);
CREATE INDEX IF NOT EXISTS ix_ev_exec ON events(execution_id);
CREATE INDEX IF NOT EXISTS ix_ev_sensor ON events(sensor_id);
CREATE INDEX IF NOT EXISTS ix_ev_code ON events(event_code);
CREATE INDEX IF NOT EXISTS ix_ev_pid ON events(run_id, pid);
CREATE INDEX IF NOT EXISTS ix_ev_proc ON events(process_name);
CREATE INDEX IF NOT EXISTS ix_ev_prov ON events(provenance);

CREATE TABLE IF NOT EXISTS observations (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    execution_id TEXT NOT NULL REFERENCES executions(execution_id),
    sensor_id TEXT NOT NULL REFERENCES sensors(sensor_id),
    state TEXT NOT NULL CHECK (state IN ('observed','not_observed','not_applicable','missing','unverified')),
    event_count INTEGER,
    basis TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (execution_id, sensor_id)
);
CREATE INDEX IF NOT EXISTS ix_obs_run ON observations(run_id);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT NOT NULL, version TEXT NOT NULL,
    name TEXT NOT NULL, tier INTEGER NOT NULL, severity TEXT NOT NULL,
    confidence_class TEXT NOT NULL,
    description TEXT NOT NULL, source TEXT NOT NULL,
    telemetry_json TEXT NOT NULL, strategy TEXT NOT NULL DEFAULT 'standard',
    false_positives TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL, path TEXT, sha256 TEXT,
    definition_json TEXT NOT NULL DEFAULT '{}',
    registered_utc TEXT NOT NULL,
    PRIMARY KEY (rule_id, version)
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    analysis_version TEXT NOT NULL,
    ruleset_sha256 TEXT,
    input_sha256 TEXT NOT NULL,
    params_json TEXT NOT NULL,
    results_json TEXT NOT NULL,
    supersedes TEXT REFERENCES analyses(analysis_id),
    change_note TEXT NOT NULL DEFAULT '',
    is_current INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_an_kind ON analyses(kind, scope, is_current);

CREATE TABLE IF NOT EXISTS detections (
    detection_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    execution_id TEXT REFERENCES executions(execution_id),
    rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
    name TEXT NOT NULL, tier INTEGER NOT NULL, severity TEXT NOT NULL,
    confidence_class TEXT NOT NULL, description TEXT NOT NULL,
    ts_utc TEXT,
    matched_json TEXT NOT NULL,
    sensors_json TEXT NOT NULL,
    event_uids_json TEXT NOT NULL,
    evidence_provenance TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_det_an ON detections(analysis_id);
CREATE INDEX IF NOT EXISTS ix_det_exec ON detections(execution_id);
CREATE INDEX IF NOT EXISTS ix_det_run ON detections(run_id);

CREATE TABLE IF NOT EXISTS outcomes (
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    run_id TEXT NOT NULL, execution_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('detected','not_detected','not_applicable','missing','unverified')),
    classification TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    detection_count INTEGER NOT NULL DEFAULT 0,
    first_detection_utc TEXT, latency_ms REAL,
    PRIMARY KEY (analysis_id, execution_id, scope)
);
CREATE INDEX IF NOT EXISTS ix_out_run ON outcomes(run_id);

CREATE TABLE IF NOT EXISTS correlations (
    correlation_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    kind TEXT NOT NULL, key TEXT NOT NULL,
    event_uids_json TEXT NOT NULL, sensors_json TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cor_run ON correlations(run_id, kind);

CREATE TABLE IF NOT EXISTS evidence_files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES runs(run_id),
    rel_path TEXT NOT NULL, kind TEXT NOT NULL,
    sha256 TEXT NOT NULL, size INTEGER NOT NULL,
    provenance TEXT NOT NULL, registered_utc TEXT NOT NULL,
    UNIQUE (run_id, rel_path, sha256)
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL,
    status TEXT NOT NULL, created_utc TEXT NOT NULL, finished_utc TEXT,
    params_json TEXT NOT NULL, stages_json TEXT NOT NULL,
    log TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS author_notes (
    note_key TEXT PRIMARY KEY, text TEXT NOT NULL, author TEXT NOT NULL DEFAULT '',
    updated_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
"""

_write_lock = threading.RLock()


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def connect(paths: Paths | None = None, db_path: Path | None = None) -> sqlite3.Connection:
    p = db_path or (paths or get_paths()).db
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    with _write_lock:
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
        )
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('created_utc', ?)", (utcnow(),))
        conn.commit()


@contextmanager
def write(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Serialise writers within the process; commit or roll back as a unit."""
    with _write_lock:
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def rows(conn: sqlite3.Connection, sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def one(conn: sqlite3.Connection, sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
    r = conn.execute(sql, params).fetchone()
    return dict(r) if r else None


def scalar(conn: sqlite3.Connection, sql: str, params: tuple | list = ()) -> Any:
    r = conn.execute(sql, params).fetchone()
    return r[0] if r else None


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)


def loads(s: str | None, default: Any = None) -> Any:
    if not s:
        return default
    try:
        return json.loads(s)
    except (TypeError, ValueError):
        return default


def expand(row: dict[str, Any] | None) -> dict[str, Any] | None:
    """Decode every ``*_json`` column into a sibling key without the suffix."""
    if row is None:
        return None
    out = dict(row)
    for k in list(out):
        if k.endswith("_json"):
            out[k[:-5]] = loads(out.pop(k), None)
    return out
