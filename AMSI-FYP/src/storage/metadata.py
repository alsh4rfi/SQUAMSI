"""Metadata store: SQLite database for experiment metadata and queries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Optional


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS experiment_runs (
    run_id TEXT PRIMARY KEY,
    start_time TEXT NOT NULL,
    end_time TEXT,
    host_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    environment_hash TEXT,
    config_hash TEXT,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_case_results (
    result_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES experiment_runs(run_id),
    test_case_id TEXT NOT NULL,
    hypothesis TEXT,
    category TEXT,
    safety_class TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    expected_result TEXT,
    actual_result TEXT,
    pass_fail TEXT,
    start_time TEXT,
    end_time TEXT,
    event_count INTEGER DEFAULT 0,
    evidence_files TEXT,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collection_status (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES experiment_runs(run_id),
    source TEXT NOT NULL,
    channel TEXT,
    status TEXT NOT NULL,
    event_count INTEGER DEFAULT 0,
    error_message TEXT,
    collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_registry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    event_count INTEGER DEFAULT 0,
    source TEXT,
    schema_version TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_test_results_run ON test_case_results(run_id);
CREATE INDEX IF NOT EXISTS idx_test_results_case ON test_case_results(test_case_id);
CREATE INDEX IF NOT EXISTS idx_collection_run ON collection_status(run_id);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence_registry(run_id);
"""


@dataclass
class MetadataStore:
    """SQLite-backed metadata store for experiment tracking."""

    db_path: Path = field(default_factory=lambda: Path("data/metadata.db"))

    def __post_init__(self) -> None:
        self.db_path = Path(self.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    # --- Experiment runs -------------------------------------------------------

    def create_run(self, run_id: str, host_id: str,
                   environment_hash: str = "", config_hash: str = "",
                   notes: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO experiment_runs (run_id, start_time, host_id, status, "
                "environment_hash, config_hash, notes, created_at) "
                "VALUES (?, ?, ?, 'running', ?, ?, ?, ?)",
                (run_id, now, host_id, environment_hash, config_hash, notes, now),
            )

    def complete_run(self, run_id: str, status: str = "completed") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE experiment_runs SET end_time=?, status=? WHERE run_id=?",
                (now, status, run_id),
            )

    def get_run(self, run_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM experiment_runs WHERE run_id=?", (run_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_runs(self, status: Optional[str] = None,
                  limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM experiment_runs WHERE status=? "
                    "ORDER BY created_at DESC LIMIT ?", (status, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM experiment_runs ORDER BY created_at DESC LIMIT ?",
                    (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Test case results -----------------------------------------------------

    def record_test_result(self, run_id: str, test_case_id: str,
                           hypothesis: str = "", category: str = "",
                           safety_class: str = "safe",
                           status: str = "pending",
                           expected_result: str = "", actual_result: str = "",
                           pass_fail: str = "",
                           event_count: int = 0,
                           evidence_files: Optional[list[str]] = None,
                           notes: str = "") -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO test_case_results "
                "(run_id, test_case_id, hypothesis, category, safety_class, status, "
                "expected_result, actual_result, pass_fail, start_time, event_count, "
                "evidence_files, notes, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, test_case_id, hypothesis, category, safety_class,
                 status, expected_result, actual_result, pass_fail, now,
                 event_count,
                 json.dumps(evidence_files or []),
                 notes, now),
            )
            return cursor.lastrowid  # type: ignore[return-value]

    def update_test_result(self, result_id: int, **kwargs: Any) -> None:
        allowed = {"status", "actual_result", "pass_fail", "end_time",
                    "event_count", "evidence_files", "notes"}
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        if not updates:
            return
        if "evidence_files" in updates and isinstance(updates["evidence_files"], list):
            updates["evidence_files"] = json.dumps(updates["evidence_files"])
        set_clause = ", ".join(f"{k}=?" for k in updates)
        values = list(updates.values()) + [result_id]
        with self._connect() as conn:
            conn.execute(
                f"UPDATE test_case_results SET {set_clause} WHERE result_id=?",
                values,
            )

    def get_test_results(self, run_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM test_case_results WHERE run_id=? ORDER BY created_at",
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_test_result_by_case(self, run_id: str,
                                test_case_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM test_case_results WHERE run_id=? AND test_case_id=? "
                "ORDER BY created_at DESC LIMIT 1",
                (run_id, test_case_id),
            ).fetchone()
            return dict(row) if row else None

    # --- Collection status -----------------------------------------------------

    def record_collection(self, run_id: str, source: str, status: str,
                          channel: str = "", event_count: int = 0,
                          error_message: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO collection_status "
                "(run_id, source, channel, status, event_count, error_message, collected_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, source, channel, status, event_count, error_message, now),
            )

    def get_collection_status(self, run_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM collection_status WHERE run_id=? ORDER BY collected_at",
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Evidence registry -----------------------------------------------------

    def register_evidence(self, run_id: str, file_path: str, file_type: str,
                          sha256: str, event_count: int = 0, source: str = "",
                          schema_version: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO evidence_registry "
                "(run_id, file_path, file_type, sha256, event_count, source, "
                "schema_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, file_path, file_type, sha256, event_count,
                 source, schema_version, now),
            )

    def get_evidence_files(self, run_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_registry WHERE run_id=? ORDER BY created_at",
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Aggregate queries -----------------------------------------------------

    def get_run_summary(self, run_id: str) -> dict[str, Any]:
        run = self.get_run(run_id) or {}
        with self._connect() as conn:
            test_counts = conn.execute(
                "SELECT pass_fail, COUNT(*) as cnt FROM test_case_results "
                "WHERE run_id=? GROUP BY pass_fail", (run_id,)
            ).fetchall()
            collection_counts = conn.execute(
                "SELECT source, status, SUM(event_count) as total_events "
                "FROM collection_status WHERE run_id=? GROUP BY source, status",
                (run_id,),
            ).fetchall()
            evidence_count = conn.execute(
                "SELECT COUNT(*) as cnt FROM evidence_registry WHERE run_id=?",
                (run_id,),
            ).fetchone()

        return {
            "run": run,
            "test_results": {row["pass_fail"]: row["cnt"] for row in test_counts},
            "collection": [dict(r) for r in collection_counts],
            "evidence_file_count": evidence_count["cnt"] if evidence_count else 0,
        }
