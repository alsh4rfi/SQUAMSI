"""Unit tests for storage: EvidenceStore and MetadataStore."""

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from storage.evidence import EvidenceStore
from storage.metadata import MetadataStore
from normalisation.schema import NormalizedEvent


class TestEvidenceStoreRawEvents:
    def test_store_and_load_roundtrip(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        records = [
            {"event_id": "evt-001", "source": "test", "value": 42},
            {"event_id": "evt-002", "source": "test", "value": 99},
        ]
        manifest = store.store_raw_events(records, run_id="run-001", source="test")
        assert manifest.event_count == 2
        assert manifest.sha256 != ""

        loaded = store.load_raw_events(Path(manifest.file_path))
        assert len(loaded) == 2
        assert loaded[0]["event_id"] == "evt-001"
        assert loaded[1]["value"] == 99

    def test_empty_list(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        manifest = store.store_raw_events([], run_id="run-001", source="test")
        assert manifest.event_count == 0

    def test_preserves_unicode(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        records = [{"name": "Tést → data"}]
        manifest = store.store_raw_events(records, run_id="run-001", source="test")
        loaded = store.load_raw_events(Path(manifest.file_path))
        assert loaded[0]["name"] == "Tést → data"


class TestEvidenceStoreNormalizedEvents:
    def test_store_and_load_normalized(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        events = [
            NormalizedEvent(
                run_id="run-001",
                timestamp_utc="2026-10-20T10:15:30+00:00",
                host_id="TESTLAB-PC",
                source="eventlog",
                event_code=4104,
                process_id=5432,
            ),
        ]
        manifest = store.store_normalized_events(events, run_id="run-001")
        assert manifest.event_count == 1

        loaded = store.load_normalized_events(Path(manifest.file_path))
        assert len(loaded) == 1
        assert loaded[0].event_code == 4104


class TestIntegrity:
    def test_verify_correct(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        records = [{"a": 1}, {"b": 2}]
        manifest = store.store_raw_events(records, run_id="run-001", source="test")
        assert store.verify_integrity(manifest) is True

    def test_verify_tampered(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        records = [{"a": 1}]
        manifest = store.store_raw_events(records, run_id="run-001", source="test")

        with open(manifest.file_path, "a", encoding="utf-8") as f:
            f.write('{"tampered": true}\n')
        assert store.verify_integrity(manifest) is False


class TestFileManagement:
    def test_list_raw_files(self, tmp_evidence_dir):
        store = EvidenceStore(base_dir=tmp_evidence_dir)
        store.store_raw_events([{"a": 1}], run_id="run-001", source="test")
        store.store_raw_events([{"b": 2}], run_id="run-002", source="test")

        all_files = store.list_raw_files()
        assert len(all_files) >= 2

        run1_files = store.list_raw_files(run_id="run-001")
        assert len(run1_files) >= 1


class TestMetadataStore:
    def test_create_and_complete_run(self, tmp_evidence_dir):
        db_path = tmp_evidence_dir / "metadata.db"
        meta = MetadataStore(db_path)
        meta.create_run("run-001", host_id="TESTLAB-PC")
        meta.complete_run("run-001", status="completed")
        summary = meta.get_run_summary("run-001")
        assert summary is not None
        assert summary["run"]["run_id"] == "run-001"
        assert summary["run"]["status"] == "completed"

    def test_record_test_result(self, tmp_evidence_dir):
        db_path = tmp_evidence_dir / "metadata.db"
        meta = MetadataStore(db_path)
        meta.create_run("run-001", host_id="TESTLAB-PC")
        meta.record_test_result(
            run_id="run-001",
            test_case_id="SIM-001",
            status="passed",
            event_count=5,
        )
        results = meta.get_test_results("run-001")
        assert len(results) == 1
        assert results[0]["test_case_id"] == "SIM-001"

    def test_register_evidence(self, tmp_evidence_dir):
        db_path = tmp_evidence_dir / "metadata.db"
        meta = MetadataStore(db_path)
        meta.create_run("run-001", host_id="TESTLAB-PC")
        meta.register_evidence(
            run_id="run-001",
            file_path="data/test.jsonl",
            file_type="jsonl",
            sha256="abc123",
            event_count=10,
        )
        files = meta.get_evidence_files("run-001")
        assert len(files) == 1
        assert files[0]["file_path"] == "data/test.jsonl"
