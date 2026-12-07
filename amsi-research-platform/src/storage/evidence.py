"""Evidence store: immutable storage for raw and normalized events."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from normalisation.schema import NormalizedEvent, SCHEMA_VERSION


@dataclass
class EvidenceManifest:
    file_path: str
    sha256: str
    event_count: int
    source: str
    run_id: str
    created_utc: str
    collector_version: str = ""
    schema_version: str = SCHEMA_VERSION


@dataclass
class EvidenceStore:
    """Append-only JSONL evidence store with checksums and provenance."""

    base_dir: Path = field(default_factory=lambda: Path("data"))
    raw_dir_name: str = "raw"
    normalized_dir_name: str = "normalized"
    collector_version: str = "1.0.0"
    manifests: list[EvidenceManifest] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.base_dir = Path(self.base_dir)
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.normalized_dir.mkdir(parents=True, exist_ok=True)

    @property
    def raw_dir(self) -> Path:
        return self.base_dir / self.raw_dir_name

    @property
    def normalized_dir(self) -> Path:
        return self.base_dir / self.normalized_dir_name

    def store_raw_events(self, events: list[dict[str, Any]], run_id: str,
                         source: str, suffix: str = "") -> EvidenceManifest:
        """Store raw events as an immutable JSONL file. Never overwrites."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"{run_id}_{source}_{ts}"
        if suffix:
            filename += f"_{suffix}"
        filename += ".jsonl"
        filepath = self.raw_dir / filename

        if filepath.exists():
            filename = f"{run_id}_{source}_{ts}_{uuid.uuid4().hex[:8]}.jsonl"
            filepath = self.raw_dir / filename

        sha = hashlib.sha256()
        count = 0
        with open(filepath, "w", encoding="utf-8") as f:
            for event in events:
                line = json.dumps(event, default=str, ensure_ascii=False)
                f.write(line + "\n")
                sha.update(line.encode("utf-8"))
                count += 1

        manifest = EvidenceManifest(
            file_path=str(filepath),
            sha256=sha.hexdigest(),
            event_count=count,
            source=source,
            run_id=run_id,
            created_utc=datetime.now(timezone.utc).isoformat(),
            collector_version=self.collector_version,
            schema_version=SCHEMA_VERSION,
        )
        self.manifests.append(manifest)
        self._write_manifest(filepath, manifest)
        return manifest

    def store_normalized_events(self, events: list[NormalizedEvent], run_id: str,
                                source: str = "mixed") -> EvidenceManifest:
        """Store normalized events as JSONL. Never overwrites."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"{run_id}_normalized_{source}_{ts}.jsonl"
        filepath = self.normalized_dir / filename

        if filepath.exists():
            filename = f"{run_id}_normalized_{source}_{ts}_{uuid.uuid4().hex[:8]}.jsonl"
            filepath = self.normalized_dir / filename

        sha = hashlib.sha256()
        count = 0
        with open(filepath, "w", encoding="utf-8") as f:
            for event in events:
                line = event.to_json()
                f.write(line + "\n")
                sha.update(line.encode("utf-8"))
                count += 1

        manifest = EvidenceManifest(
            file_path=str(filepath),
            sha256=sha.hexdigest(),
            event_count=count,
            source=source,
            run_id=run_id,
            created_utc=datetime.now(timezone.utc).isoformat(),
            collector_version=self.collector_version,
            schema_version=SCHEMA_VERSION,
        )
        self.manifests.append(manifest)
        self._write_manifest(filepath, manifest)
        return manifest

    def verify_integrity(self, manifest: EvidenceManifest) -> bool:
        """Verify that a stored file matches its recorded checksum."""
        filepath = Path(manifest.file_path)
        if not filepath.exists():
            return False
        sha = hashlib.sha256()
        count = 0
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                sha.update(line.rstrip("\n").encode("utf-8"))
                count += 1
        return sha.hexdigest() == manifest.sha256 and count == manifest.event_count

    def load_raw_events(self, filepath: Path) -> list[dict[str, Any]]:
        events = []
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        return events

    def load_normalized_events(self, filepath: Path) -> list[NormalizedEvent]:
        events = []
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    events.append(NormalizedEvent.from_json(line))
        return events

    def list_raw_files(self, run_id: Optional[str] = None) -> list[Path]:
        files = sorted(self.raw_dir.glob("*.jsonl"))
        if run_id:
            files = [f for f in files if f.name.startswith(run_id)]
        return files

    def list_normalized_files(self, run_id: Optional[str] = None) -> list[Path]:
        files = sorted(self.normalized_dir.glob("*.jsonl"))
        if run_id:
            files = [f for f in files if f.name.startswith(run_id)]
        return files

    def _write_manifest(self, evidence_path: Path, manifest: EvidenceManifest) -> None:
        manifest_path = evidence_path.with_suffix(".manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(asdict(manifest), f, indent=2, default=str)
