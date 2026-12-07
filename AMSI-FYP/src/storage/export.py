"""Exporters: CSV, JSONL, and evidence bundle exports."""

from __future__ import annotations

import csv
import json
import os
import zipfile
from dataclasses import asdict
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Optional

from normalisation.schema import NormalizedEvent


class CSVExporter:
    """Export normalized events or analysis results to CSV."""

    @staticmethod
    def export_events(events: list[NormalizedEvent], output_path: Path,
                      fields: Optional[list[str]] = None) -> Path:
        if not events:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text("", encoding="utf-8")
            return output_path

        if fields is None:
            fields = list(events[0].to_dict().keys())

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for evt in events:
                row = evt.to_dict()
                for key in row:
                    if isinstance(row[key], (list, dict)):
                        row[key] = json.dumps(row[key], default=str)
                writer.writerow(row)
        return output_path

    @staticmethod
    def export_dicts(data: list[dict[str, Any]], output_path: Path,
                     fields: Optional[list[str]] = None) -> Path:
        if not data:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text("", encoding="utf-8")
            return output_path

        if fields is None:
            all_keys: list[str] = []
            seen: set[str] = set()
            for row in data:
                for k in row:
                    if k not in seen:
                        all_keys.append(k)
                        seen.add(k)
            fields = all_keys

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in data:
                sanitized = {}
                for k, v in row.items():
                    if isinstance(v, (list, dict, set)):
                        sanitized[k] = json.dumps(v, default=str)
                    else:
                        sanitized[k] = v
                writer.writerow(sanitized)
        return output_path


class JSONLExporter:
    """Export data to JSONL format."""

    @staticmethod
    def export_events(events: list[NormalizedEvent], output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            for evt in events:
                f.write(evt.to_json() + "\n")
        return output_path

    @staticmethod
    def export_dicts(data: list[dict[str, Any]], output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            for row in data:
                f.write(json.dumps(row, default=str, ensure_ascii=False) + "\n")
        return output_path


class EvidenceBundleExporter:
    """Export a complete evidence bundle as a ZIP archive with manifest."""

    @staticmethod
    def export_bundle(
        run_id: str,
        output_path: Path,
        raw_files: Optional[list[Path]] = None,
        normalized_files: Optional[list[Path]] = None,
        result_files: Optional[list[Path]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Path:
        """Create a ZIP evidence bundle containing all files for a run."""
        output_path.parent.mkdir(parents=True, exist_ok=True)

        manifest = {
            "run_id": run_id,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "contents": {
                "raw": [],
                "normalized": [],
                "results": [],
            },
            "metadata": metadata or {},
        }

        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for file_list, category in [
                (raw_files or [], "raw"),
                (normalized_files or [], "normalized"),
                (result_files or [], "results"),
            ]:
                for fpath in file_list:
                    if fpath.exists():
                        arcname = f"{category}/{fpath.name}"
                        zf.write(fpath, arcname)
                        manifest["contents"][category].append({
                            "filename": fpath.name,
                            "archive_path": arcname,
                            "size_bytes": fpath.stat().st_size,
                        })

            manifest_json = json.dumps(manifest, indent=2, default=str)
            zf.writestr("manifest.json", manifest_json)

        return output_path
