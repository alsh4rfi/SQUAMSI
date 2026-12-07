"""Create a reproducible evidence bundle for an experiment run.

The bundle is a timestamped ZIP containing:
- Raw event data (JSONL)
- Normalised events (JSONL)
- Results and metrics (JSON)
- Charts (PNG)
- Environment snapshot (JSON)
- A manifest with SHA-256 checksums for every included file
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


class EvidenceBundler:
    """Collect evidence files and produce a checksummed ZIP."""

    def __init__(
        self,
        run_id: str,
        timestamp: Optional[datetime] = None,
        environment: Optional[dict[str, Any]] = None,
    ) -> None:
        self.run_id = run_id
        self.timestamp = timestamp or datetime.now(tz=timezone.utc)
        self.environment = environment or {}
        self._files: list[tuple[str, Path]] = []
        self._json_blobs: list[tuple[str, Any]] = []

    def add_file(self, archive_path: str, local_path: Path | str) -> None:
        p = Path(local_path)
        if p.exists():
            self._files.append((archive_path, p))

    def add_json(self, archive_path: str, data: Any) -> None:
        self._json_blobs.append((archive_path, data))

    def add_directory(self, archive_prefix: str, local_dir: Path | str, glob: str = "*") -> None:
        d = Path(local_dir)
        if d.is_dir():
            for f in sorted(d.glob(glob)):
                if f.is_file():
                    self._files.append((f"{archive_prefix}/{f.name}", f))

    @staticmethod
    def _sha256(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def build(self, output_dir: str | Path) -> Path:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)

        ts = self.timestamp.strftime("%Y%m%dT%H%M%SZ")
        zip_name = f"evidence_{self.run_id}_{ts}.zip"
        zip_path = out / zip_name

        manifest: dict[str, dict[str, str]] = {}

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            env_bytes = json.dumps(self.environment, indent=2, default=str).encode("utf-8")
            zf.writestr("environment.json", env_bytes)
            manifest["environment.json"] = {
                "sha256": self._sha256(env_bytes),
                "size_bytes": str(len(env_bytes)),
            }

            for arc_path, local_path in self._files:
                data = local_path.read_bytes()
                zf.writestr(arc_path, data)
                manifest[arc_path] = {
                    "sha256": self._sha256(data),
                    "size_bytes": str(len(data)),
                    "source": str(local_path),
                }

            for arc_path, blob in self._json_blobs:
                data = json.dumps(blob, indent=2, default=str).encode("utf-8")
                zf.writestr(arc_path, data)
                manifest[arc_path] = {
                    "sha256": self._sha256(data),
                    "size_bytes": str(len(data)),
                }

            manifest_entry = {
                "run_id": self.run_id,
                "created_utc": self.timestamp.isoformat() + "Z",
                "file_count": len(manifest),
                "files": manifest,
            }
            manifest_bytes = json.dumps(manifest_entry, indent=2).encode("utf-8")
            zf.writestr("MANIFEST.json", manifest_bytes)

        return zip_path
