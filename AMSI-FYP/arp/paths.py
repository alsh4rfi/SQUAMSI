"""Filesystem locations. Override the root with ARP_ROOT (used by tests)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Paths:
    root: Path

    @property
    def data(self) -> Path:
        return self.root / "data"

    @property
    def db(self) -> Path:
        return self.data / "platform.sqlite"

    @property
    def runs(self) -> Path:
        """Raw lab-collected run directories (read-only inputs)."""
        return self.root / "results" / "amsi-research-output"

    @property
    def derived(self) -> Path:
        """Outputs the platform writes: emulated runs, evidence packages, reports."""
        return self.root / "results" / "platform"

    @property
    def evidence(self) -> Path:
        return self.derived / "evidence"

    @property
    def generated_reports(self) -> Path:
        return self.derived / "reports"

    @property
    def sigma(self) -> Path:
        return self.root / "detection-rules" / "sigma"

    @property
    def conversions(self) -> Path:
        return self.root / "detection-rules" / "converted"

    @property
    def config(self) -> Path:
        return self.root / "config"

    def rel(self, p: Path) -> str:
        try:
            return p.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return p.as_posix()


def get_paths(root: str | os.PathLike | None = None) -> Paths:
    r = Path(root) if root else Path(os.environ.get("ARP_ROOT", _DEFAULT_ROOT))
    return Paths(r)
