"""Python wrapper for the preflight check — calls the PS1 script or falls back to the Python module."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PS1_SCRIPT = SCRIPT_DIR / "run_preflight.ps1"


def run_ps1(output_path: Path | None = None) -> dict | None:
    """Execute the PowerShell preflight script and return parsed JSON."""
    if not PS1_SCRIPT.exists():
        return None

    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-File", str(PS1_SCRIPT),
    ]
    if output_path:
        cmd.extend(["-OutputPath", str(output_path)])

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120
        )
        if result.returncode == 0 and result.stdout.strip():
            return json.loads(result.stdout.strip())
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        print(f"PS1 preflight failed: {exc}", file=sys.stderr)

    if output_path and output_path.exists():
        try:
            return json.loads(output_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass

    return None


def run_python(output_dir: Path | None = None) -> dict:
    """Run the Python-based preflight checker directly."""
    sys.path.insert(0, str(SCRIPT_DIR.parent.parent / "src"))
    from discovery.preflight import PreflightChecker

    checker = PreflightChecker()
    if output_dir:
        checker.save_manifest(output_dir)
    return checker.run_all()


def main() -> None:
    output_dir = Path("results")
    output_dir.mkdir(parents=True, exist_ok=True)

    print("Attempting PowerShell preflight script...")
    manifest = run_ps1()

    if manifest:
        print("PowerShell preflight succeeded.")
    else:
        print("PowerShell script unavailable or failed; falling back to Python module.")
        manifest = run_python(output_dir)

    print(json.dumps(manifest, indent=2, default=str))

    sys.path.insert(0, str(SCRIPT_DIR.parent.parent / "src"))
    from discovery.capability import CapabilityReport

    report = CapabilityReport(manifest)
    summary = report.summary()
    print("\n=== Capability Summary ===")
    print(json.dumps(summary, indent=2, default=str))


if __name__ == "__main__":
    main()
