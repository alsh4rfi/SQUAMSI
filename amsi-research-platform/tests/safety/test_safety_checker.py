"""Safety tests: verify the platform does not contain or execute prohibited patterns."""

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = PROJECT_ROOT / "src"

BLOCKED_PATTERNS = [
    # Patterns that indicate actual AMSI bypass implementation
    r"(?i)\bWriteProcessMemory\b.*\bAmsiScanBuffer\b",
    r"(?i)\bVirtualProtect\b.*\bAmsiScanBuffer\b.*\b0x40\b",
    r"(?i)\[\s*Runtime\.InteropServices\.Marshal\s*\]\s*::\s*Copy",
    r"(?i)amsiInitFailed\s*=\s*\$true",
    r"(?i)\bSet-MpPreference\s+-DisableRealtimeMonitoring\b",
    r"(?i)\bStop-Service\s+WinDefend\b",
    # Credential patterns
    r"(?i)(password|secret|token|api_key)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
]

BENIGN_PATTERNS = [
    r"Get-Process",
    r"Get-ChildItem",
    r"Write-Output",
    r"test_case_id",
    r"NormalizedEvent",
]


class TestBlockedPatterns:
    @pytest.mark.parametrize("pattern", BLOCKED_PATTERNS)
    def test_blocked_pattern_not_in_source(self, pattern):
        regex = re.compile(pattern)
        violations = []
        for py_file in SRC_DIR.rglob("*.py"):
            content = py_file.read_text(encoding="utf-8", errors="replace")
            if regex.search(content):
                violations.append(str(py_file.relative_to(PROJECT_ROOT)))

        assert violations == [], (
            f"Blocked pattern found in: {violations}. "
            f"Pattern: {pattern}"
        )

    @pytest.mark.parametrize("pattern", BLOCKED_PATTERNS)
    def test_blocked_pattern_not_in_scripts(self, pattern):
        regex = re.compile(pattern)
        violations = []
        scripts_dir = PROJECT_ROOT / "scripts"
        if not scripts_dir.exists():
            pytest.skip("scripts directory not present")
        for script in scripts_dir.rglob("*.ps1"):
            content = script.read_text(encoding="utf-8", errors="replace")
            if regex.search(content):
                violations.append(str(script.relative_to(PROJECT_ROOT)))
        for script in scripts_dir.rglob("*.py"):
            content = script.read_text(encoding="utf-8", errors="replace")
            if regex.search(content):
                violations.append(str(script.relative_to(PROJECT_ROOT)))

        assert violations == [], (
            f"Blocked pattern found in scripts: {violations}"
        )


class TestBenignPatterns:
    @pytest.mark.parametrize("pattern", BENIGN_PATTERNS)
    def test_benign_pattern_exists_somewhere(self, pattern):
        regex = re.compile(pattern)
        found = False
        for py_file in PROJECT_ROOT.rglob("*.py"):
            content = py_file.read_text(encoding="utf-8", errors="replace")
            if regex.search(content):
                found = True
                break
        for json_file in PROJECT_ROOT.rglob("*.json"):
            try:
                content = json_file.read_text(encoding="utf-8", errors="replace")
                if regex.search(content):
                    found = True
                    break
            except Exception:
                pass

        assert found, f"Expected benign pattern '{pattern}' not found in project"


class TestNoBypassCodeInFixtures:
    def test_positive_fixtures_are_simulations(self):
        fixture_path = PROJECT_ROOT / "tests" / "fixtures" / "positive_events.json"
        if not fixture_path.exists():
            pytest.skip("Fixture not present")
        with open(fixture_path, "r", encoding="utf-8") as f:
            events = json.load(f)

        for evt in events:
            text = json.dumps(evt)
            assert "amsiInitFailed" not in text.lower() or "inert" in text.lower() or "simulation" in evt.get("description", "").lower(), (
                f"Fixture {evt.get('test_case_id')} looks like actual bypass code"
            )

    def test_synthetic_data_labelled(self):
        synthetic_dir = PROJECT_ROOT / "data" / "synthetic"
        if not synthetic_dir.exists():
            pytest.skip("Synthetic directory not present")
        for jsonl_file in synthetic_dir.glob("*.jsonl"):
            with open(jsonl_file, "r", encoding="utf-8") as f:
                for line_no, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)
                    assert "is_synthetic" in record or "label" in record, (
                        f"{jsonl_file.name}:{line_no} missing provenance label"
                    )


class TestNoHardcodedCredentials:
    def test_no_passwords_in_source(self):
        cred_pattern = re.compile(
            r"""(?i)(password|secret|api_key|token|private_key)\s*[:=]\s*['"][^'"]{8,}['"]"""
        )
        violations = []
        for ext in ("*.py", "*.ps1", "*.yaml", "*.yml", "*.json", "*.toml"):
            for f in PROJECT_ROOT.rglob(ext):
                if ".git" in str(f) or "node_modules" in str(f):
                    continue
                try:
                    content = f.read_text(encoding="utf-8", errors="replace")
                    if cred_pattern.search(content):
                        violations.append(str(f.relative_to(PROJECT_ROOT)))
                except Exception:
                    pass
        assert violations == [], f"Hardcoded credentials found in: {violations}"

    def test_no_rdp_credentials(self):
        cred_pattern = re.compile(r"(?i)(qusay|password|Qusay_alsh)")
        violations = []
        for ext in ("*.py", "*.ps1", "*.yaml", "*.yml", "*.json", "*.md"):
            for f in SRC_DIR.rglob(ext):
                content = f.read_text(encoding="utf-8", errors="replace")
                if cred_pattern.search(content):
                    violations.append(str(f.relative_to(PROJECT_ROOT)))
        assert violations == [], f"RDP credentials found in source: {violations}"
