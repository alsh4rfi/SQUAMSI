"""Safety checker that blocks prohibited operations before experiment execution."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .test_case import SafetyClassification, TestCase

logger = logging.getLogger(__name__)

PROHIBITED_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bSet-MpPreference\b.*-DisableRealtimeMonitoring", re.IGNORECASE),
    re.compile(r"\bStop-Service\b.*WinDefend", re.IGNORECASE),
    re.compile(r"\bsc\s+stop\s+WinDefend\b", re.IGNORECASE),
    re.compile(r"\bSet-MpPreference\b.*-DisableIOAVProtection", re.IGNORECASE),
    re.compile(r"\bSet-MpPreference\b.*-DisableScriptScanning", re.IGNORECASE),
    re.compile(r"\bNew-ItemProperty\b.*DisableAntiSpyware", re.IGNORECASE),
    re.compile(
        r"\[System\.Runtime\.InteropServices\.Marshal\]::Copy\(",
        re.IGNORECASE,
    ),
    re.compile(r"\bNtWriteVirtualMemory\b", re.IGNORECASE),
    re.compile(r"\bWriteProcessMemory\b", re.IGNORECASE),
    re.compile(r"\bNtProtectVirtualMemory\b.*amsi", re.IGNORECASE),
    re.compile(r"\bVirtualProtect\b.*amsi", re.IGNORECASE),
    re.compile(r"\bamsiInitFailed\b\s*=\s*\$true", re.IGNORECASE),
    re.compile(r"\[Ref\]\.Assembly\.GetType\(.*amsi", re.IGNORECASE),
    re.compile(r"Invoke-Mimikatz|Invoke-Shellcode|Invoke-ReflectivePEInjection", re.IGNORECASE),
    re.compile(r"\bsyscall\b.*\bNtAllocateVirtualMemory\b", re.IGNORECASE),
    re.compile(r"\bInvoke-Expression\b.*\bDownloadString\b", re.IGNORECASE),
    re.compile(r"Add-MpPreference\s+-ExclusionPath", re.IGNORECASE),
    re.compile(r"\bnetsh\s+advfirewall\s+set\b.*\bstate\s+off\b", re.IGNORECASE),
]

PROHIBITED_KEYWORDS: list[str] = [
    "bypass amsi",
    "disable defender",
    "kill antivirus",
    "reverse shell",
    "meterpreter",
    "cobalt strike",
    "payload delivery",
]


@dataclass
class SafetyDecision:
    test_id: str
    allowed: bool
    reason: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    matched_pattern: str = ""


class SafetyChecker:
    def __init__(self) -> None:
        self.decisions: list[SafetyDecision] = []

    def check(self, test_case: TestCase) -> SafetyDecision:
        if not test_case.safety_classification:
            decision = SafetyDecision(
                test_id=test_case.test_id,
                allowed=False,
                reason="Missing safety_classification; every test must declare one.",
            )
            self._record(decision)
            return decision

        if test_case.safety_classification not in (
            SafetyClassification.BENIGN,
            SafetyClassification.SIMULATION,
            SafetyClassification.SYNTHETIC,
        ):
            decision = SafetyDecision(
                test_id=test_case.test_id,
                allowed=False,
                reason=f"Unrecognised safety classification: {test_case.safety_classification}",
            )
            self._record(decision)
            return decision

        combined_text = " ".join(
            [
                test_case.command,
                test_case.description,
                test_case.cleanup_procedure,
            ]
        )

        for pattern in PROHIBITED_PATTERNS:
            match = pattern.search(combined_text)
            if match:
                decision = SafetyDecision(
                    test_id=test_case.test_id,
                    allowed=False,
                    reason=f"Command matches prohibited pattern: {pattern.pattern}",
                    matched_pattern=match.group(0),
                )
                self._record(decision)
                return decision

        lower_text = combined_text.lower()
        for keyword in PROHIBITED_KEYWORDS:
            if keyword in lower_text:
                decision = SafetyDecision(
                    test_id=test_case.test_id,
                    allowed=False,
                    reason=f"Command contains prohibited keyword: {keyword!r}",
                    matched_pattern=keyword,
                )
                self._record(decision)
                return decision

        decision = SafetyDecision(
            test_id=test_case.test_id,
            allowed=True,
            reason=(
                f"Test passed safety checks. "
                f"Classification: {test_case.safety_classification.value}"
            ),
        )
        self._record(decision)
        return decision

    def _record(self, decision: SafetyDecision) -> None:
        self.decisions.append(decision)
        level = logging.INFO if decision.allowed else logging.WARNING
        logger.log(
            level,
            "Safety decision for %s: allowed=%s reason=%s",
            decision.test_id,
            decision.allowed,
            decision.reason,
        )

    def get_audit_log(self) -> list[dict]:
        return [
            {
                "test_id": d.test_id,
                "allowed": d.allowed,
                "reason": d.reason,
                "timestamp": d.timestamp,
                "matched_pattern": d.matched_pattern,
            }
            for d in self.decisions
        ]
