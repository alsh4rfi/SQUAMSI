"""Timestamp normalisation for Windows telemetry events."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Optional


# Windows FILETIME epoch: 1601-01-01
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FILETIME_TICKS_PER_SECOND = 10_000_000

# Common Windows timestamp patterns
_PATTERNS = [
    # ISO 8601 with timezone
    (re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"), "iso8601"),
    # ISO 8601 without timezone
    (re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$"), "iso8601_naive"),
    # Windows Event Log format: yyyy-MM-dd HH:mm:ss
    (re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$"), "datetime_naive"),
    # FILETIME as integer (100-nanosecond intervals since 1601-01-01)
    (re.compile(r"^\d{16,18}$"), "filetime"),
    # Unix epoch (seconds)
    (re.compile(r"^\d{10}(\.\d+)?$"), "unix_epoch"),
    # US date format: MM/dd/yyyy HH:mm:ss
    (re.compile(r"^\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}( [AP]M)?$"), "us_datetime"),
]


@dataclass
class ClockSkewRecord:
    """Records observed clock skew between two hosts or sources."""
    host_a: str
    host_b: str
    estimated_skew_seconds: float
    confidence: str  # "measured", "estimated", "unknown"
    measured_at: str = ""


@dataclass
class TimestampNormalizer:
    """Parses various Windows timestamp formats and converts to UTC ISO 8601."""

    assume_utc_when_naive: bool = True
    skew_records: list[ClockSkewRecord] = field(default_factory=list)
    parse_failures: list[dict] = field(default_factory=list)

    def normalize(self, raw_value: str, source_host: Optional[str] = None) -> Optional[str]:
        """Parse a timestamp string and return UTC ISO 8601, or None on failure."""
        if not raw_value or not raw_value.strip():
            return None

        raw_value = raw_value.strip()
        dt = self._parse(raw_value)

        if dt is None:
            self.parse_failures.append({
                "raw_value": raw_value,
                "source_host": source_host,
            })
            return None

        if dt.tzinfo is None:
            if self.assume_utc_when_naive:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                self.parse_failures.append({
                    "raw_value": raw_value,
                    "source_host": source_host,
                    "reason": "naive timestamp and assume_utc_when_naive is False",
                })
                return None
        else:
            dt = dt.astimezone(timezone.utc)

        skew = self._get_skew(source_host)
        if skew is not None:
            dt = dt - timedelta(seconds=skew)

        return dt.isoformat()

    def record_skew(self, host_a: str, host_b: str, skew_seconds: float,
                    confidence: str = "measured") -> None:
        self.skew_records.append(ClockSkewRecord(
            host_a=host_a,
            host_b=host_b,
            estimated_skew_seconds=skew_seconds,
            confidence=confidence,
            measured_at=datetime.now(timezone.utc).isoformat(),
        ))

    def _get_skew(self, host: Optional[str]) -> Optional[float]:
        if host is None:
            return None
        for rec in reversed(self.skew_records):
            if rec.host_a == host or rec.host_b == host:
                sign = 1.0 if rec.host_a == host else -1.0
                return sign * rec.estimated_skew_seconds
        return None

    def _parse(self, raw: str) -> Optional[datetime]:
        for pattern, fmt_type in _PATTERNS:
            if pattern.match(raw):
                return self._parse_by_type(raw, fmt_type)

        # Fallback: try fromisoformat directly
        try:
            return datetime.fromisoformat(raw)
        except (ValueError, TypeError):
            pass
        return None

    def _parse_by_type(self, raw: str, fmt_type: str) -> Optional[datetime]:
        try:
            if fmt_type == "iso8601":
                if raw.endswith("Z"):
                    raw = raw[:-1] + "+00:00"
                return datetime.fromisoformat(raw)

            if fmt_type == "iso8601_naive":
                return datetime.fromisoformat(raw)

            if fmt_type == "datetime_naive":
                return datetime.fromisoformat(raw.replace(" ", "T"))

            if fmt_type == "filetime":
                ticks = int(raw)
                seconds = ticks / _FILETIME_TICKS_PER_SECOND
                return _FILETIME_EPOCH + timedelta(seconds=seconds)

            if fmt_type == "unix_epoch":
                return datetime.fromtimestamp(float(raw), tz=timezone.utc)

            if fmt_type == "us_datetime":
                for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
                    try:
                        return datetime.strptime(raw, fmt)
                    except ValueError:
                        continue
                return None

        except (ValueError, OverflowError, OSError):
            return None
        return None
