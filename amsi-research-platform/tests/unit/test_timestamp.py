"""Unit tests for timestamp normalisation utilities."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from normalisation.timestamp import TimestampNormalizer


@pytest.fixture
def tn():
    return TimestampNormalizer()


class TestISO8601Parsing:
    def test_basic_utc(self, tn):
        result = tn.normalize("2026-10-20T10:15:30Z")
        assert result is not None
        assert "2026-10-20" in result
        assert "10:15:30" in result

    def test_utc_with_milliseconds(self, tn):
        result = tn.normalize("2026-10-20T10:15:30.123Z")
        assert result is not None
        assert "10:15:30" in result

    def test_utc_with_microseconds(self, tn):
        result = tn.normalize("2026-10-20T10:15:30.123456Z")
        assert result is not None
        assert "10:15:30" in result

    def test_windows_7_digit_fractional(self, tn):
        result = tn.normalize("2026-10-20T10:15:30.1234567Z")
        assert result is not None
        assert result.startswith("2026-10-20")

    def test_positive_offset(self, tn):
        result = tn.normalize("2026-10-20T14:15:30+04:00")
        assert result is not None
        assert "10:15:30" in result

    def test_negative_offset(self, tn):
        result = tn.normalize("2026-10-20T05:15:30-05:00")
        assert result is not None
        assert "10:15:30" in result

    def test_no_timezone_treated_as_utc(self, tn):
        result = tn.normalize("2026-10-20T10:15:30")
        assert result is not None
        assert "10:15:30" in result


class TestSysmonTimestampFormat:
    def test_sysmon_space_separated(self, tn):
        result = tn.normalize("2026-10-20 10:15:30.000")
        assert result is not None
        assert "2026-10-20" in result
        assert "10:15:30" in result

    def test_sysmon_no_fractional(self, tn):
        result = tn.normalize("2026-10-20 10:15:30")
        assert result is not None
        assert "10:15:30" in result


class TestWindowsFILETIME:
    def test_known_filetime(self, tn):
        filetime_val = 134369649300000000
        result = tn.normalize(str(filetime_val))
        assert result is not None
        assert "2026-10-20" in result

    def test_zero_filetime(self, tn):
        result = tn.normalize("0000000000000000")
        assert result is not None
        assert "1601-01-01" in result


class TestInvalidTimestamps:
    def test_empty_string(self, tn):
        result = tn.normalize("")
        assert result is None

    def test_garbage_string(self, tn):
        result = tn.normalize("not-a-timestamp")
        assert result is None

    def test_none_returns_none(self, tn):
        result = tn.normalize(None)
        assert result is None

    def test_partial_date(self, tn):
        result = tn.normalize("2026-10")
        assert result is None


class TestClockSkew:
    def test_skew_applied(self):
        tn = TimestampNormalizer()
        tn.record_skew("host-a", "host-b", 5.0, confidence="measured")
        result_a = tn.normalize("2026-10-20T10:15:30Z", source_host="host-a")
        result_no_skew = tn.normalize("2026-10-20T10:15:30Z", source_host=None)
        assert result_a is not None
        assert result_no_skew is not None
        assert result_a != result_no_skew
