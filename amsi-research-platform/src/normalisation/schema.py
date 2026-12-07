"""Normalized event schema for the AMSI research telemetry pipeline."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


SCHEMA_VERSION = "1.0.0"


class CollectionStatus(str, Enum):
    COLLECTED = "collected"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    PARTIAL = "partial"


class FieldPresence(str, Enum):
    """Distinguishes absent (never provided), unknown (provided but indeterminate), and empty."""
    ABSENT = "__absent__"
    UNKNOWN = "__unknown__"


VALID_SOURCES = frozenset({
    "eventlog", "etw", "sysmon", "defender", "powershell", "synthetic", "manual",
})

VALID_SEVERITIES = frozenset({
    "informational", "low", "medium", "high", "critical",
})


@dataclass
class NormalizedEvent:
    """A single normalized telemetry event.

    Optional fields use ``None`` to mean *absent* (the source never supplied
    the field) and the sentinel string ``FieldPresence.UNKNOWN`` to mean
    *present but indeterminate*.  An empty string is a genuine empty value.
    """

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    run_id: str = ""
    test_case_id: Optional[str] = None
    timestamp_utc: str = ""
    host_id: str = ""
    source: str = ""
    provider: str = ""
    channel: str = ""
    event_code: Optional[int] = None
    process_id: Optional[int] = None
    parent_process_id: Optional[int] = None
    image_name: Optional[str] = None
    user_context: Optional[str] = None
    severity: Optional[str] = None
    indicator_tags: list[str] = field(default_factory=list)
    raw_event_reference: Optional[str] = None
    collection_status: str = CollectionStatus.COLLECTED.value
    is_synthetic: bool = False
    schema_version: str = SCHEMA_VERSION
    extra: dict[str, Any] = field(default_factory=dict)

    # --- validation -----------------------------------------------------------

    def validate(self) -> list[str]:
        """Return a list of validation error messages (empty == valid)."""
        errors: list[str] = []
        if not self.run_id:
            errors.append("run_id is required")
        if not self.timestamp_utc:
            errors.append("timestamp_utc is required")
        if not self.host_id:
            errors.append("host_id is required")
        if not self.source:
            errors.append("source is required")
        if self.source and self.source not in VALID_SOURCES:
            errors.append(f"source '{self.source}' not in {sorted(VALID_SOURCES)}")
        if self.severity is not None and self.severity not in VALID_SEVERITIES and self.severity != FieldPresence.UNKNOWN:
            errors.append(f"severity '{self.severity}' not in {sorted(VALID_SEVERITIES)}")
        if self.collection_status not in {s.value for s in CollectionStatus}:
            errors.append(f"collection_status '{self.collection_status}' invalid")

        if self.timestamp_utc:
            try:
                dt = datetime.fromisoformat(self.timestamp_utc)
                if dt.tzinfo is None:
                    errors.append("timestamp_utc should include timezone info")
            except ValueError:
                errors.append(f"timestamp_utc '{self.timestamp_utc}' is not valid ISO 8601")

        if self.event_code is not None and not isinstance(self.event_code, int):
            errors.append("event_code must be an integer or None")
        if self.process_id is not None and not isinstance(self.process_id, int):
            errors.append("process_id must be an integer or None")
        return errors

    @property
    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    # --- serialization --------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["schema_version"] = self.schema_version
        return d

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), default=str, **kwargs)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NormalizedEvent:
        known_fields = {f.name for f in cls.__dataclass_fields__.values()}
        init_kwargs: dict[str, Any] = {}
        extra: dict[str, Any] = {}
        for k, v in data.items():
            if k in known_fields:
                init_kwargs[k] = v
            else:
                extra[k] = v
        if extra:
            init_kwargs.setdefault("extra", {}).update(extra)
        return cls(**init_kwargs)

    @classmethod
    def from_json(cls, raw: str) -> NormalizedEvent:
        return cls.from_dict(json.loads(raw))

    # --- factory helpers ------------------------------------------------------

    @classmethod
    def create_synthetic(
        cls,
        run_id: str,
        test_case_id: str,
        source: str = "synthetic",
        event_code: Optional[int] = None,
        indicator_tags: Optional[list[str]] = None,
        **kwargs: Any,
    ) -> NormalizedEvent:
        """Create a clearly-labelled synthetic event for testing."""
        return cls(
            run_id=run_id,
            test_case_id=test_case_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            host_id=kwargs.pop("host_id", "synthetic-host"),
            source=source,
            provider=kwargs.pop("provider", "synthetic-provider"),
            channel=kwargs.pop("channel", "synthetic-channel"),
            event_code=event_code,
            indicator_tags=indicator_tags or [],
            collection_status=CollectionStatus.COLLECTED.value,
            is_synthetic=True,
            **kwargs,
        )

    @classmethod
    def create_collection_failure(
        cls,
        run_id: str,
        host_id: str,
        source: str,
        reason: str,
    ) -> NormalizedEvent:
        """Record that collection from a source failed."""
        return cls(
            run_id=run_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            host_id=host_id,
            source=source,
            provider="",
            channel="",
            collection_status=CollectionStatus.FAILED.value,
            extra={"failure_reason": reason},
        )
