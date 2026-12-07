"""Detection engine: evaluates rules against normalised event data.

Supports 4-tier confidence model:
  Tier 1 — Single keyword match (confidence 0.4)
  Tier 2 — Keyword + context (source/event-ID match) (confidence 0.6)
  Tier 3 — Multi-field correlation within one event (confidence 0.8)
  Tier 4 — Cross-source corroboration (confidence 0.95)

Sigma condition operators: AND (all conditions), OR (any condition),
NOT (negate), and 1 of / all of selection groups.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from .rule import DetectionRule, RuleMatch, RuleType, ValidationStatus
from .sigma_loader import load_sigma_directory, load_sigma_file

logger = logging.getLogger(__name__)

CONFIDENCE_TIER_1 = 0.40
CONFIDENCE_TIER_2 = 0.60
CONFIDENCE_TIER_3 = 0.80
CONFIDENCE_TIER_4 = 0.95


class DetectionEngine:
    def __init__(self) -> None:
        self.rules: list[DetectionRule] = []
        self._match_history: list[RuleMatch] = []

    def load_rules_from_directory(self, directory: str | Path) -> int:
        loaded = load_sigma_directory(directory)
        self.rules.extend(loaded)
        logger.info("Loaded %d rules from %s", len(loaded), directory)
        return len(loaded)

    def load_rule_from_file(self, path: str | Path) -> DetectionRule:
        rule = load_sigma_file(path)
        self.rules.append(rule)
        return rule

    def add_rule(self, rule: DetectionRule) -> None:
        self.rules.append(rule)

    def evaluate_all(self, events: list[dict[str, Any]]) -> list[RuleMatch]:
        all_matches: list[RuleMatch] = []
        for rule in self.rules:
            matches = self.evaluate_rule(rule, events)
            all_matches.extend(matches)
        return all_matches

    def evaluate_rule(
        self, rule: DetectionRule, events: list[dict[str, Any]]
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []

        if rule.rule_type == RuleType.SIGMA:
            matches = self._evaluate_sigma(rule, events)
        elif rule.rule_type == RuleType.PYTHON:
            matches = self._evaluate_python_rule(rule, events)
        else:
            logger.warning(
                "Rule %s has type %s; only sigma and python evaluation supported.",
                rule.rule_id,
                rule.rule_type.value,
            )

        self._match_history.extend(matches)
        return matches

    def evaluate_all_with_cross_source(
        self,
        events: list[dict[str, Any]],
        correlation_window_seconds: float = 5.0,
    ) -> list[RuleMatch]:
        per_rule_matches = {}
        for rule in self.rules:
            matches = self.evaluate_rule(rule, events)
            per_rule_matches[rule.rule_id] = matches

        all_matches = []
        for rule_id, matches in per_rule_matches.items():
            all_matches.extend(matches)

        promoted = self._promote_cross_source(
            all_matches, events, correlation_window_seconds
        )
        return promoted

    def _evaluate_sigma(
        self, rule: DetectionRule, events: list[dict[str, Any]]
    ) -> list[RuleMatch]:
        matches = []
        selections = self._parse_sigma_selections(rule.query)
        condition = self._extract_condition(rule.query)
        required_sources = {s.lower() for s in rule.required_data_sources}

        for event in events:
            selection_results = {}
            for sel_name, field_conditions in selections.items():
                matched = self._event_matches_conditions(event, field_conditions)
                selection_results[sel_name] = matched

            if self._evaluate_condition(condition, selection_results):
                all_matched = {}
                for m in selection_results.values():
                    if m:
                        all_matched.update(m)

                confidence = self._compute_confidence(
                    event, all_matched, required_sources
                )

                match = RuleMatch(
                    rule_id=rule.rule_id,
                    event_id=event.get("event_id", ""),
                    matched_fields=all_matched,
                    confidence=confidence,
                    evidence_summary=self._summarise_match(event, all_matched),
                    timestamp=event.get("timestamp_utc", ""),
                )
                matches.append(match)

        return matches

    def _compute_confidence(
        self,
        event: dict[str, Any],
        matched_fields: dict[str, Any],
        required_sources: set[str],
    ) -> float:
        n_fields = len(matched_fields)
        event_source = str(event.get("source", "")).lower()
        source_match = not required_sources or event_source in required_sources

        if n_fields >= 3 and source_match:
            return CONFIDENCE_TIER_3
        if n_fields >= 1 and source_match:
            return CONFIDENCE_TIER_2
        return CONFIDENCE_TIER_1

    def _promote_cross_source(
        self,
        matches: list[RuleMatch],
        events: list[dict[str, Any]],
        window: float,
    ) -> list[RuleMatch]:
        from datetime import datetime, timedelta, timezone

        def _parse_ts(ts: str) -> datetime | None:
            if not ts:
                return None
            try:
                dt = datetime.fromisoformat(ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except (ValueError, TypeError):
                return None

        event_sources: dict[str, str] = {}
        for evt in events:
            eid = evt.get("event_id", "")
            source = evt.get("source", "")
            if eid:
                event_sources[str(eid)] = source

        promoted: list[RuleMatch] = []
        for i, m in enumerate(matches):
            ts_i = _parse_ts(m.timestamp)
            source_i = event_sources.get(m.event_id, "")
            corroborated = False

            if ts_i and source_i:
                for j, other in enumerate(matches):
                    if i == j:
                        continue
                    source_j = event_sources.get(other.event_id, "")
                    if source_j and source_j != source_i:
                        ts_j = _parse_ts(other.timestamp)
                        if ts_j and abs((ts_i - ts_j).total_seconds()) <= window:
                            corroborated = True
                            break

            if corroborated:
                promoted.append(RuleMatch(
                    rule_id=m.rule_id,
                    event_id=m.event_id,
                    matched_fields=m.matched_fields,
                    confidence=CONFIDENCE_TIER_4,
                    evidence_summary=m.evidence_summary + " [cross-source corroborated]",
                    timestamp=m.timestamp,
                ))
            else:
                promoted.append(m)

        return promoted

    def _parse_sigma_selections(self, query: str) -> dict[str, list[dict[str, Any]]]:
        selections: dict[str, list[dict[str, Any]]] = {}
        current_sel = "selection"
        current_conditions: list[dict[str, Any]] = []

        for line in query.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("condition:"):
                continue

            indent = len(line) - len(line.lstrip())
            stripped = line.lstrip("- ").strip()

            if stripped.endswith(":") and indent == 0 and "|" not in stripped:
                if current_conditions:
                    selections[current_sel] = current_conditions
                current_sel = stripped.rstrip(":")
                current_conditions = []
                continue

            if ":" not in stripped:
                continue

            field_part, value_part = stripped.split(":", 1)
            value_part = value_part.strip()
            field_part = field_part.strip()

            match_type = "contains"
            if "|" in field_part:
                field_name, modifier = field_part.rsplit("|", 1)
                modifier = modifier.strip()
                if modifier == "endswith":
                    match_type = "endswith"
                elif modifier == "startswith":
                    match_type = "startswith"
                elif modifier == "re":
                    match_type = "regex"
                elif modifier == "contains":
                    match_type = "contains"
                elif modifier == "all":
                    match_type = "all"
                field_part = field_name.strip()
            else:
                if "." in field_part:
                    _, field_part = field_part.rsplit(".", 1)

            if value_part.startswith("(") and value_part.endswith(")"):
                values = [v.strip() for v in value_part[1:-1].split(" OR ")]
            elif value_part.startswith("[") and value_part.endswith("]"):
                values = [v.strip().strip("'\"") for v in value_part[1:-1].split(",")]
            else:
                values = [value_part]

            current_conditions.append({
                "field": field_part,
                "values": values,
                "match_type": match_type,
            })

        if current_conditions:
            selections[current_sel] = current_conditions

        return selections

    def _extract_condition(self, query: str) -> str:
        for line in query.split("\n"):
            stripped = line.strip()
            if stripped.startswith("condition:"):
                return stripped.split(":", 1)[1].strip()
        return "selection"

    def _evaluate_condition(
        self,
        condition: str,
        selection_results: dict[str, dict[str, Any]],
    ) -> bool:
        if not condition or condition == "selection":
            return bool(selection_results.get("selection"))

        condition_lower = condition.lower().strip()

        if " and not " in condition_lower:
            parts = condition_lower.split(" and not ", 1)
            pos = parts[0].strip()
            neg = parts[1].strip()
            return bool(selection_results.get(pos)) and not bool(selection_results.get(neg))

        if " and " in condition_lower:
            parts = [p.strip() for p in condition_lower.split(" and ")]
            return all(bool(selection_results.get(p)) for p in parts)

        if " or " in condition_lower:
            parts = [p.strip() for p in condition_lower.split(" or ")]
            return any(bool(selection_results.get(p)) for p in parts)

        if condition_lower.startswith("not "):
            sel = condition_lower[4:].strip()
            return not bool(selection_results.get(sel))

        if condition_lower.startswith("1 of "):
            pattern = condition_lower[5:].strip().replace("*", "")
            matching = [
                sel for name, sel in selection_results.items()
                if name.startswith(pattern) and sel
            ]
            return len(matching) >= 1

        if condition_lower.startswith("all of "):
            pattern = condition_lower[7:].strip().replace("*", "")
            relevant = [
                (name, sel) for name, sel in selection_results.items()
                if name.startswith(pattern)
            ]
            return all(bool(sel) for _, sel in relevant) if relevant else False

        return bool(selection_results.get(condition_lower))

    def _parse_sigma_conditions(self, query: str) -> list[dict[str, Any]]:
        sels = self._parse_sigma_selections(query)
        return sels.get("selection", [])

    def _event_matches_conditions(
        self, event: dict[str, Any], conditions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        if not conditions:
            return {}

        matched_fields: dict[str, Any] = {}
        for cond in conditions:
            field_name = cond["field"]
            values = cond["values"]
            match_type = cond.get("match_type", "contains")

            event_value = self._get_nested_field(event, field_name)
            if event_value is None:
                return {}

            event_str = str(event_value).lower()
            hit = False
            for v in values:
                v_clean = v.lower().strip("'\"")
                if match_type == "endswith":
                    if event_str.endswith(v_clean):
                        hit = True
                elif match_type == "startswith":
                    if event_str.startswith(v_clean):
                        hit = True
                elif match_type == "regex":
                    if re.search(v_clean, event_str):
                        hit = True
                elif match_type == "all":
                    if v_clean not in event_str:
                        return {}
                    hit = True
                else:
                    if "*" in v_clean:
                        pattern = re.escape(v_clean).replace(r"\*", ".*")
                        if re.search(pattern, event_str):
                            hit = True
                    else:
                        if v_clean in event_str:
                            hit = True
                if hit:
                    matched_fields[field_name] = event_value
                    break

            if match_type != "all" and not hit:
                return {}

        return matched_fields

    def _get_nested_field(self, event: dict[str, Any], field: str) -> Any:
        if field in event:
            return event[field]
        field_lower = field.lower()
        for key, value in event.items():
            if key.lower() == field_lower:
                return value
        if "raw_event" in event and isinstance(event["raw_event"], dict):
            raw = event["raw_event"]
            if field in raw:
                return raw[field]
            for key, value in raw.items():
                if key.lower() == field_lower:
                    return value
        return None

    def _evaluate_python_rule(
        self, rule: DetectionRule, events: list[dict[str, Any]]
    ) -> list[RuleMatch]:
        return []

    def _summarise_match(
        self, event: dict[str, Any], matched_fields: dict[str, Any]
    ) -> str:
        parts = [f"{k}={v!r}" for k, v in list(matched_fields.items())[:5]]
        source = event.get("source", "unknown")
        return f"source={source} " + " ".join(parts)

    def get_match_history(self) -> list[dict[str, Any]]:
        return [
            {
                "rule_id": m.rule_id,
                "event_id": m.event_id,
                "matched_fields": m.matched_fields,
                "confidence": m.confidence,
                "evidence_summary": m.evidence_summary,
                "timestamp": m.timestamp,
            }
            for m in self._match_history
        ]

    def get_validation_report(self) -> dict[str, Any]:
        validated = [r for r in self.rules if r.validation_status == ValidationStatus.VALIDATED]
        partial = [r for r in self.rules if r.validation_status == ValidationStatus.PARTIALLY_VALIDATED]
        unvalidated = [r for r in self.rules if r.validation_status == ValidationStatus.UNVALIDATED]
        return {
            "total_rules": len(self.rules),
            "validated": [r.rule_id for r in validated],
            "partially_validated": [r.rule_id for r in partial],
            "unvalidated": [r.rule_id for r in unvalidated],
        }
