"""Detection engine: Sigma rule evaluator and four detection tiers.

Tier 1  Basic        one indicator in one event
Tier 2  Contextual   an indicator plus context in one event
Tier 3  Correlated   independent evidence from different sensor categories,
                     linked to one host process inside a time span
Tier 4  Behavioural  an ordered multi-step sequence on one host process

Rules are Sigma YAML files (``detection-rules/sigma``). Tiers 3 and 4 are Sigma
*correlation* rules (``temporal`` / ``temporal_ordered``) over base rules.

Confidence is a named class describing the kind of evidence a rule rests on
(low / medium / high / very_high). It is not a probability. Measured detection
rates come from ``arp.analysis`` and carry their own confidence intervals.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from . import correlation
from .db import dumps, utcnow, write
from .parsing import parse_ts

Event = dict[str, Any]
CONFIDENCE_CLASSES = {
    "low": "A single indicator in one event. Expected to match benign activity.",
    "medium": "An indicator together with qualifying context in one event.",
    "high": "Independent evidence from two sensor categories tied to one host process.",
    "very_high": "A complete ordered sequence of steps tied to one host process.",
}
TIER_NAMES = {1: "Basic", 2: "Contextual", 3: "Correlated", 4: "Behavioural"}


# ---------------------------------------------------------------------------
# Sigma field matching
# ---------------------------------------------------------------------------
def _lookup(fields: dict[str, Any], name: str) -> tuple[bool, Any]:
    if name in fields:
        return True, fields[name]
    low = name.lower()
    for k, v in fields.items():
        if k.lower() == low:
            return True, v
    return False, None


def _wild(pattern: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(p) for p in pattern.split("*")) + "$", re.I | re.S)


def _match_one(actual: Any, expected: Any, mods: list[str]) -> bool:
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False
    a, e = str(actual), str(expected)
    if "re" in mods:
        return re.search(e, a, re.I | re.S) is not None
    al, el = a.lower(), e.lower()
    if "contains" in mods:
        return el in al
    if "startswith" in mods:
        return al.startswith(el)
    if "endswith" in mods:
        return al.endswith(el)
    if "*" in e:
        return _wild(e).match(a) is not None
    return al == el


def match_field(fields: dict[str, Any], key: str, value: Any) -> list[str]:
    """Return the expected values that matched (empty list = no match)."""
    name, *mods = key.split("|")
    present, actual = _lookup(fields, name)
    if not present:
        return []
    values = value if isinstance(value, list) else [value]
    hits = [str(v) for v in values if _match_one(actual, v, mods)]
    if "all" in mods:
        return hits if len(hits) == len(values) else []
    return hits


def match_selection(fields: dict[str, Any], selection: Any) -> list[str] | None:
    """None = no match; otherwise the list of matched indicator strings."""
    if isinstance(selection, list):
        for alt in selection:
            r = match_selection(fields, alt)
            if r is not None:
                return r
        return None
    if not isinstance(selection, dict):
        return None
    hits: list[str] = []
    for key, value in selection.items():
        h = match_field(fields, key, value)
        if not h:
            return None
        if key.split("|")[0].lower() != "eventid":
            hits.extend(h)
    return hits


# ---------------------------------------------------------------------------
# Sigma condition parser
# ---------------------------------------------------------------------------
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


class ConditionError(ValueError):
    pass


def _tokenise(text: str) -> list[str]:
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ConditionError(f"Unexpected character at {pos} in condition: {text!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def evaluate_condition(condition: str, results: dict[str, bool]) -> bool:
    """Evaluate a Sigma condition over named selection results."""
    toks = _tokenise(condition)
    pos = 0

    def peek() -> str | None:
        return toks[pos] if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(toks):
            raise ConditionError(f"Unexpected end of condition: {condition!r}")
        pos += 1
        return toks[pos - 1]

    def names(pattern: str) -> list[str]:
        if pattern == "them":
            return list(results)
        rx = _wild(pattern)
        return [n for n in results if rx.match(n)]

    def atom() -> bool:
        t = take()
        low = t.lower()
        if t == "(":
            v = expr_or()
            if take() != ")":
                raise ConditionError(f"Missing ')' in condition: {condition!r}")
            return v
        if low == "not":
            return not atom()
        if low in ("1", "all", "any") and (peek() or "").lower() == "of":
            take()
            matched = [results[n] for n in names(take())]
            if not matched:
                return False
            return all(matched) if low == "all" else any(matched)
        if t not in results:
            raise ConditionError(f"Condition names unknown selection {t!r}")
        return results[t]

    def expr_and() -> bool:
        v = atom()
        while (peek() or "").lower() == "and":
            take()
            rhs = atom()
            v = v and rhs
        return v

    def expr_or() -> bool:
        v = expr_and()
        while (peek() or "").lower() == "or":
            take()
            rhs = expr_and()
            v = v or rhs
        return v

    value = expr_or()
    if pos != len(toks):
        raise ConditionError(f"Trailing tokens in condition: {condition!r}")
    return value


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
@dataclass
class Rule:
    ref: str
    name: str
    title: str
    version: str
    tier: int
    level: str
    confidence: str
    description: str
    kind: str                       # event | temporal | temporal_ordered
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    base_rules: list[str] = field(default_factory=list)
    timespan_s: float = 0.0
    requires: list[list[str]] = field(default_factory=list)
    needs_content: bool = False
    needs_event_code: int | None = None
    building_block: bool = False
    falsepositives: list[str] = field(default_factory=list)
    blind_spots: list[str] = field(default_factory=list)
    changes: str = ""
    tags: list[str] = field(default_factory=list)
    path: str = ""
    sha256: str = ""
    status: str = "experimental"

    def sensors(self) -> list[str]:
        ls = self.logsource
        cat, svc = ls.get("category"), ls.get("service")
        if cat == "ps_script":
            return ["ps_4104"]
        if cat == "ps_module":
            return ["ps_4103"]
        if svc == "powershell":
            return ["ps_4104", "ps_4103"]
        if cat == "process_creation":
            return ["sysmon", "sec_4688"]
        if cat == "process_access" or svc == "sysmon":
            return ["sysmon"]
        if svc == "system":
            return ["system"]
        return []

    def applies_to(self, e: Event) -> bool:
        if e["sensor_id"] not in self.sensors():
            return False
        if self.logsource.get("category") == "process_creation":
            return e.get("activity") == "process_create"
        return True

    def match(self, e: Event) -> list[str] | None:
        """Matched indicators if this (event) rule matches ``e``; None otherwise."""
        if self.kind != "event" or not self.applies_to(e):
            return None
        fields = e.get("fields") or {}
        results: dict[str, bool] = {}
        hits: list[str] = []
        for sel_name, sel in self.detection.items():
            if sel_name == "condition":
                continue
            r = match_selection(fields, sel)
            results[sel_name] = r is not None
            if r:
                hits.extend(f"{sel_name}: {h}" for h in r)
        if not evaluate_condition(str(self.detection.get("condition", "")), results):
            return None
        return hits or ["condition satisfied"]


def _timespan(text: Any) -> float:
    m = re.match(r"^\s*(\d+)\s*([smhd])\s*$", str(text))
    if not m:
        raise ValueError(f"Unsupported timespan {text!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def load_rule(path: Path) -> Rule:
    raw = path.read_bytes()
    doc = yaml.safe_load(raw.decode("utf-8"))
    plat = doc.get("platform") or {}
    for key in ("title", "id", "level"):
        if key not in doc:
            raise ValueError(f"{path.name}: missing '{key}'")
    for key in ("ref", "version", "tier", "confidence"):
        if key not in plat:
            raise ValueError(f"{path.name}: missing platform.{key}")
    if plat["confidence"] not in CONFIDENCE_CLASSES:
        raise ValueError(f"{path.name}: unknown confidence class {plat['confidence']!r}")
    corr = doc.get("correlation")
    if corr:
        kind = corr.get("type")
        if kind not in ("temporal", "temporal_ordered"):
            raise ValueError(f"{path.name}: unsupported correlation type {kind!r}")
        base, span, detection = list(corr.get("rules") or []), _timespan(corr.get("timespan")), {}
    else:
        kind, base, span, detection = "event", [], 0.0, doc.get("detection") or {}
        if "condition" not in detection:
            raise ValueError(f"{path.name}: detection has no condition")
    return Rule(
        ref=plat["ref"], name=doc.get("name") or plat["ref"], title=doc["title"], version=str(plat["version"]),
        tier=int(plat["tier"]), level=doc["level"], confidence=plat["confidence"],
        description=" ".join(str(doc.get("description", "")).split()), kind=kind,
        logsource=doc.get("logsource") or {}, detection=detection, base_rules=base, timespan_s=span,
        requires=[list(g) for g in plat.get("requires") or []], needs_content=bool(plat.get("needs_content")),
        needs_event_code=plat.get("needs_event_code"), building_block=bool(plat.get("building_block")),
        falsepositives=list(doc.get("falsepositives") or []), blind_spots=list(plat.get("blind_spots") or []),
        changes=" ".join(str(plat.get("changes", "")).split()), tags=list(doc.get("tags") or []),
        path=path.name, sha256=hashlib.sha256(raw).hexdigest(), status=doc.get("status", "experimental"),
    )


def load_rules(directory: Path) -> list[Rule]:
    rules = [load_rule(p) for p in sorted(directory.glob("*.yml"))]
    names = {r.name for r in rules}
    for r in rules:
        for b in r.base_rules:
            if b not in names:
                raise ValueError(f"{r.path}: correlation references unknown rule {b!r}")
    refs = [r.ref for r in rules]
    if len(refs) != len(set(refs)):
        raise ValueError("Duplicate platform.ref among rule files")
    return sorted(rules, key=lambda r: (r.tier, r.ref))


def ruleset_checksum(rules: Iterable[Rule]) -> str:
    h = hashlib.sha256()
    for r in sorted(rules, key=lambda r: r.ref):
        h.update(f"{r.ref}:{r.version}:{r.sha256}".encode())
    return h.hexdigest()


def register_rules(conn: sqlite3.Connection, rules: list[Rule]) -> None:
    """Record each (rule, version). An edited file with an unchanged version is rejected."""
    with write(conn):
        for r in rules:
            row = conn.execute("SELECT sha256 FROM detection_rules WHERE rule_id=? AND version=?",
                               (r.ref, r.version)).fetchone()
            if row:
                if row["sha256"] != r.sha256:
                    raise ValueError(
                        f"{r.path}: content changed but platform.version is still {r.version}. "
                        "Bump the version so earlier analyses stay attributable to the rule text they used.")
                continue
            telemetry = r.sensors() if r.kind == "event" else []
            conn.execute(
                "INSERT INTO detection_rules VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.ref, r.version, r.title, r.tier, r.level, r.confidence, r.description, "sigma",
                 dumps(telemetry), "n/a", "\n".join(r.falsepositives), r.status, r.path, r.sha256,
                 dumps({"kind": r.kind, "name": r.name, "logsource": r.logsource, "detection": r.detection,
                        "base_rules": r.base_rules, "timespan_s": r.timespan_s, "requires": r.requires,
                        "needs_content": r.needs_content, "needs_event_code": r.needs_event_code,
                        "building_block": r.building_block, "blind_spots": r.blind_spots,
                        "changes": r.changes, "tags": r.tags}), utcnow()))


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
def _provenance(events: list[Event]) -> str:
    kinds = {e.get("provenance", "observed") for e in events}
    if kinds == {"synthetic"}:
        return "synthetic"
    if "synthetic" in kinds:
        return "mixed_with_synthetic"
    if "derived" in kinds:
        return "derived"
    if kinds == {"live"}:
        return "live"
    return "observed"


class DetectionEngine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self.by_name = {r.name: r for r in rules}

    def _detection(self, rule: Rule, events: list[Event], matched: list[str], execution_id: str | None,
                   extra: dict[str, Any] | None = None) -> dict[str, Any]:
        events = correlation.sort_events(events)
        return {
            "rule_id": rule.ref, "rule_version": rule.version, "name": rule.title, "tier": rule.tier,
            "severity": rule.level, "confidence_class": rule.confidence, "description": rule.description,
            "ts_utc": events[0]["ts_utc"], "execution_id": execution_id,
            "matched": {"indicators": matched, **(extra or {})},
            "sensors": sorted({e["sensor_id"] for e in events}),
            "event_uids": [e["event_uid"] for e in events],
            "evidence_provenance": _provenance(events),
        }

    def evaluate(self, events: Iterable[Event], strategy: str = "standard") -> list[dict[str, Any]]:
        """Run every rule. ``events`` must already exclude duplicates and harness events."""
        evs = correlation.sort_events(events)
        out: list[dict[str, Any]] = []
        matches: dict[str, list[tuple[Event, list[str]]]] = {r.name: [] for r in self.rules}
        for r in self.rules:
            if r.kind != "event":
                continue
            for e in evs:
                hit = r.match(e)
                if hit is not None:
                    matches[r.name].append((e, hit))
                    if not r.building_block:
                        out.append(self._detection(r, [e], hit, e.get("execution_id")))
        for r in self.rules:
            if r.kind == "event":
                continue
            out.extend(self._correlate(r, evs, matches, strategy))
        return out

    def _correlate(self, rule: Rule, evs: list[Event], matches: dict[str, list[tuple[Event, list[str]]]],
                   strategy: str) -> list[dict[str, Any]]:
        found = []
        for sess in correlation.host_sessions(evs, window_s=rule.timespan_s, strategy=strategy):
            uids = {e["event_uid"] for e in sess["events"]}
            per_base = [[(e, h) for e, h in matches.get(b, []) if e["event_uid"] in uids] for b in rule.base_rules]
            if any(not m for m in per_base):
                continue
            chosen: list[tuple[Event, list[str]]] | None = None
            if rule.kind == "temporal":
                for combo in itertools.product(*per_base):
                    times = [parse_ts(e["ts_utc"]) for e, _ in combo]
                    if (max(times) - min(times)).total_seconds() <= rule.timespan_s:
                        chosen = list(combo)
                        break
            else:
                sets = [{e["event_uid"] for e, _ in m} for m in per_base]
                steps = [(lambda e, s=s: e["event_uid"] in s) for s in sets]
                chain = correlation.find_sequence(sess["events"], steps, rule.timespan_s)
                if chain:
                    hit_of = {e["event_uid"]: h for m in per_base for e, h in m}
                    chosen = [(e, hit_of[e["event_uid"]]) for e in chain]
            if not chosen:
                continue
            events = [e for e, _ in chosen]
            indicators = [f"{b}: {'; '.join(h)}" for b, (_, h) in zip(rule.base_rules, chosen)]
            times = [parse_ts(e["ts_utc"]) for e in events]
            found.append(self._detection(rule, events, indicators, sess["execution_id"], {
                "host_pid": sess["host_pid"], "strategy": strategy, "timespan_s": rule.timespan_s,
                "span_ms": round((max(times) - min(times)).total_seconds() * 1000, 1),
                "sequence": [correlation.token(e) for e in correlation.sort_events(events)],
            }))
        return found

    # -- evaluability --------------------------------------------------------
    def evaluable(self, rule: Rule, obs: dict[str, dict[str, Any]], run_codes: dict[str, set[int]],
                  withheld: set[str], strategy: str = "standard") -> tuple[bool, str, str]:
        """Could ``rule`` have fired for an execution, given the telemetry that exists?

        ``obs``: sensor -> {state, basis}. Returns (evaluable, outcome_if_not, reason).
        """
        if rule.kind != "event":
            for b in rule.base_rules:
                base = self.by_name[b]
                ok, kind, why = self.evaluable(base, obs, run_codes, withheld, strategy)
                if ok and base.logsource.get("category") == "process_creation" and strategy == "standard":
                    s = obs.get("sysmon", {})
                    if not (s.get("state") in ("observed", "not_observed") and s.get("basis") == "raw_events"):
                        ok = False
                        kind = "unverified" if s.get("basis") == "inline_count" else "missing"
                        why = "Standard correlation needs Sysmon process events; Sysmon telemetry is not available for this execution."
                if not ok:
                    return False, kind, f"{base.ref}: {why}"
            return True, "", ""
        for group in rule.requires:
            usable, kinds = False, []
            for s in group:
                o = obs.get(s)
                if o is None:
                    kinds.append(("missing", f"{s} is not a collected channel"))
                    continue
                if o["state"] in ("observed", "not_observed") and o["basis"] == "raw_events":
                    if rule.needs_content and s in withheld:
                        kinds.append(("missing", f"{s} script content withheld"))
                        continue
                    usable = True
                    break
                if o["basis"] == "inline_count":
                    kinds.append(("unverified", f"{s}: count only, no events saved"))
                elif o["state"] == "unverified":
                    kinds.append(("unverified", f"{s}: collection result not recorded"))
                elif o["state"] == "not_applicable":
                    kinds.append(("not_applicable", f"{s}: not part of this test by design"))
                else:
                    kinds.append(("missing", f"{s}: not collected"))
            if not usable:
                order = ["unverified", "missing", "not_applicable"]
                kind = next(k for k in order if any(x[0] == k for x in kinds))
                return False, kind, "; ".join(x[1] for x in kinds)
        if rule.needs_event_code is not None:
            sensors = [s for g in rule.requires for s in g]
            if not any(rule.needs_event_code in run_codes.get(s, set()) for s in sensors):
                return False, "unverified", (f"No Event ID {rule.needs_event_code} in the run; whether the sensor "
                                              "was configured to log it cannot be verified.")
        return True, "", ""
