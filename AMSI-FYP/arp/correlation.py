"""Correlation engine. Pure functions over normalised event dictionaries.

An event here is a mapping with at least:
    event_uid, sensor_id, ts_utc, activity, pid, ppid, process_name,
    parent_process_name, process_guid, execution_id, fields (dict)

Nothing in this module touches the database, so every function is testable
with hand-built events.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable

from .parsing import parse_ts

Event = dict[str, Any]
CROSS_SENSOR_TOLERANCE_S = 2.0
PID_REUSE_MIN_GAP_S = 0.0


def _ts(e: Event) -> datetime:
    return parse_ts(e["ts_utc"])  # type: ignore[return-value]


def sort_events(events: Iterable[Event]) -> list[Event]:
    return sorted(events, key=lambda e: (e["ts_utc"], e.get("event_uid", "")))


def deduplicate(events: Iterable[Event]) -> tuple[list[Event], list[tuple[str, str]]]:
    """Drop repeats of the same (channel, record_id). Returns (unique, [(dup_uid, kept_uid)])."""
    seen: dict[tuple[Any, Any], str] = {}
    unique, dups = [], []
    for e in events:
        rid = e.get("record_id")
        if rid is None:
            unique.append(e)
            continue
        key = (e.get("channel") or e.get("sensor_id"), str(rid))
        if key in seen:
            dups.append((e["event_uid"], seen[key]))
        else:
            seen[key] = e["event_uid"]
            unique.append(e)
    return unique, dups


# ---------------------------------------------------------------------------
# Process instances and trees
# ---------------------------------------------------------------------------
def process_instances(events: Iterable[Event], tolerance_s: float = CROSS_SENSOR_TOLERANCE_S) -> list[dict[str, Any]]:
    """Merge create/terminate records from every process sensor into process instances.

    Two create records describe the same instance when they share a ProcessGuid, or
    share PID and image and lie within ``tolerance_s`` of each other (Sysmon and
    Security 4688 reporting one creation). A later create with the same PID is a
    new instance - that is PID reuse.
    """
    instances: list[dict[str, Any]] = []
    for e in sort_events(events):
        if e.get("activity") not in ("process_create", "process_terminate") or e.get("pid") is None:
            continue
        t = _ts(e)
        target = None
        for inst in reversed(instances):
            if inst["pid"] != e["pid"]:
                continue
            if e.get("process_guid") and inst["guid"] and e["process_guid"] == inst["guid"]:
                target = inst
                break
            if e["activity"] == "process_create":
                same_image = not inst["image"] or not e.get("process_name") or inst["image"] == e["process_name"]
                if same_image and abs((t - inst["created"]).total_seconds()) <= tolerance_s and not inst["terminated"]:
                    if not (e.get("process_guid") and inst["guid"]):
                        target = inst
                break
            if e["activity"] == "process_terminate" and not inst["terminated"]:
                target = inst
            break
        if target is None:
            if e["activity"] == "process_terminate":
                target = {"pid": e["pid"], "ppid": None, "image": e.get("process_name"), "parent_image": None,
                          "guid": e.get("process_guid"), "created": None, "terminated": None,
                          "sensors": set(), "event_uids": [], "execution_id": e.get("execution_id"),
                          "create_seen": False, "path": e.get("fields", {}).get("Image")}
            else:
                target = {"pid": e["pid"], "ppid": e.get("ppid"), "image": e.get("process_name"),
                          "parent_image": e.get("parent_process_name"), "guid": e.get("process_guid"),
                          "created": t, "terminated": None, "sensors": set(), "event_uids": [],
                          "execution_id": e.get("execution_id"), "create_seen": True,
                          "path": e.get("fields", {}).get("Image")}
            instances.append(target)
        if e["activity"] == "process_create":
            target["ppid"] = target["ppid"] if target["ppid"] is not None else e.get("ppid")
            target["parent_image"] = target["parent_image"] or e.get("parent_process_name")
            target["guid"] = target["guid"] or e.get("process_guid")
            target["created"] = min(target["created"], t) if target["created"] else t
            target["create_seen"] = True
        else:
            target["terminated"] = t
        target["sensors"].add(e["sensor_id"])
        target["event_uids"].append(e["event_uid"])
        target["execution_id"] = target["execution_id"] or e.get("execution_id")
    for inst in instances:
        inst["lifetime_ms"] = (round((inst["terminated"] - inst["created"]).total_seconds() * 1000, 1)
                               if inst["created"] and inst["terminated"] else None)
    return instances


def detect_pid_reuse(instances: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A PID that names more than one process instance."""
    by_pid: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for inst in instances:
        if inst["create_seen"]:
            by_pid[inst["pid"]].append(inst)
    out = []
    for pid, group in by_pid.items():
        group.sort(key=lambda i: i["created"])
        for a, b in zip(group, group[1:]):
            out.append({"pid": pid, "first_image": a["image"], "second_image": b["image"],
                        "first_created": a["created"].isoformat(), "second_created": b["created"].isoformat(),
                        "gap_s": round((b["created"] - a["created"]).total_seconds(), 3),
                        "event_uids": a["event_uids"] + b["event_uids"]})
    return out


def _resolve_parent(inst: dict[str, Any], instances: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Parent = latest instance with pid == ppid created before the child (guards against PID reuse)."""
    if inst["ppid"] is None or not inst["created"]:
        return None
    best = None
    for cand in instances:
        if cand is inst or cand["pid"] != inst["ppid"] or not cand["created"]:
            continue
        if cand["created"] <= inst["created"] and (cand["terminated"] is None or cand["terminated"] >= inst["created"] or True):
            if best is None or cand["created"] > best["created"]:
                best = cand
    return best


def build_process_tree(events: Iterable[Event]) -> dict[str, Any]:
    """Forest of process instances. Parents never seen being created become 'inferred' roots."""
    instances = process_instances(events)
    nodes: dict[str, dict[str, Any]] = {}
    key_of: dict[int, str] = {}
    for i, inst in enumerate(instances):
        key = f"p{i}"
        key_of[id(inst)] = key
        nodes[key] = {
            "key": key, "pid": inst["pid"], "ppid": inst["ppid"], "image": inst["image"] or "unknown",
            "path": inst["path"], "parent_image": inst["parent_image"], "guid": inst["guid"],
            "created": inst["created"].isoformat() if inst["created"] else None,
            "terminated": inst["terminated"].isoformat() if inst["terminated"] else None,
            "lifetime_ms": inst["lifetime_ms"], "sensors": sorted(inst["sensors"]),
            "event_uids": inst["event_uids"], "execution_id": inst["execution_id"],
            "inferred": False, "children": [],
        }
    roots: list[str] = []
    inferred: dict[int, str] = {}
    for inst in instances:
        key = key_of[id(inst)]
        parent = _resolve_parent(inst, instances)
        if parent is not None:
            nodes[key_of[id(parent)]]["children"].append(key)
        elif inst["ppid"] is not None:
            pk = inferred.get(inst["ppid"])
            if pk is None:
                pk = f"i{inst['ppid']}"
                inferred[inst["ppid"]] = pk
                nodes[pk] = {"key": pk, "pid": inst["ppid"], "ppid": None, "image": inst["parent_image"] or "unknown",
                             "path": None, "parent_image": None, "guid": None, "created": None, "terminated": None,
                             "lifetime_ms": None, "sensors": [], "event_uids": [], "execution_id": None,
                             "inferred": True, "children": []}
                roots.append(pk)
            nodes[pk]["children"].append(key)
        else:
            roots.append(key)
    return {"nodes": nodes, "roots": roots, "pid_reuse": detect_pid_reuse(instances),
            "instance_count": len(instances)}


def lineage_root(pid: int | None, when: datetime | None, instances: list[dict[str, Any]], max_hops: int = 16) -> int | None:
    """Follow parents upward from (pid, time). Returns the top-most PID reached."""
    cur, t = pid, when
    for _ in range(max_hops):
        inst = None
        for cand in instances:
            if cand["pid"] == cur and cand["create_seen"] and (t is None or cand["created"] <= t):
                if inst is None or cand["created"] > inst["created"]:
                    inst = cand
        if inst is None or inst["ppid"] is None:
            return cur
        cur, t = inst["ppid"], inst["created"]
    return cur


# ---------------------------------------------------------------------------
# Cross-sensor matching
# ---------------------------------------------------------------------------
def cross_sensor_matches(events: Iterable[Event], sensors: tuple[str, str] = ("sec_4688", "sysmon"),
                         tolerance_s: float = CROSS_SENSOR_TOLERANCE_S) -> dict[str, Any]:
    """Pair process-creation records of the same process seen by two sensors."""
    a_id, b_id = sensors
    creates = [e for e in sort_events(events) if e.get("activity") == "process_create"]
    a = [e for e in creates if e["sensor_id"] == a_id]
    b = [e for e in creates if e["sensor_id"] == b_id]
    used: set[str] = set()
    matched, only_a = [], []
    for ea in a:
        best, best_dt = None, None
        for eb in b:
            if eb["event_uid"] in used or eb.get("pid") != ea.get("pid"):
                continue
            if ea.get("process_name") and eb.get("process_name") and ea["process_name"] != eb["process_name"]:
                continue
            dt = abs((_ts(ea) - _ts(eb)).total_seconds())
            if dt <= tolerance_s and (best_dt is None or dt < best_dt):
                best, best_dt = eb, dt
        if best is None:
            only_a.append(ea["event_uid"])
        else:
            used.add(best["event_uid"])
            matched.append({"pid": ea["pid"], "image": ea.get("process_name"), a_id: ea["event_uid"],
                            b_id: best["event_uid"], "delta_ms": round((_ts(best) - _ts(ea)).total_seconds() * 1000, 1)})
    only_b = [e["event_uid"] for e in b if e["event_uid"] not in used]
    return {"sensors": [a_id, b_id], "matched": matched, f"only_{a_id}": only_a, f"only_{b_id}": only_b,
            "agreement": round(len(matched) / (len(matched) + len(only_a) + len(only_b)), 4)
            if (matched or only_a or only_b) else None}


# ---------------------------------------------------------------------------
# Sessions, windows, sequences
# ---------------------------------------------------------------------------
def host_sessions(events: Iterable[Event], window_s: float = 30.0, strategy: str = "standard") -> list[dict[str, Any]]:
    """Group script-content evidence with the process chains spawned by the same host process.

    ``standard`` links process evidence through Sysmon only (ProcessGuid lineage).
    ``enhanced`` also accepts Security 4688 creator-process links.
    A session is keyed by (execution, host PID); process events must lie within
    ``window_s`` of some content event to be linked.
    """
    evs = sort_events(events)
    allowed = ("sysmon",) if strategy == "standard" else ("sysmon", "sec_4688")
    proc_events = [e for e in evs if e["sensor_id"] in allowed and e.get("activity") in ("process_create", "process_terminate")]
    instances = process_instances(proc_events)
    content = [e for e in evs if e["sensor_id"] in ("ps_4104", "ps_4103") and e.get("pid")]
    sessions: dict[tuple[Any, int], dict[str, Any]] = {}
    for c in content:
        key = (c.get("execution_id"), c["pid"])
        sessions.setdefault(key, {"execution_id": key[0], "host_pid": key[1], "content": [], "process": [],
                                  "out_of_window": []})["content"].append(c)
    for inst in instances:
        if not inst["create_seen"]:
            continue
        root = lineage_root(inst["pid"], inst["created"], instances)
        key = (inst["execution_id"], root)
        sess = sessions.get(key)
        if sess is None:
            continue
        members = [e for e in proc_events if e["event_uid"] in inst["event_uids"]]
        in_window = any(abs((inst["created"] - _ts(c)).total_seconds()) <= window_s for c in sess["content"])
        (sess["process"] if in_window else sess["out_of_window"]).extend(members)
    out = []
    for (ex, pid), s in sessions.items():
        all_events = sort_events(s["content"] + s["process"])
        out.append({"execution_id": ex, "host_pid": pid, "strategy": strategy, "window_s": window_s,
                    "events": all_events, "content_uids": [e["event_uid"] for e in s["content"]],
                    "process_uids": [e["event_uid"] for e in s["process"]],
                    "out_of_window_uids": [e["event_uid"] for e in s["out_of_window"]],
                    "sensors": sorted({e["sensor_id"] for e in all_events})})
    return out


def time_windows(events: Iterable[Event], gap_s: float = 1.0) -> list[list[Event]]:
    """Split a stream into bursts separated by more than ``gap_s`` of silence."""
    out: list[list[Event]] = []
    prev = None
    for e in sort_events(events):
        t = _ts(e)
        if prev is None or (t - prev).total_seconds() > gap_s:
            out.append([])
        out[-1].append(e)
        prev = t
    return out


def token(e: Event) -> str:
    """Compact symbol for sequence matching, e.g. 'create:csc.exe', 'module:Add-Type'."""
    a = e.get("activity")
    if a == "process_create":
        return f"create:{e.get('process_name')}"
    if a == "process_terminate":
        return f"terminate:{e.get('process_name')}"
    if a == "module_invocation":
        return f"module:{e.get('fields', {}).get('CommandName', '?')}"
    if a == "script_block":
        return "scriptblock"
    return str(a)


def find_sequence(events: Iterable[Event], steps: list[Any], max_span_s: float) -> list[Event] | None:
    """First in-order (not necessarily adjacent) match of ``steps`` within ``max_span_s``.

    Each step is a predicate ``Event -> bool``. Returns the matching events or None.
    """
    evs = sort_events(events)
    for start in range(len(evs)):
        if not steps[0](evs[start]):
            continue
        chain, t0, idx = [evs[start]], _ts(evs[start]), 1
        for e in evs[start + 1:]:
            if idx >= len(steps):
                break
            if (_ts(e) - t0).total_seconds() > max_span_s:
                break
            if steps[idx](e):
                chain.append(e)
                idx += 1
        if idx >= len(steps):
            return chain
    return None


# ---------------------------------------------------------------------------
# Missing telemetry
# ---------------------------------------------------------------------------
def telemetry_gaps(expected: dict[str, str], observed: dict[str, str]) -> list[dict[str, str]]:
    """Compare what an activity should leave behind with what was recorded.

    ``expected``: sensor -> yes | no | maybe.  ``observed``: sensor -> observation state.
    """
    gaps = []
    for sensor, state in observed.items():
        exp = expected.get(sensor, "maybe")
        if state == "missing":
            gaps.append({"sensor": sensor, "kind": "not_collected", "detail": "Sensor was not collected for this execution."})
        elif state == "unverified":
            gaps.append({"sensor": sensor, "kind": "unverified", "detail": "No evidence either way; the query result was not recorded."})
        elif state == "not_observed" and exp == "yes":
            gaps.append({"sensor": sensor, "kind": "expected_absent", "detail": "This activity should produce events here; none were recorded."})
        elif state == "observed" and exp == "no":
            gaps.append({"sensor": sensor, "kind": "unexpected_present", "detail": "Events recorded where none were expected."})
    return gaps
