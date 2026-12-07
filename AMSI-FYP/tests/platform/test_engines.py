"""Detection engine, correlation engine and statistics: unit tests with known answers."""

from __future__ import annotations

import json
import math

import pytest
from scipy import stats as sps

from arp import correlation, stats
from arp.detection import ConditionError, DetectionEngine, evaluate_condition, load_rules, match_field, match_selection

from .conftest import REPO, ev

RULES = load_rules(REPO / "detection-rules" / "sigma")
ENGINE = DetectionEngine(RULES)
FIX = json.loads((REPO / "tests" / "fixtures" / "labelled_rule_events.json").read_text(encoding="utf-8"))
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
CSC = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe"
CVT = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\cvtres.exe"
PROTECT = '[DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr a, uint s, uint n, out uint o); VirtualProtect(mem, 4096, 0x40, out old);'


# ---------------------------------------------------------------- Sigma primitives
def test_field_modifiers():
    f = {"Image": "C:\\Windows\\csc.exe", "EventID": 4104, "Text": "abc VirtualProtect xyz"}
    assert match_field(f, "Image|endswith", "\\csc.exe") and not match_field(f, "Image|endswith", "\\cvtres.exe")
    assert match_field(f, "Text|contains", ["nope", "virtualprotect"]) == ["virtualprotect"]      # case-insensitive, list = OR
    assert match_field(f, "Text|contains|all", ["abc", "xyz"]) and not match_field(f, "Text|contains|all", ["abc", "nope"])
    assert match_field(f, "EventID", 4104) and not match_field(f, "EventID", 4103)
    assert match_field(f, "Text|re", r"Virtual\w+\s") and match_field(f, "image|startswith", "c:\\windows")
    assert match_field(f, "Missing|contains", "x") == []                                         # absent field never matches


def test_selection_and_or_semantics():
    f = {"A": "one", "B": "two"}
    assert match_selection(f, {"A": "one", "B": "two"}) is not None
    assert match_selection(f, {"A": "one", "B": "nope"}) is None
    assert match_selection(f, [{"A": "nope"}, {"B": "two"}]) is not None


def test_condition_parser():
    r = {"a": True, "b": False, "sel_1": False, "sel_2": True}
    assert evaluate_condition("a and not b", r) and not evaluate_condition("a and b", r)
    assert evaluate_condition("b or (a and not b)", r)
    assert evaluate_condition("1 of sel_*", r) and not evaluate_condition("all of sel_*", r)
    assert evaluate_condition("1 of them", r) and not evaluate_condition("all of them", r)
    with pytest.raises(ConditionError):
        evaluate_condition("a and unknown", r)
    with pytest.raises(ConditionError):
        evaluate_condition("a and (b", r)


def test_rule_set_loads_with_expected_tiers():
    assert {r.ref: r.tier for r in RULES} == {"squ-amsi-001": 1, "squ-amsi-002": 2, "squ-amsi-003": 2, "squ-amsi-005": 2,
                                              "squ-amsi-006": 2, "squ-amsi-007": 2, "squ-amsi-008": 2, "squ-amsi-010": 2, "squ-amsi-004": 3, "squ-amsi-009": 4}
    assert all(r.version and r.sha256 and r.confidence in ("low", "medium", "high", "very_high") for r in RULES)
    assert {r.ref for r in RULES if r.kind != "event"} == {"squ-amsi-004", "squ-amsi-009"}


@pytest.mark.parametrize("case", [(e["event_uid"], ref, want) for e in FIX["events"] for ref, want in e["expect"].items()],
                         ids=lambda c: f"{c[0]}|{c[1]}")
def test_labelled_fixture_events(case):
    uid, ref, want = case
    event = next(e for e in FIX["events"] if e["event_uid"] == uid)
    rule = next(r for r in RULES if r.ref == ref)
    assert (rule.match(event) is not None) is want


# ---------------------------------------------------------------- correlation rules
def chain(offset_s=0.0, parent="powershell.exe", process_sensor="sysmon", payload=PROTECT):
    t = lambda s: f"2026-01-01T00:00:{s:06.3f}Z"
    pimg = PS.replace("powershell.exe", parent)
    return [
        ev("p1", process_sensor, t(1.0 + offset_s), "process_create", pid=200, ppid=100, process_name="csc.exe", parent_process_name=parent,
           process_guid="{g200}" if process_sensor == "sysmon" else None, fields={"EventID": 1, "Image": CSC, "ParentImage": pimg}),
        ev("p2", process_sensor, t(1.05 + offset_s), "process_create", pid=201, ppid=200, process_name="cvtres.exe", parent_process_name="csc.exe",
           process_guid="{g201}" if process_sensor == "sysmon" else None, fields={"EventID": 1, "Image": CVT, "ParentImage": CSC}),
        ev("m1", "ps_4103", t(1.2), "module_invocation", pid=100, event_code=4103, fields={"EventID": 4103, "CommandName": "Add-Type", "Payload": payload}),
    ]


def fired(events, strategy="standard"):
    return sorted(d["rule_id"] for d in ENGINE.evaluate(events, strategy))


def test_full_chain_fires_every_tier():
    assert fired(chain()) == ["squ-amsi-001", "squ-amsi-004", "squ-amsi-005", "squ-amsi-007", "squ-amsi-009"]
    d = next(x for x in ENGINE.evaluate(chain()) if x["rule_id"] == "squ-amsi-009")
    assert d["matched"]["sequence"] == ["create:csc.exe", "create:cvtres.exe", "module:Add-Type"] and d["sensors"] == ["ps_4103", "sysmon"]


def test_benign_allocation_fires_tier1_and_compiler_rule_only():
    alloc = "[DllImport(\"kernel32.dll\")] static extern IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p); VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04);"
    assert fired(chain(payload=alloc)) == ["squ-amsi-001", "squ-amsi-007"]


def test_process_evidence_outside_the_timespan_breaks_correlation():
    assert fired(chain(offset_s=45)) == ["squ-amsi-001", "squ-amsi-005", "squ-amsi-007"]
    assert "squ-amsi-004" in fired(chain(offset_s=15)) and "squ-amsi-009" not in fired(chain(offset_s=15))   # 30 s vs 5 s span


def test_standard_needs_sysmon_enhanced_accepts_4688():
    only_4688 = chain(process_sensor="sec_4688")
    assert "squ-amsi-004" not in fired(only_4688, "standard")
    assert {"squ-amsi-004", "squ-amsi-009"} <= set(fired(only_4688, "enhanced"))


def test_unrelated_host_is_not_correlated():
    events = chain()
    events[2]["pid"] = 999                       # script evidence from a different PowerShell process
    assert "squ-amsi-004" not in fired(events)


def test_building_block_rule_emits_no_detection_of_its_own():
    assert "squ-amsi-008" not in fired(chain())


def test_evaluability_distinguishes_missing_unverified_and_not_applicable():
    r004 = ENGINE.by_name["squ_amsi_004"]
    raw = {"state": "not_observed", "basis": "raw_events"}
    obs = {"ps_4104": raw, "ps_4103": raw, "sysmon": raw, "sec_4688": raw}
    assert ENGINE.evaluable(r004, obs, {}, set())[0] is True
    assert ENGINE.evaluable(r004, {**obs, "sysmon": {"state": "missing", "basis": "none"}}, {}, set())[:2] == (False, "missing")
    assert ENGINE.evaluable(r004, {**obs, "sysmon": {"state": "missing", "basis": "none"}}, {}, set(), "enhanced")[0] is True
    inline = {"state": "observed", "basis": "inline_count"}
    assert ENGINE.evaluable(ENGINE.by_name["squ_amsi_001"], {"ps_4104": inline, "ps_4103": inline}, {}, set())[:2] == (False, "unverified")
    assert ENGINE.evaluable(ENGINE.by_name["squ_amsi_001"], obs, {}, {"ps_4104", "ps_4103"})[:2] == (False, "missing")   # content withheld
    na = {"state": "not_applicable", "basis": "none"}
    assert ENGINE.evaluable(ENGINE.by_name["squ_amsi_007"], {"sysmon": na, "sec_4688": na}, {}, set())[:2] == (False, "not_applicable")
    assert ENGINE.evaluable(ENGINE.by_name["squ_amsi_002"], obs, {"sysmon": {1, 5}}, set())[:2] == (False, "unverified")   # no Event ID 10 in run
    assert ENGINE.evaluable(ENGINE.by_name["squ_amsi_002"], obs, {"sysmon": {1, 10}}, set())[0] is True


# ---------------------------------------------------------------- correlation engine
def proc(uid, sensor, ts, pid, ppid, name, parent=None, guid=None, act="process_create"):
    return ev(uid, sensor, ts, act, pid=pid, ppid=ppid, process_name=name, parent_process_name=parent, process_guid=guid, record_id=uid)


def test_two_sensors_reporting_one_creation_merge_into_one_instance():
    evs = [proc("a", "sec_4688", "2026-01-01T00:00:01.000Z", 10, 1, "csc.exe", "powershell.exe"),
           proc("b", "sysmon", "2026-01-01T00:00:01.004Z", 10, 1, "csc.exe", "powershell.exe", "{g}"),
           proc("c", "sysmon", "2026-01-01T00:00:01.070Z", 10, None, "csc.exe", guid="{g}", act="process_terminate")]
    inst = correlation.process_instances(evs)
    assert len(inst) == 1 and inst[0]["sensors"] == {"sec_4688", "sysmon"} and inst[0]["lifetime_ms"] == 70.0
    xs = correlation.cross_sensor_matches(evs)
    assert len(xs["matched"]) == 1 and xs["matched"][0]["delta_ms"] == 4.0 and xs["agreement"] == 1.0


def test_pid_reuse_is_detected_and_parents_resolved_by_time():
    evs = [proc("a", "sysmon", "2026-01-01T00:00:01Z", 10, 1, "old.exe", "host.exe", "{g1}"),
           proc("a2", "sysmon", "2026-01-01T00:00:02Z", 10, None, "old.exe", guid="{g1}", act="process_terminate"),
           proc("b", "sysmon", "2026-01-01T00:00:10Z", 10, 1, "new.exe", "host.exe", "{g2}"),
           proc("c", "sysmon", "2026-01-01T00:00:11Z", 20, 10, "child.exe", "new.exe", "{g3}")]
    tree = correlation.build_process_tree(evs)
    assert len(tree["pid_reuse"]) == 1 and tree["pid_reuse"][0]["pid"] == 10 and tree["pid_reuse"][0]["gap_s"] == 9.0
    new = next(n for n in tree["nodes"].values() if n["image"] == "new.exe")
    old = next(n for n in tree["nodes"].values() if n["image"] == "old.exe")
    assert len(new["children"]) == 1 and old["children"] == []          # child attaches to the later instance of pid 10
    root = tree["nodes"][tree["roots"][0]]
    assert root["inferred"] and root["pid"] == 1 and len(root["children"]) == 2


def test_cross_sensor_reports_unmatched_records():
    evs = [proc("a", "sec_4688", "2026-01-01T00:00:01Z", 10, 1, "a.exe"), proc("b", "sysmon", "2026-01-01T00:00:09Z", 10, 1, "a.exe", guid="{g}")]
    xs = correlation.cross_sensor_matches(evs)
    assert xs["matched"] == [] and xs["only_sec_4688"] == ["a"] and xs["only_sysmon"] == ["b"] and xs["agreement"] == 0.0


def test_deduplicate_keeps_first_record():
    a = ev("a", "ps_4103", "2026-01-01T00:00:01Z", record_id="5", channel="psop")
    b = ev("b", "ps_4103", "2026-01-01T00:00:01Z", record_id="5", channel="psop")
    c = ev("c", "ps_4103", "2026-01-01T00:00:01Z", record_id="5", channel="other")
    unique, dups = correlation.deduplicate([a, b, c])
    assert [e["event_uid"] for e in unique] == ["a", "c"] and dups == [("b", "a")]


def test_find_sequence_is_ordered_and_bounded():
    evs = [ev(str(i), "s", f"2026-01-01T00:00:0{i}Z", activity=a) for i, a in enumerate(["x", "a", "b", "c"])]
    is_ = lambda name: (lambda e: e["activity"] == name)
    assert [e["activity"] for e in correlation.find_sequence(evs, [is_("a"), is_("b"), is_("c")], 5)] == ["a", "b", "c"]
    assert correlation.find_sequence(evs, [is_("b"), is_("a")], 5) is None            # wrong order
    assert correlation.find_sequence(evs, [is_("a"), is_("c")], 1) is None            # outside the span


def test_time_windows_split_on_silence():
    evs = [ev(str(i), "s", t) for i, t in enumerate(["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.5Z", "2026-01-01T00:00:05Z"])]
    assert [len(w) for w in correlation.time_windows(evs, 1.0)] == [2, 1]


def test_telemetry_gaps():
    gaps = {g["sensor"]: g["kind"] for g in correlation.telemetry_gaps(
        {"sysmon": "yes", "ps_4104": "no", "sec_4688": "yes", "defender": "no"},
        {"sysmon": "not_observed", "ps_4104": "observed", "sec_4688": "missing", "defender": "unverified", "ps_4103": "not_observed"})}
    assert gaps == {"sysmon": "expected_absent", "ps_4104": "unexpected_present", "sec_4688": "not_collected", "defender": "unverified"}


# ---------------------------------------------------------------- statistics
def test_wilson_and_exact_intervals_against_published_values():
    lo, hi = stats.clopper_pearson_ci(1, 4)
    assert (round(lo, 4), round(hi, 4)) == (0.0063, 0.8059)            # exact binomial, x=1, n=4
    lo, hi = stats.wilson_ci(1, 4)
    assert (round(lo, 3), round(hi, 3)) == (0.046, 0.699)
    assert stats.clopper_pearson_ci(0, 5)[0] == 0.0 and round(stats.clopper_pearson_ci(0, 5)[1], 4) == 0.5218
    assert stats.clopper_pearson_ci(5, 5)[1] == 1.0 and stats.wilson_ci(0, 0) is None


def test_exact_interval_matches_scipy_independently():
    for k, n in [(0, 3), (1, 4), (3, 7), (9, 10)]:
        ref = sps.binomtest(k, n).proportion_ci(0.95, method="exact")
        got = stats.clopper_pearson_ci(k, n)
        assert math.isclose(got[0], ref.low, abs_tol=1e-9) and math.isclose(got[1], ref.high, abs_tol=1e-9)


def test_confusion_metrics_and_undefined_denominators():
    m = stats.confusion_metrics(tp=1, fp=1, tn=4, fn=3)
    assert (m["precision"]["rate"], m["recall"]["rate"], m["specificity"]["rate"], m["false_positive_rate"]["rate"]) == (0.5, 0.25, 0.8, 0.2)
    assert m["f1"] == round(2 * 0.5 * 0.25 / 0.75, 4) and m["accuracy"]["rate"] == round(5 / 9, 4)
    assert m["class_balance"]["majority_class_accuracy"] == round(5 / 9, 4)
    empty = stats.confusion_metrics(0, 0, 0, 0)
    assert empty["precision"]["rate"] is None and empty["recall"]["rate"] is None and empty["f1"] is None


def test_cochrans_q_worked_example():
    # 6 blocks x 3 conditions. Column totals 5, 3, 1; row totals 2,2,2,1,1,1.
    # Q = (k-1)(k*sum(Cj^2) - T^2) / (k*T - sum(Ri^2)) = 2*(3*35 - 81) / (27 - 15) = 4.0
    q = stats.cochrans_q([[1, 1, 0], [1, 1, 0], [1, 0, 1], [1, 0, 0], [1, 0, 0], [0, 1, 0]])
    assert q["statistic"] == 4.0 and q["df"] == 2 and math.isclose(q["p_value"], float(sps.chi2.sf(4.0, 2)), abs_tol=1e-4)
    assert q["informative_blocks"] == 6 and q["valid"]


def test_cochrans_q_degenerate_is_not_reported_as_agreement():
    q = stats.cochrans_q([[1, 1, 1], [0, 0, 0], [0, 0, 0]])
    assert q["p_value"] is None and q["verdict"] == "insufficient_data" and "degenerate" in q["note"]


def test_fisher_matches_scipy_and_flags_uninformative_margins():
    f = stats.fisher_exact(8, 2, 1, 5)
    assert math.isclose(f["p_value"], float(sps.fisher_exact([[8, 2], [1, 5]])[1]), abs_tol=1e-4) and f["valid"]
    small = stats.fisher_exact(1, 4, 0, 5)                     # the project's actual tier comparison
    assert small["verdict"] == "insufficient_data" and small["min_attainable_p"] >= 0.05
    assert stats.fisher_exact(2, 0, 0, 3)["odds_ratio"] == "infinite"


def test_chi_squared_refuses_small_expected_counts():
    c = stats.chi_squared([[1, 3], [1, 3], [0, 4]])
    assert c["verdict"] == "insufficient_data" and c["min_expected"] < 5
    ok = stats.chi_squared([[30, 10], [10, 30]])
    ref = sps.chi2_contingency([[30, 10], [10, 30]], correction=False)
    assert ok["valid"] and math.isclose(ok["statistic"], ref[0], abs_tol=1e-3) and ok["verdict"] == "significant"


def test_friedman_needs_enough_blocks_and_matches_scipy():
    assert stats.friedman([[1, 1, 1], [2, 2, 2]])["verdict"] == "insufficient_data"
    data = [[1, 2, 3], [2, 3, 1], [1, 3, 2], [1, 2, 4], [2, 4, 5], [1, 5, 6]]
    f = stats.friedman(data)
    ref = sps.friedmanchisquare(*[[r[j] for r in data] for j in range(3)])
    assert f["valid"] and math.isclose(f["statistic"], float(ref[0]), abs_tol=1e-3)


def test_mcnemar_exact():
    assert stats.mcnemar_exact(0, 0)["verdict"] == "insufficient_data"
    assert stats.mcnemar_exact(1, 0)["verdict"] == "insufficient_data"            # one discordant pair can never be significant
    m = stats.mcnemar_exact(9, 0)
    assert m["valid"] and math.isclose(m["p_value"], 2 * 0.5 ** 9, abs_tol=1e-4) and m["verdict"] == "significant"


def test_no_nan_or_infinity_reaches_json():
    for obj in (stats.fisher_exact(2, 0, 0, 3), stats.cochrans_q([[1, 1], [1, 1]]), stats.confusion_metrics(0, 0, 0, 0), stats.chi_squared([[0, 0], [0, 0]])):
        json.loads(json.dumps(obj, allow_nan=False))
