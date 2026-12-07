"""Scoring of the real runs, variant profiles, evidence, reports and the job pipeline."""

from __future__ import annotations

import json
import shutil

import pytest

from arp import analysis, catalog, db, evidence, ingest, pipeline, reports, variants
from arp.__main__ import bootstrap

from .conftest import RUN1, RUN2, RUN3


def outcomes(conn, run_id):
    aid = analysis.current_analysis_id(conn, run_id)
    return {(o["experiment_id"], o["scope"]): o for o in db.rows(conn, """
        SELECT o.*, x.experiment_id FROM outcomes o JOIN executions x USING (execution_id) WHERE o.analysis_id = ?""", (aid,))}


def emu(conn, profile, ref=RUN3):
    r = db.one(conn, """SELECT run_id FROM runs WHERE kind = 'variant_emulation' AND profile_id = ? AND parent_run_id = ?
                        AND json_extract(params_json, '$.customised') = 0""", (profile, ref))
    return r["run_id"]


# ---------------------------------------------------------------- catalogue
def test_matrix_has_23_experiments_in_five_groups(env):
    c = env["conn"]
    assert db.scalar(c, "SELECT COUNT(*) FROM experiments") == 23
    assert {r["group_id"]: r["n"] for r in db.rows(c, "SELECT group_id, COUNT(*) n FROM experiments GROUP BY group_id")} == {"A": 5, "B": 5, "C": 5, "D": 3, "E": 5}
    assert all(e["hypothesis"] and e["ground_truth_rationale"] for e in catalog.EXPERIMENTS)


def test_ground_truth_equals_the_harness_safety_label(env):
    s = json.loads((env["paths"].runs / RUN3 / "run_summary.json").read_text(encoding="utf-8-sig"))
    for t in s["test_results"]:
        assert catalog.BY_ID[t["test_id"]]["ground_truth"] == {"benign": "negative", "simulation": "positive"}[t["safety"]]


# ---------------------------------------------------------------- scoring of the lab runs
def test_run3_combined_confusion_matrix(env):
    m = analysis.run_metrics(env["conn"], RUN3, ["combined", "tier1", "tier2", "tier3", "tier4"])
    assert [(m[s]["tp"], m[s]["fp"], m[s]["tn"], m[s]["fn"]) for s in ("combined", "tier1", "tier2", "tier3", "tier4")] == \
        [(1, 1, 4, 3), (1, 1, 4, 3), (1, 1, 4, 3), (1, 0, 5, 3), (1, 0, 5, 3)]
    assert m["combined"]["excluded"] == {"synthetic_only": 1, "unverified": 12, "not_applicable": 1}
    assert m["combined"]["executions"] == 23 and m["combined"]["evaluable"] == 9


def test_b02_detected_at_every_tier_and_a04_is_a_low_tier_false_positive(env):
    o = outcomes(env["conn"], RUN3)
    assert [o[("B02", s)]["classification"] for s in ("tier1", "tier2", "tier3", "tier4")] == ["TP"] * 4
    assert [o[("A04", s)]["classification"] for s in ("tier1", "tier2", "tier3", "tier4")] == ["FP", "FP", "TN", "TN"]
    assert o[("B02", "rule:squ-amsi-005")]["outcome"] == "detected" and o[("A04", "rule:squ-amsi-005")]["outcome"] == "not_detected"


def test_inert_string_experiments_are_false_negatives_with_the_reason_stated(env):
    o = outcomes(env["conn"], RUN3)
    for exp in ("B01", "B05"):
        assert o[(exp, "combined")]["classification"] == "FN" and "never written to a logged script block" in o[(exp, "combined")]["reason"]
    assert "no observable" in o[("B04", "combined")]["reason"]


def test_missing_or_unverified_outcomes_are_never_scored(env):
    """The central invariant: absence of telemetry is never a detection result."""
    n = db.scalar(env["conn"], """SELECT COUNT(*) FROM outcomes WHERE outcome IN ('missing','unverified','not_applicable')
                                  AND classification IN ('TP','FP','TN','FN')""")
    assert n == 0
    assert db.scalar(env["conn"], "SELECT COUNT(*) FROM outcomes WHERE classification IN ('TP','FP','TN','FN') AND outcome NOT IN ('detected','not_detected')") == 0


def test_groups_c_d_e_are_unverified_not_missed(env):
    o = outcomes(env["conn"], RUN3)
    states = {o[(e, "combined")]["outcome"] for e in catalog.EXPERIMENT_IDS if e[0] in "CDE"}
    assert states <= {"unverified", "missing", "not_applicable"} and all(o[(e, "combined")]["classification"] == "excluded" for e in catalog.EXPERIMENT_IDS if e[0] in "CDE")


def test_synthetic_record_is_reported_but_excluded(env):
    o = outcomes(env["conn"], RUN3)
    assert {o[("B03", s)]["classification"] for s in ("combined", "tier1", "tier2", "tier3")} == {"synthetic_only"}
    d = db.rows(env["conn"], "SELECT evidence_provenance FROM detections WHERE execution_id = ?", (f"{RUN3}:B03",))
    assert [x["evidence_provenance"] for x in d] == ["synthetic"]


def test_cross_sensor_tiers_are_missing_when_process_telemetry_is_absent(env):
    for run in (RUN1, RUN2):          # Run 1: no Sysmon, no 4688. Run 2: Sysmon installed but not collected.
        o = outcomes(env["conn"], run)
        assert {o[(e, "tier3")]["outcome"] for e in ("A04", "B02")} == {"missing"}
        assert o[("B02", "tier3")]["classification"] == "excluded"
    assert outcomes(env["conn"], RUN1)[("B02", "rule:squ-amsi-007")]["outcome"] == "missing"
    assert outcomes(env["conn"], RUN2)[("B02", "rule:squ-amsi-007")]["outcome"] == "detected"      # via Security 4688


def test_every_detection_has_the_required_attributes(env):
    for d in db.rows(env["conn"], "SELECT * FROM detections"):
        assert d["detection_id"] and d["name"] and d["severity"] and d["description"] and d["rule_version"] and d["ts_utc"]
        assert d["tier"] in (1, 2, 3, 4) and d["confidence_class"] in ("low", "medium", "high", "very_high")
        assert json.loads(d["event_uids_json"]) and json.loads(d["sensors_json"]) and json.loads(d["matched_json"])["indicators"]


def test_time_to_detect_is_measured_from_execution_start(env):
    o = outcomes(env["conn"], RUN3)[("B02", "tier2")]
    assert o["latency_ms"] is not None and 0 <= o["latency_ms"] < 2000


# ---------------------------------------------------------------- versioning
def test_analysis_is_idempotent_and_supersedes_on_rule_change(fresh):
    paths, conn = fresh["paths"], fresh["conn"]
    ingest.ingest_all(conn, paths)
    a1 = analysis.analyse_run(conn, RUN3, paths=paths)
    a2 = analysis.analyse_run(conn, RUN3, paths=paths)
    assert a1["created"] and not a2["created"] and a1["analysis_id"] == a2["analysis_id"]
    before = db.rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? ORDER BY execution_id, scope", (a1["analysis_id"],))

    rule = paths.sigma / "squ_amsi_007_powershell_csc.yml"
    text = rule.read_text(encoding="utf-8")
    rule.write_text(text.replace("level: low", "level: medium"), encoding="utf-8")
    with pytest.raises(ValueError, match="Bump the version"):
        analysis.get_engine(conn, paths)                      # edited rule with unchanged version is refused
    rule.write_text(text.replace("level: low", "level: medium").replace('version: "1.0.0"', 'version: "1.0.1"'), encoding="utf-8")
    a3 = analysis.analyse_run(conn, RUN3, paths=paths)
    row = db.one(conn, "SELECT * FROM analyses WHERE analysis_id = ?", (a3["analysis_id"],))
    assert a3["analysis_id"] != a1["analysis_id"] and row["supersedes"] == a1["analysis_id"] and "rule set changed" in row["change_note"]
    assert db.one(conn, "SELECT is_current FROM analyses WHERE analysis_id = ?", (a1["analysis_id"],))["is_current"] == 0
    after = db.rows(conn, "SELECT * FROM outcomes WHERE analysis_id = ? ORDER BY execution_id, scope", (a1["analysis_id"],))
    assert before == after                                    # the superseded analysis is preserved unchanged


# ---------------------------------------------------------------- ablation and cross-run
def test_ablation_is_computed_from_events(env):
    ab = json.loads(db.one(env["conn"], "SELECT results_json r FROM analyses WHERE kind = 'ablation' AND scope = ? AND is_current = 1", (RUN3,))["r"])
    assert ab["baseline_detections"] == 9 and set(ab["sensors"]) == {"ps_4103", "ps_4104", "sec_4688", "sysmon"}
    assert ab["sensors"]["sysmon"]["rules_lost_entirely"] == ["squ-amsi-004", "squ-amsi-009"] and ab["sensors"]["sysmon"]["became_not_detected"] == 0
    assert ab["sensors"]["ps_4103"]["detections_lost"] == 5 and ab["sensors"]["ps_4104"]["detections_lost"] == 0


def test_cross_run_reports_degenerate_agreement_and_environment_change(env):
    cr = analysis.cross_run(env["conn"])
    s = cr["scopes"]["combined"]
    assert (s["identical_outcome"], s["compared"], s["not_comparable"]) == (10, 10, 0)
    assert s["cochrans_q"]["verdict"] == "insufficient_data"          # identical outcomes: no test result, by design
    assert cr["scopes"]["tier3"]["compared"] == 0 and cr["scopes"]["tier3"]["not_comparable"] == 10
    assert "sysmon_installed" in cr["environment_differences"]
    assert cr["event_counts"]["sysmon"] == [None, None, 11] and cr["event_counts"]["sec_4688"] == [None, 6, 6]
    assert cr["friedman_event_counts"]["verdict"] == "insufficient_data"


# ---------------------------------------------------------------- variant profiles
def test_six_profiles_defined_with_required_attributes(env):
    ps = [db.expand(p) for p in db.rows(env["conn"], "SELECT * FROM profiles ORDER BY sort_order")]
    assert [p["profile_id"] for p in ps] == ["BASELINE", "VAR-A", "VAR-B", "VAR-C", "VAR-D", "VAR-E"]
    assert all(p["description"] and p["hypothesis"] and p["variables"] and p["expected"] and p["safety_classification"] for p in ps)


def test_default_profiles_were_executed_and_evaluated(env):
    for pid in ("VAR-A", "VAR-B", "VAR-C", "VAR-D", "VAR-E"):
        h = json.loads(db.one(env["conn"], "SELECT results_json r FROM analyses WHERE kind = 'hypothesis' AND scope = ? AND is_current = 1", (emu(env["conn"], pid),))["r"])
        assert h["verdict"] == "supported", (pid, h["checks"])
        assert all(c["passed"] is True for c in h["checks"]) and h["n_executions"] == 10
    d = json.loads(db.one(env["conn"], "SELECT results_json r FROM analyses WHERE kind = 'hypothesis' AND scope = ? AND is_current = 1", (emu(env["conn"], "VAR-D"),))["r"])
    assert {c["check"] for c in d["checks"]} >= {"timing shift alone removes them", "process relabelling alone removes them"}   # two variables, tested one at a time


def test_variant_a_reproduces_the_baseline_exactly(env):
    base, a = outcomes(env["conn"], RUN3), outcomes(env["conn"], emu(env["conn"], "VAR-A"))
    for key, o in a.items():
        if "synthetic_only" not in (o["classification"], base[key]["classification"]):
            assert (o["outcome"], o["classification"]) == (base[key]["outcome"], base[key]["classification"]), key


def test_removed_sensor_yields_missing_never_not_detected(env):
    c = outcomes(env["conn"], emu(env["conn"], "VAR-C"))
    assert {c[(e, "sensor:sysmon")]["outcome"] for e in ("A01", "A04", "B02")} == {"missing"}
    assert {c[(e, "tier3")]["outcome"] for e in ("A04", "B02")} == {"missing"}
    assert c[("B02", "tier1")]["classification"] == "TP"            # content detection unaffected


def test_withheld_content_makes_content_rules_missing(env):
    b = outcomes(env["conn"], emu(env["conn"], "VAR-B"))
    assert {b[(e, "tier1")]["outcome"] for e in ("A04", "B01", "B02")} == {"missing"}
    assert b[("A04", "rule:squ-amsi-007")]["outcome"] == b[("B02", "rule:squ-amsi-007")]["outcome"] == "detected"
    n = db.scalar(env["conn"], "SELECT COUNT(*) FROM events WHERE run_id = ? AND content_withheld = 1 AND fields_json LIKE '%VirtualProtect%'", (emu(env["conn"], "VAR-B"),))
    assert n == 0


def test_timing_shift_loses_correlation_with_rules_still_evaluable(env):
    d = outcomes(env["conn"], emu(env["conn"], "VAR-D"))
    assert d[("B02", "tier3")]["outcome"] == "not_detected" and d[("B02", "tier4")]["outcome"] == "not_detected"
    assert d[("B02", "rule:squ-amsi-005")]["outcome"] == "detected"


def test_enhanced_strategy_recovers_detection_without_sysmon(env):
    e = outcomes(env["conn"], emu(env["conn"], "VAR-E"))
    assert e[("B02", "tier3")]["classification"] == "TP" and e[("A04", "tier3")]["classification"] == "TN"
    assert e[("B02", "sensor:sysmon")]["outcome"] == "missing"


def test_emulated_events_are_never_labelled_observed(env):
    c = env["conn"]
    assert db.scalar(c, "SELECT COUNT(*) FROM events e JOIN runs r USING (run_id) WHERE r.kind = 'variant_emulation' AND e.provenance = 'observed'") == 0
    assert db.scalar(c, "SELECT COUNT(*) FROM events e JOIN runs r USING (run_id) WHERE r.kind = 'variant_emulation' AND e.provenance = 'derived' AND e.derived_from IS NULL") == 0
    assert {r["data_provenance"] for r in db.rows(c, "SELECT data_provenance FROM runs WHERE kind = 'variant_emulation'")} <= {"derived", "derived+synthetic"}
    assert db.scalar(c, "SELECT COUNT(*) FROM events e JOIN runs r USING (run_id) WHERE r.kind = 'lab_collection' AND e.provenance = 'derived'") == 0


def test_comparison_separates_lost_visibility_from_lost_detection(env):
    c = env["conn"]
    cmp = variants.compare(c, RUN3, [emu(c, p) for p in ("VAR-A", "VAR-C", "VAR-D")])
    by = {p["profile_id"]: p for p in cmp["profiles"]}
    assert cmp["n_executions"] == 10 and (cmp["positives"], cmp["negatives"]) == (5, 5)
    assert by["VAR-A"]["footprint"]["tier_outcomes_made_unevaluable"] == 0 and by["VAR-A"]["footprint"]["tier_detections_lost_to_non_detection"] == 0
    fc = by["VAR-C"]["footprint"]
    assert fc["tier_outcomes_made_unevaluable"] == 18 and fc["tier_detections_lost_to_non_detection"] == 0 and "not evidence that anything went undetected" in fc["statement"]
    assert fc["delta_event_volume"] == -11
    fd = by["VAR-D"]["footprint"]
    assert fd["tier_detections_lost_to_non_detection"] > 0 and fd["tier_outcomes_made_unevaluable"] == 0
    assert by["VAR-C"]["paired_vs_baseline"]["tier3"]["mcnemar"]["verdict"] == "insufficient_data"


def test_profile_variables_are_validated(env):
    with pytest.raises(variants.VariantError):
        variants.validate_variables({"command": "anything"})
    with pytest.raises(variants.VariantError):
        variants.validate_variables({"sensors_unavailable": ["defender"]})
    with pytest.raises(variants.VariantError):
        variants.validate_variables({"timing_profile": "stretched"})                 # needs a non-zero offset
    with pytest.raises(variants.VariantError):
        variants.run_profile(env["conn"], "BASELINE", RUN3, None, env["engine"], env["paths"])


def test_custom_variables_are_recorded_and_not_judged_by_the_default_hypothesis(fresh):
    paths, conn = fresh["paths"], fresh["conn"]
    bootstrap(conn, paths, say=lambda _m: None)
    custom = {"timing_offset_s": 15, "process_context": "recorded", "include_synthetic": False}     # change timing only
    r1 = variants.run_profile(conn, "VAR-D", RUN3, custom, None, paths)
    r2 = variants.run_profile(conn, "VAR-D", RUN3, custom, None, paths)
    assert r1["customised"] and r1["hypothesis"]["verdict"] == "inconclusive"
    assert r1["created"] and not r2["created"] and r1["run_id"] == r2["run_id"]         # deterministic, immutable
    o = outcomes(conn, r1["run_id"])
    assert o[("B02", "tier3")]["outcome"] == "detected" and o[("B02", "tier4")]["outcome"] == "not_detected"   # 15 s: inside 30 s, outside 5 s


# ---------------------------------------------------------------- evidence
REQUIRED = ["experiment_configuration.json", "environment_manifest.json", "sensor_configuration.json", "execution_timestamps.csv",
            "normalized_events.jsonl", "observations.json", "detections.json", "outcomes.csv", "statistics.json", "execution_log.txt",
            "checksums.sha256", "manifest.json", "README.txt"]


def test_every_run_has_a_complete_verified_reproducible_package(env):
    c, paths = env["conn"], env["paths"]
    for r in db.rows(c, "SELECT run_id, kind FROM runs WHERE kind != 'live_session'"):
        pkg = evidence.package_dir(paths, r["run_id"], analysis.current_analysis_id(c, r["run_id"]))
        assert all((pkg / f).exists() for f in REQUIRED), r["run_id"]
        assert len(list((pkg / "rules").glob("*.yml"))) == 10 and any((pkg / "raw").iterdir())
        assert pkg.with_suffix(".zip").exists()
        rep = evidence.reproduce(pkg)
        assert rep["integrity"]["ok"] and rep["reproduced"] and rep["outcomes_compared"] > 0, r["run_id"]


def test_tampered_package_fails_verification_and_reproduction(env, tmp_path):
    src = evidence.package_dir(env["paths"], RUN3, analysis.current_analysis_id(env["conn"], RUN3))
    pkg = tmp_path / "pkg"
    shutil.copytree(src, pkg)
    f = pkg / "outcomes.csv"
    f.write_text(f.read_text(encoding="utf-8").replace("not_detected,FN", "detected,TP", 1), encoding="utf-8")
    v = evidence.verify(pkg)
    assert not v["ok"] and v["failed"][0]["path"] == "outcomes.csv"
    rep = evidence.reproduce(pkg)
    assert not rep["reproduced"] and rep["differences"]


# ---------------------------------------------------------------- reports
def test_reports_in_four_formats_from_stored_results(env):
    c, paths = env["conn"], env["paths"]
    out = {f: reports.generate(c, f, run_id=RUN3, paths=paths) for f in ("html", "pdf", "csv", "json")}
    for f, r in out.items():
        p = paths.root / r["path"]
        assert p.exists() and p.stat().st_size > 500 and len(r["sha256"]) == 64
    html = (paths.root / out["html"]["path"]).read_text(encoding="utf-8")
    for heading in ("1. Experiment overview", "2. Research hypothesis", "3. Methodology", "4. Laboratory configuration", "5. Experimental conditions",
                    "6. Detection matrix", "7. Statistical findings", "8. Limitations", "9. Interpretation", "10. Evidence references"):
        assert heading in html
    assert "Measured: telemetry collected" in html and "No interpretation has been entered" in html
    assert (paths.root / out["pdf"]["path"]).read_bytes()[:4] == b"%PDF"
    data = json.loads((paths.root / out["json"]["path"]).read_text(encoding="utf-8"))
    m = data["statistics"]["metrics"]["combined"]
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 4, 3)                # the report carries the stored numbers
    rows = (paths.root / out["csv"]["path"]).read_text(encoding="utf-8").splitlines()
    assert len(rows) == 24 and rows[0].startswith("run_id,data_provenance,experiment_id")


def test_emulated_report_is_labelled_and_interpretation_is_author_text(env):
    c, paths = env["conn"], env["paths"]
    rid = emu(c, "VAR-C")
    html = (paths.root / reports.generate(c, "html", run_id=rid, paths=paths)["path"]).read_text(encoding="utf-8")
    assert "Emulated: recorded lab telemetry transformed" in html and "Not a lab measurement and not a bypass" in html
    with db.write(c):
        c.execute("INSERT OR REPLACE INTO author_notes VALUES (?,?,?,?)", (f"interpretation:{rid}", "Our reading of this profile.", "Test Author", db.utcnow()))
    r = reports.generate(c, "html", run_id=rid, paths=paths)
    html = (paths.root / r["path"]).read_text(encoding="utf-8")
    assert r["interpretation_entered"] and "Our reading of this profile." in html and "Test Author" in html
    with db.write(c):
        c.execute("DELETE FROM author_notes WHERE note_key = ?", (f"interpretation:{rid}",))
    cmp = reports.generate(c, "html", reference_run_id=RUN3, compare_run_ids=[rid], paths=paths)
    assert "Detection footprint relative to baseline" in (paths.root / cmp["path"]).read_text(encoding="utf-8")


# ---------------------------------------------------------------- pipeline
def test_pipeline_job_records_ten_stages(env):
    c, paths = env["conn"], env["paths"]
    job = pipeline.get_job(c, pipeline.submit(c, "replay", {"run_id": RUN3, "profile_id": "BASELINE", "experiment_id": "B02"}, paths, background=False))
    assert job["status"] == "completed" and [s["status"] for s in job["stages"]] == ["completed"] * 10
    assert [s["key"] for s in job["stages"]] == [k for k, _ in pipeline.STAGES] and all(s["duration_ms"] is not None for s in job["stages"])
    assert "re-normalised from raw files; all match" in job["stages"][5]["detail"] and "nothing is executed on any host" in job["stages"][0]["detail"]
    assert job["result"]["analysis_id"] == analysis.current_analysis_id(c, RUN3) and job["log"].count("completed") >= 10


def test_pipeline_failure_is_recorded_and_remaining_stages_skipped(env):
    c = env["conn"]
    job = pipeline.get_job(c, pipeline.submit(c, "replay", {"run_id": "run_does_not_exist"}, env["paths"], background=False))
    assert job["status"] == "failed" and job["stages"][0]["status"] == "failed" and {s["status"] for s in job["stages"][1:]} == {"skipped"}
    assert "not an ingested lab run" in job["result"]["error"]


def test_stale_jobs_are_recovered(env):
    c = env["conn"]
    with db.write(c):
        c.execute("INSERT INTO jobs VALUES ('JOB-stale','replay','stale','running',?,NULL,'{}','[]','','{}')", (db.utcnow(),))
    assert pipeline.recover_stale(c) >= 1
    assert db.one(c, "SELECT status FROM jobs WHERE job_id = 'JOB-stale'")["status"] == "failed"
