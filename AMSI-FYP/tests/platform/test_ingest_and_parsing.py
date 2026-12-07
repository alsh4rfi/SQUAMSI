"""Ingestion of the real lab runs, with counts checked against the raw files by hand."""

from __future__ import annotations

import json
import shutil
from datetime import timezone

import pytest

from arp import db, ingest, parsing

from .conftest import RUN1, RUN2, RUN3

# Counted directly from the JSON files in results/amsi-research-output (see docs/DATA_PROVENANCE.md):
# unique observed records, duplicate records, synthetic records, executions.
KNOWN = {RUN1: (9, 4, 1, 10), RUN2: (15, 4, 1, 10), RUN3: (26, 4, 1, 23)}


# ---------------------------------------------------------------- parsing
def test_timestamp_with_offset_is_converted_to_utc():
    dt = parsing.parse_ts("2026-10-26T05:43:31.6260276-07:00")
    assert dt.tzinfo == timezone.utc and (dt.hour, dt.minute, dt.second) == (12, 43, 31)
    assert parsing.utc_str("2026-10-26T12:43:31.7330402Z") == "2026-10-26T12:43:31.733040Z"


def test_naive_timestamp_is_rejected_not_guessed():
    assert parsing.parse_ts("2026-10-26 12:43:31") is None
    assert parsing.parse_ts("not a time") is None and parsing.parse_ts(None) is None


def test_4688_message_yields_real_pids_not_the_system_pid():
    msg = ("A new process has been created.\r\n\r\nCreator Subject:\r\n\tAccount Name:\t\tqusay_ad\r\n\r\n"
           "Process Information:\r\n\tNew Process ID:\t\t0x2414\r\n\tNew Process Name:\tC:\\Windows\\x\\cvtres.exe\r\n"
           "\tCreator Process ID:\t0x12f0\r\n\tCreator Process Name:\tC:\\Windows\\x\\csc.exe\r\n\tProcess Command Line:\t\r\n")
    e = parsing.normalise({"Id": 4688, "RecordId": 1, "TimeCreated": "2026-10-26T12:43:31.6795428Z", "ProcessId": 4, "Message": msg}, "Security")
    assert (e["pid"], e["ppid"]) == (0x2414, 0x12F0)
    assert (e["process_name"], e["parent_process_name"]) == ("cvtres.exe", "csc.exe")
    assert e["sensor_id"] == "sec_4688" and e["activity"] == "process_create"


def test_sysmon_message_yields_process_not_the_sysmon_service_pid():
    msg = ("Process Create:\r\nUtcTime: 2026-10-26 12:43:31.679\r\nProcessGuid: {g1}\r\nProcessId: 9236\r\n"
           "Image: C:\\W\\cvtres.exe\r\nParentProcessGuid: {g0}\r\nParentProcessId: 4848\r\nParentImage: C:\\W\\csc.exe\r\n")
    e = parsing.normalise({"Id": 1, "RecordId": 65, "TimeCreated": "2026-10-26T12:43:31.6830670Z", "ProcessId": 3176, "Message": msg},
                          "Microsoft-Windows-Sysmon/Operational")
    assert (e["pid"], e["ppid"], e["process_guid"]) == (9236, 4848, "{g1}")
    assert e["fields"]["ParentImage"].endswith("csc.exe")


def test_4104_script_text_is_separated_from_the_trailer():
    msg = "Creating Scriptblock text (1 of 1):\r\n{ $_ * 2 }\r\n\r\nScriptBlock ID: a8bcd137-1048-4c49-80ac-832487bfc5f7\r\nPath: C:\\x.ps1"
    f = parsing.parse_4104(msg)
    assert f["ScriptBlockText"] == "{ $_ * 2 }" and f["ScriptBlockId"].startswith("a8bcd137") and f["Path"] == "C:\\x.ps1"


def test_truncation_flag_only_at_the_harness_limit():
    mk = lambda n: parsing.normalise({"Id": 4103, "RecordId": 1, "TimeCreated": "2026-10-26T12:00:00Z", "Message": "x" * n},
                                     "Microsoft-Windows-PowerShell/Operational")["truncated"]
    assert (mk(1999), mk(2000), mk(5000)) == (0, 1, 0)


def test_inline_count_parsing():
    assert ingest.parse_inline_counts('{"scriptblock_4104":0,"security_4688":2,"sysmon":4,"module_4103":1}') == \
        {"ps_4104": 0, "sec_4688": 2, "sysmon": 4, "ps_4103": 1}
    assert ingest.parse_inline_counts('{"defender_triggered":false,"scriptblock_logged":false,"string_keywords":5}') == {"ps_4104": 0, "defender": 0}
    assert ingest.parse_inline_counts("sysmon_events=4") == {"sysmon": 4}
    assert ingest.parse_inline_counts("latency_ms=-1") == {"ps_4104": 0}
    assert ingest.parse_inline_counts("sum=10100") == {} and ingest.parse_inline_counts(None) == {}


# ---------------------------------------------------------------- historical runs
@pytest.mark.parametrize("run_id", [RUN1, RUN2, RUN3])
def test_event_counts_match_the_raw_files(env, run_id):
    c = env["conn"]
    unique, dups, synthetic, execs = KNOWN[run_id]
    q = lambda sql: db.scalar(c, sql, (run_id,))
    assert q("SELECT COUNT(*) FROM events WHERE run_id = ? AND duplicate_of IS NULL AND provenance = 'observed'") == unique
    assert q("SELECT COUNT(*) FROM events WHERE run_id = ? AND duplicate_of IS NOT NULL") == dups
    assert q("SELECT COUNT(*) FROM events WHERE run_id = ? AND provenance = 'synthetic'") == synthetic
    assert q("SELECT COUNT(*) FROM executions WHERE run_id = ?") == execs


def test_counts_can_be_recomputed_from_raw_files_independently(env):
    """Independent recount straight from the JSON, not via the ingestion code path."""
    run_dir = env["paths"].runs / RUN3
    seen = set()
    for stem, channel in parsing.FILE_SOURCES.items():
        p = run_dir / f"{stem}.json"
        if p.exists():
            for r in json.loads(p.read_text(encoding="utf-8-sig")):
                seen.add((channel, r["RecordId"]))
    assert len(seen) == KNOWN[RUN3][0]


def test_synthetic_record_is_labelled_and_never_observed(env):
    rows = db.rows(env["conn"], "SELECT * FROM events WHERE run_id = ? AND summary LIKE 'SYNTHETIC%'", (RUN3,))
    assert len(rows) == 1 and rows[0]["provenance"] == "synthetic" and rows[0]["execution_id"].endswith(":B03")
    assert "never written to an event log" in rows[0]["channel"]


def test_all_stored_times_are_utc(env):
    for t in ("ts_utc",):
        assert db.scalar(env["conn"], f"SELECT COUNT(*) FROM events WHERE {t} NOT LIKE '%Z'") == 0
    assert db.scalar(env["conn"], "SELECT COUNT(*) FROM executions WHERE started_utc NOT LIKE '%Z'") == 0
    x = db.one(env["conn"], "SELECT started_utc, params_json FROM executions WHERE execution_id = ?", (f"{RUN3}:B02",))
    assert x["started_utc"].startswith("2026-10-26T12:43:31.626") and "-07:00" in x["params_json"]


def test_groups_c_d_e_have_no_raw_events_and_are_marked_inline(env):
    c = env["conn"]
    assert db.scalar(c, "SELECT COUNT(*) FROM events WHERE run_id = ? AND (execution_id LIKE '%:C0%' OR execution_id LIKE '%:D0%' OR execution_id LIKE '%:E0%')", (RUN3,)) == 0
    bases = {r["basis"] for r in db.rows(c, "SELECT DISTINCT basis FROM observations WHERE execution_id LIKE ?", (f"{RUN3}:C0%",))}
    assert bases <= {"inline_count", "none"} and "raw_events" not in bases
    o = db.one(c, "SELECT * FROM observations WHERE execution_id = ? AND sensor_id = 'sysmon'", (f"{RUN3}:C02",))
    assert (o["state"], o["event_count"], o["basis"]) == ("observed", 4, "inline_count")


def test_missing_telemetry_is_never_recorded_as_not_observed(env):
    c = env["conn"]
    # ETW was never collected; Defender is unverified; Run 1 has neither Sysmon (not installed) nor 4688 (not collected).
    assert {r["state"] for r in db.rows(c, "SELECT DISTINCT state FROM observations WHERE sensor_id LIKE 'etw_%'")} == {"missing"}
    assert {r["state"] for r in db.rows(c, "SELECT DISTINCT state FROM observations WHERE sensor_id = 'defender' AND execution_id LIKE ?", (f"{RUN3}:A0%",))} == {"unverified"}
    for sensor in ("sysmon", "sec_4688"):
        assert {r["state"] for r in db.rows(c, "SELECT DISTINCT state FROM observations WHERE run_id = ? AND sensor_id = ?", (RUN1, sensor))} == {"missing"}
    st = {r["sensor_id"]: r["state"] for r in db.rows(c, "SELECT sensor_id, state FROM sensor_status WHERE run_id = ?", (RUN1,))}
    assert st["sysmon"] == "unavailable" and st["sec_4688"] == "not_collected" and st["etw_amsi"] == "registered_only"
    assert db.one(c, "SELECT state FROM sensor_status WHERE run_id = ? AND sensor_id = 'sysmon'", (RUN2,))["state"] == "not_collected"


def test_background_process_is_not_attributed_to_the_test(env):
    e = db.one(env["conn"], "SELECT * FROM events WHERE run_id = ? AND process_name = 'smartscreen.exe' AND sensor_id = 'sysmon'", (RUN3,))
    assert e["attribution"] == "time_window_only"
    o = db.one(env["conn"], "SELECT event_count FROM observations WHERE execution_id = ? AND sensor_id = 'sysmon'", (f"{RUN3}:A03",))
    assert o["event_count"] == 2          # notepad create + terminate; smartscreen excluded


def test_harness_events_are_flagged(env):
    rows = db.rows(env["conn"], "SELECT summary FROM events WHERE run_id = ? AND is_harness = 1 AND duplicate_of IS NULL", (RUN3,))
    assert len(rows) == 3 and sum("RecordId" in r["summary"] for r in rows) == 2


def test_every_dataset_file_has_a_verified_checksum(env):
    res = ingest.verify_checksums(env["conn"], env["paths"], dataset_only=True)
    assert res["verified"] > 0 and res["failed"] == []


# ---------------------------------------------------------------- idempotency and immutability
def test_reingest_is_a_no_op(fresh):
    first = ingest.ingest_all(fresh["conn"], fresh["paths"])
    n = db.scalar(fresh["conn"], "SELECT COUNT(*) FROM events")
    second = ingest.ingest_all(fresh["conn"], fresh["paths"])
    assert [r["status"] for r in first] == ["ingested"] * 3 and [r["status"] for r in second] == ["unchanged"] * 3
    assert db.scalar(fresh["conn"], "SELECT COUNT(*) FROM events") == n


def test_changed_historical_run_is_refused(fresh):
    ingest.ingest_all(fresh["conn"], fresh["paths"])
    target = fresh["paths"].runs / RUN1 / "module_4103.json"
    target.write_text(target.read_text(encoding="utf-8-sig").replace("Add-Type", "Add-Typ3"), encoding="utf-8")
    res = {r["run_id"]: r for r in ingest.ingest_all(fresh["conn"], fresh["paths"])}
    assert res[RUN1]["status"] == "refused" and "immutable" in res[RUN1]["error"]
    assert ingest.verify_checksums(fresh["conn"], fresh["paths"], RUN1)["failed"][0]["problem"] == "checksum mismatch"


def test_harness_v2_format_gives_groups_c_to_e_real_events(fresh):
    """A constructed v2-format directory (test fixture, not lab data): events exist for every group
    and each sensor's query status is explicit, so Defender is 'not observed' rather than 'unverified'."""
    src = fresh["paths"].runs / RUN3
    dst = fresh["paths"].runs / "run_20991231_000000"
    shutil.copytree(src, dst)
    s = json.loads((dst / "run_summary.json").read_text(encoding="utf-8-sig"))
    s.update(run_id="run_20991231_000000", harness_version=2)
    c02 = next(t for t in s["test_results"] if t["test_id"] == "C02")
    c02.update(output="sensor_test_c02", start="2026-10-26T12:43:42.1021087Z", end="2026-10-26T12:43:43.2138613Z")
    (dst / "run_summary.json").write_text(json.dumps(s), encoding="utf-8")
    events = json.loads((dst / "module_4103.json").read_text(encoding="utf-8-sig"))
    events.append({"Id": 4103, "RecordId": 99001, "TimeCreated": "2026-10-26T12:43:42.5000000Z", "ProcessId": 11752,
                   "Message": "CommandInvocation(Add-Type): \"Add-Type\"\r\n\r\n\r\nContext:\r\n        Command Name = Add-Type\r\n"})
    (dst / "module_4103.json").write_text(json.dumps(events), encoding="utf-8")
    (dst / "sensor_query_status.json").write_text(json.dumps({"defender": {"status": "empty", "count": 0}, "ps_4103": {"status": "ok", "count": 3}}), encoding="utf-8")
    r = ingest.ingest_run(fresh["conn"], dst, fresh["paths"])
    assert r["status"] == "ingested"
    o = db.one(fresh["conn"], "SELECT * FROM observations WHERE execution_id = 'run_20991231_000000:C02' AND sensor_id = 'ps_4103'")
    assert (o["state"], o["basis"], o["event_count"]) == ("observed", "raw_events", 1)
    d = db.one(fresh["conn"], "SELECT state, basis FROM observations WHERE execution_id = 'run_20991231_000000:A01' AND sensor_id = 'defender'")
    assert (d["state"], d["basis"]) == ("not_observed", "raw_events")
    assert db.one(fresh["conn"], "SELECT state FROM sensor_status WHERE run_id = 'run_20991231_000000' AND sensor_id = 'defender'")["state"] == "collected_empty"
