"""HTTP API tests and safety tests."""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

import pytest

from arp import db

from .conftest import REPO, RUN3

API = "/api/v1"
GETS = ["/meta", "/notifications", "/overview", "/runs", f"/runs/{RUN3}", "/experiments", "/experiments/B02", f"/executions/{RUN3}:B02",
        f"/events?run_id={RUN3}", "/detections", "/detection-matrix", "/detection-matrix?mode=profiles", "/timeline", "/correlation",
        "/sensors", "/statistics", "/rules", "/rules/squ-amsi-004/source", "/profiles", "/profiles/compare", "/jobs", "/evidence",
        "/reports", "/notes/interpretation:x", "/live/status", "/lab-config", "/settings", "/system"]
PAGES = ["/", "/live", "/experiments", "/variant-lab", "/detections", "/telemetry", "/correlation", "/sensors", "/statistics", "/rules",
         "/reports", "/evidence", "/lab-config", "/settings", "/demo"]


@pytest.mark.parametrize("path", GETS)
def test_get_endpoints_return_strict_json(client, path):
    r = client.get(API + path)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    json.loads(r.get_data(as_text=True), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"non-JSON constant {c}")))


@pytest.mark.parametrize("path", PAGES)
def test_every_navigation_route_serves_the_shell(client, path):
    r = client.get(path)
    body = r.get_data(as_text=True)
    assert r.status_code == 200 and 'id="main"' in body and body.count('class="nav-item"') == 15


def test_unknown_routes(client):
    assert client.get("/nope").status_code == 404
    assert client.get(API + "/nope").get_json() == {"error": "not found"}
    assert client.get(API + "/runs/nope").status_code == 404 and client.get(API + "/events/nope").status_code == 404


# ---------------------------------------------------------------- numbers come from storage
def test_overview_kpis_equal_values_computed_from_the_database(client, env):
    c = env["conn"]
    o = client.get(API + f"/overview?run_id={RUN3}").get_json()
    k = {x["key"]: x for x in o["kpis"]}
    assert k["events"]["value"] == db.scalar(c, "SELECT COUNT(*) FROM events WHERE run_id = ? AND duplicate_of IS NULL AND provenance IN ('observed','derived')", (RUN3,))
    aid = db.one(c, "SELECT analysis_id a FROM analyses WHERE kind = 'detection' AND scope = ? AND is_current = 1", (RUN3,))["a"]
    cls = lambda x: db.scalar(c, "SELECT COUNT(*) FROM outcomes WHERE analysis_id = ? AND scope = 'combined' AND classification = ?", (aid, x))
    assert k["detections"]["value"] == cls("TP") and k["fp"]["value"] == cls("FP")
    assert k["coverage"]["value"] == f"{round(cls('TP') / (cls('TP') + cls('FN')) * 100)}%"
    assert k["sensors"]["value"] == f"{db.scalar(c, 'SELECT COUNT(*) FROM sensor_status WHERE run_id = ? AND state = ? AND sensor_id NOT IN (?, ?)', (RUN3, 'verified', 'ps_aux', 'system'))} / 7"
    assert k["experiments"]["value"] == db.scalar(c, "SELECT COUNT(*) FROM experiments") == 23
    assert k["events"]["delta"]["against"] == "Run 2" and o["data_mode"] == "historical"
    assert all(i["basis"] and i["detail"] for i in o["insights"]) and len(o["insights"]) >= 4


def test_changing_the_data_changes_the_dashboard(client, env):
    """No hard-coded metrics: an emulated run with different outcomes yields different figures."""
    emu = db.one(env["conn"], "SELECT run_id FROM runs WHERE profile_id = 'VAR-D' AND json_extract(params_json, '$.customised') = 0")["run_id"]
    a = client.get(API + f"/overview?run_id={RUN3}").get_json()
    b = client.get(API + f"/overview?run_id={emu}").get_json()
    assert a["metrics"]["tier3"]["tp"] == 1 and b["metrics"]["tier3"]["tp"] == 0
    assert b["provenance"]["run"].startswith("derived") and "Emulated" in b["provenance"]["statement"]


def test_no_research_numbers_are_hard_coded_in_the_frontend():
    """The legacy headline figures must not appear anywhere in the application code."""
    banned = re.compile(r"66\.67|0\.770|\b77 ?%|0\.7696|p = 0\.546")
    for p in list((REPO / "dashboard").rglob("*.js")) + list((REPO / "dashboard").rglob("*.html")) + list((REPO / "dashboard").glob("*.py")) + list((REPO / "arp").glob("*.py")):
        if "vendor" in p.parts:
            continue
        text = p.read_text(encoding="utf-8")
        if p.name == "api.py":
            text = text.split('"legacy_warning"')[0] + text.split('"sections"')[-1]      # the one place that quotes them, as a warning
        assert not banned.search(text), p


# ---------------------------------------------------------------- events
def test_events_pagination_sorting_and_filters(client):
    base = API + f"/events?run_id={RUN3}"
    p1 = client.get(base + "&page_size=10&facets=1").get_json()
    p2 = client.get(base + "&page_size=10&page=2").get_json()
    assert p1["total"] == 24 and p1["pages"] == 3 and len(p1["items"]) == 10 and not {e["event_uid"] for e in p1["items"]} & {e["event_uid"] for e in p2["items"]}
    assert {f["value"] for f in p1["facets"]["sensor_id"]} >= {"sysmon", "sec_4688", "ps_4103"}
    assert client.get(base + "&page_size=100000").get_json()["page_size"] == 200           # capped: the browser never gets everything
    desc = client.get(base + "&sort=ts_utc&dir=desc").get_json()["items"]
    assert desc[0]["ts_utc"] >= desc[-1]["ts_utc"]
    assert {e["sensor_id"] for e in client.get(base + "&sensor=sysmon").get_json()["items"]} == {"sysmon"}
    assert client.get(base + "&event_code=4688").get_json()["total"] == 6
    assert client.get(base + "&experiment=B02").get_json()["total"] == 8
    assert client.get(base + "&process=notepad").get_json()["total"] == 3
    hit = client.get(base + "&q=VirtualProtect&detected=1").get_json()
    assert hit["total"] == 1 and set(hit["items"][0]["rules_matched"]) == {"squ-amsi-001", "squ-amsi-005", "squ-amsi-004", "squ-amsi-009"}
    assert client.get(base + "&from=2026-10-26T12:43:31.6&to=2026-10-26T12:43:31.75").get_json()["total"] == 11
    assert client.get(base + "&include_harness=1&include_duplicates=1").get_json()["total"] == 31
    assert client.get(base + "&provenance=synthetic").get_json()["total"] == 1
    assert client.get(base + "&sort=fields_json;DROP TABLE events").status_code == 200        # unknown sort key falls back safely


def test_event_detail_gives_raw_and_normalised_views(client):
    d = client.get(API + f"/events/{RUN3}:psop:1054").get_json()
    assert d["raw"]["RecordId"] == 1054 and "VirtualProtect" in d["raw"]["Message"] and "VirtualProtect" in d["event"]["fields"]["Payload"]
    assert d["execution"]["experiment_id"] == "B02" and len(d["detections"]) == 4 and d["evidence"]["sha256"] and d["evidence"]["index"] == 0
    assert d["event"]["truncated"] == 1 and any(c["kind"] == "host_session" for c in d["correlations"])
    s = client.get(API + f"/events/{RUN3}:sysmon:64").get_json()
    assert s["event"]["pid"] == 4848 and s["parent"]["pid"] == 11752 and len(s["related"]) >= 3


def test_derived_event_points_back_to_the_observed_record(client, env):
    emu = db.one(env["conn"], "SELECT run_id FROM runs WHERE profile_id = 'VAR-D' AND json_extract(params_json, '$.customised') = 0")["run_id"]
    d = client.get(API + f"/events/{emu}:sysmon:64").get_json()
    assert d["event"]["provenance"] == "derived" and d["event"]["derived_from"] == f"{RUN3}:sysmon:64"
    assert d["raw"]["RecordId"] == 64 and "Derived event" in d["raw_note"] and d["event"]["fields"]["_time_shift_s"] == 45


def test_export_csv_and_json(client):
    r = client.get(API + f"/events/export?run_id={RUN3}&format=csv&sensor=sysmon")
    lines = r.get_data(as_text=True).strip().splitlines()
    assert r.mimetype == "text/csv" and "attachment" in r.headers["Content-Disposition"] and len(lines) == 12 and lines[0].startswith("event_uid,run_id")
    j = json.loads(client.get(API + f"/events/export?run_id={RUN3}&format=json").get_data(as_text=True))
    assert j["total_matching"] == 24 and len(j["events"]) == 24 and "fields" in j["events"][0]


# ---------------------------------------------------------------- matrices, rules, profiles
def test_detection_matrix_uses_all_five_states(client):
    m = client.get(API + f"/detection-matrix?run_id={RUN3}").get_json()
    states = {c["outcome"] for r in m["rows"] for c in r["cells"].values()}
    assert states == {"detected", "not_detected", "missing", "unverified", "not_applicable"} and len(m["rows"]) == 23 and len(m["sensors"]) == 7
    p = client.get(API + "/detection-matrix?mode=profiles").get_json()
    assert [r["label"] for r in p["rows"]] == ["BASELINE", "VAR-A", "VAR-B", "VAR-C", "VAR-D", "VAR-E"]
    by = {r["label"]: r for r in p["rows"]}
    assert by["VAR-C"]["cells"]["sysmon"]["outcome"] == "missing" and by["BASELINE"]["cells"]["sysmon"]["outcome"] == "detected"


def test_rules_endpoint_and_rule_testing(client):
    rules = client.get(API + "/rules").get_json()["rules"]
    assert len(rules) == 10 and {r["rule_id"] for r in rules if r["rule_id"] <= "squ-amsi-004"} == {f"squ-amsi-00{i}" for i in range(1, 5)}
    by = {r["rule_id"]: r for r in rules}
    assert by["squ-amsi-002"]["status"] == "no applicable telemetry in dataset" and by["squ-amsi-005"]["status"].startswith("validated")
    assert all(r["description"] and r["falsepositives"] and r["version"] and r["severity"] for r in rules)
    fx = client.post(API + "/rules/test", json={"dataset": "fixtures"}).get_json()
    assert fx["provenance"] == "synthetic" and all(x["passed"] == x["total"] for x in fx["results"]) and sum(x["total"] for x in fx["results"]) >= 25
    lab = client.post(API + "/rules/test", json={"dataset": RUN3, "rule_id": "squ-amsi-001"}).get_json()
    assert lab["provenance"] == "observed" and (lab["results"][0]["tp"], lab["results"][0]["fp"]) == (1, 1)
    assert client.post(API + "/rules/test", json={"dataset": "nope"}).status_code == 400


def test_profiles_and_comparison(client):
    d = client.get(API + "/profiles").get_json()
    assert [p["profile_id"] for p in d["profiles"]] == ["BASELINE", "VAR-A", "VAR-B", "VAR-C", "VAR-D", "VAR-E"]
    assert all(p["runs"] and p["hypothesis"] for p in d["profiles"]) and set(d["variables"]["choices"]) == set(d["variables"]["defaults"])
    cmp = client.get(API + "/profiles/compare").get_json()
    assert len(cmp["profiles"]) == 6 and cmp["profiles"][0]["is_baseline"]
    assert client.get(API + "/profiles/compare?runs=nope").status_code == 400


# ---------------------------------------------------------------- jobs and writes
def wait_job(client, job_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        j = client.get(API + f"/jobs/{job_id}").get_json()
        if j["status"] in ("completed", "failed"):
            return j
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_job_lifecycle_and_validation(client):
    assert client.post(API + "/jobs", json={"run_id": "x"}).status_code == 400
    assert client.post(API + "/jobs", json={"run_id": RUN3, "profile_id": "VAR-Z"}).status_code == 400
    assert client.post(API + "/jobs", json={"run_id": RUN3, "profile_id": "VAR-B", "variables": {"shell": "x"}}).status_code == 400
    assert client.post(API + "/jobs", json={"run_id": RUN3, "variables": {"script_content": "withheld"}}).status_code == 400
    r = client.post(API + "/jobs", json={"run_id": RUN3, "profile_id": "VAR-C", "variables": {"sensors_unavailable": ["sec_4688"]}})
    assert r.status_code == 202
    j = wait_job(client, r.get_json()["job_id"])
    assert j["status"] == "completed" and len(j["stages"]) == 10 and j["result"]["run_id"].startswith("emu_varc_") and j["result"]["hypothesis"] == "inconclusive"
    pkg = client.get(API + "/download?path=" + j["result"]["package"])
    assert pkg.status_code == 200 and pkg.data[:2] == b"PK"


def test_notes_settings_reports_and_evidence_endpoints(client):
    assert client.put(API + "/notes/interpretation:test", json={"text": "hello", "author": "A"}).get_json()["text"] == "hello"
    assert client.get(API + "/notes/interpretation:test").get_json()["author"] == "A"
    assert client.put(API + "/settings", json={"table_page_size": 7}).status_code == 400
    assert client.put(API + "/settings", json={"live_channels": ["nope"]}).status_code == 400
    assert client.put(API + "/settings", json={"table_page_size": 100}).get_json()["table_page_size"] == 100
    client.put(API + "/settings", json={"table_page_size": 50})
    g = client.post(API + "/reports/generate", json={"run_id": RUN3, "formats": ["html", "csv"]}).get_json()
    assert [r["format"] for r in g["reports"]] == ["html", "csv"]
    assert client.post(API + "/reports/generate", json={"run_id": RUN3, "format": "docx"}).status_code == 400
    assert any(x["rel_path"].endswith(".html") for x in client.get(API + "/reports").get_json()["generated"])
    ev = client.get(API + "/evidence").get_json()["runs"]
    assert all(r["package_current"] and len(r["package_contents"]) >= 20 for r in ev)
    v = client.post(API + "/evidence/verify", json={"package": ev[0]["package"]["rel_path"].replace(".zip", ""), "reproduce": True}).get_json()
    assert v["reproduced"] is True
    assert client.post(API + "/evidence/verify", json={"package": "../../etc"}).status_code == 400
    assert client.post(API + "/system/ingest", json={}).get_json()["results"][0]["status"] == "unchanged"


def test_download_is_confined_to_project_output_folders(client):
    assert client.get(API + "/download?path=detection-rules/sigma/squ_amsi_001_script_keywords.yml").status_code == 200
    for bad in ("../outside.txt", "arp/db.py", "data/platform.sqlite", "results/../arp/db.py", "C:/Windows/win.ini", ""):
        assert client.get(API + "/download?path=" + bad).status_code == 404, bad


def test_live_collector_is_off_by_default_and_honest_about_it(client):
    s = client.get(API + "/live/status").get_json()
    assert s["active"] is False and s["mode"] == "historical" and "historical" in s["statement"]
    etw = [x for x in s["sensors"] if x["sensor_id"].startswith("etw_")]
    assert len(etw) == 2 and all(x["verified"] is False and "not subscribed" in x["note"] for x in etw)
    assert client.post(API + "/live/start", json={"channels": []}).status_code == 409
    assert client.delete(API + f"/live/session/{RUN3}").status_code == 400                  # lab runs cannot be deleted
    assert client.get(API + "/meta").get_json()["collection"]["active"] is False


# ---------------------------------------------------------------- safety
PROHIBITED = [
    (r"Set-MpPreference", "changes Defender settings"),
    (r"DisableRealtimeMonitoring|DisableIOAVProtection|DisableScriptScanning", "disables protection"),
    (r"Stop-Service\b.*(WinDefend|EventLog)|sc(\.exe)?\s+stop", "stops a security or logging service"),
    (r"Marshal\]?::Copy|Marshal\.Copy\s*\(", "writes into process memory"),
    (r"WriteProcessMemory", "writes into process memory"),
    (r"0xB8\s*,\s*0x57|\\xb8\\x57|B8\s?57\s?00\s?07\s?80", "AmsiScanBuffer patch bytes"),
    (r"amsiInitFailed['\"]?\s*,\s*['\"]?NonPublic.*SetValue", "reflection-based AMSI disable"),
    (r"-EncodedCommand|-enc\s", "encoded command execution"),
    (r"GetProcAddress\s*\(\s*\w+\s*,\s*['\"]Amsi", "resolves an AMSI function address"),
    (r"NtProtectVirtualMemory\s*\(", "direct protection-change call"),
    (r"LoadLibrary\w*\s*\(\s*['\"]amsi", "loads amsi.dll for tampering"),
]
EXECUTABLE = [p for root in ("arp", "dashboard", "scripts/lab") for p in (REPO / root).rglob("*") if p.suffix in (".py", ".ps1", ".js", ".html") and "vendor" not in p.parts]


@pytest.mark.parametrize("pattern,why", PROHIBITED)
def test_no_prohibited_operation_in_platform_code(pattern, why):
    rx = re.compile(pattern, re.I)
    for p in EXECUTABLE:
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            assert not rx.search(line), f"{p.relative_to(REPO)}:{n} {why}: {line.strip()[:120]}"


def test_platform_code_was_scanned():
    names = {p.name for p in EXECUTABLE}
    assert {"variants.py", "live.py", "lab_run_v2.ps1", "api.py", "app.js"} <= names and len(EXECUTABLE) > 30


def test_harness_memory_operations_never_touch_amsi_and_are_on_a_data_page():
    ps = (REPO / "scripts" / "lab" / "lab_run_v2.ps1").read_text(encoding="utf-8")
    assert "VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04)" in ps and ps.count("VirtualFree(mem, 0, 0x8000)") == 2
    assert "amsi.dll" not in ps.split("#>", 1)[1].lower() and "Set-ItemProperty" not in ps and "New-ItemProperty" not in ps
    assert "ExecutionPolicy" not in ps and "Invoke-WebRequest" not in ps


def test_variant_engine_cannot_emit_commands():
    src = (REPO / "arp" / "variants.py").read_text(encoding="utf-8")
    assert "subprocess" not in src and "base64" not in src and "os.system" not in src and "powershell" not in src.replace("powershell.exe", "")
    assert not (REPO / "src" / "experiments" / "variant_engine.py").exists()                 # the obfuscating engine is retired
    assert (REPO / "legacy" / "variant_engine_v1" / "variant_engine.py").exists()


def test_live_collector_only_reads():
    src = (REPO / "arp" / "live.py").read_text(encoding="utf-8")
    script = src.split('_PS = r"""')[1].split('"""')[0]
    verbs = set(re.findall(r"\b(Get|Set|New|Remove|Stop|Start|Clear|Enable|Disable|Write|Invoke|Add|Register|Unregister)-[A-Za-z]+", script))
    assert verbs == {"Get"}, verbs
    assert "wevtutil" not in script and "logman query providers" in script and "logman start" not in src and "logman create" not in src


def test_original_lab_data_is_byte_identical_to_the_untouched_source():
    """The working copy's raw runs must equal the original project folder, if it is still alongside."""
    original = REPO.parent / "amsi-research-platform" / "results" / "amsi-research-output"
    if not original.exists():
        pytest.skip("original project folder not present")
    for p in sorted(original.rglob("*")):
        if p.is_file():
            q = REPO / "results" / "amsi-research-output" / p.relative_to(original)
            assert q.exists() and hashlib.sha256(q.read_bytes()).hexdigest() == hashlib.sha256(p.read_bytes()).hexdigest(), p.name


def test_historical_reports_and_legacy_database_are_preserved():
    for rel in ("reports/statistical_analysis.json", "reports/detection_matrix.csv", "reports/amsi_research_report.html", "data/metadata.sqlite",
                "detection-rules/archive/v1/amsi_suspicious_script.yml", "docs/archive/2026-11-21/COMPREHENSIVE_TECHNICAL_AUDIT.md", "scripts/preflight/full_lab_run.ps1"):
        assert (REPO / rel).exists(), rel
