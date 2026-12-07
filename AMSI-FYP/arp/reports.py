"""Report generation (HTML, PDF, CSV, JSON) from stored results.

Reports state facts with their sample sizes. The Interpretation section is
text entered by the authors in the application; when none has been entered the
report says so. Nothing in a report is machine-written interpretation.
"""

from __future__ import annotations

import csv
import html
import io
import json
import sqlite3
from pathlib import Path
from typing import Any

from . import ANALYSIS_VERSION, __version__, analysis, catalog, variants
from .db import expand, loads, one, rows, utcnow, write
from .ingest import sha256_file
from .paths import Paths, get_paths

STATE_LABEL = {"detected": "Detected", "not_detected": "Not detected", "not_applicable": "Not applicable",
               "missing": "Missing telemetry", "unverified": "Unverified"}
PROVENANCE_TEXT = {
    "observed": "Measured: telemetry collected from Windows event channels on the lab VM.",
    "derived": "Emulated: recorded lab telemetry transformed by a documented profile. Not a lab measurement and not a bypass.",
    "derived+synthetic": "Emulated, with labelled synthetic records added. Detections resting only on synthetic records are reported separately and excluded from metrics.",
    "live": "Live session on the analysis host. Not an experiment; no ground truth.",
}
STATIC_LIMITATIONS = [
    "No AMSI bypass was executed. Experiments are harmless simulations of adjacent behaviour; results describe detection of those simulations only.",
    "Rules were written with this dataset in view. There is no held-out data, so reported rates are in-sample and optimistic.",
    "All lab runs were taken on one host in one session. They are repeated measures, not independent samples.",
    "Microsoft Defender and ETW (AMSI, Kernel-Audit) were not exercised: Defender results are unverified and ETW was never collected.",
    "Event messages were truncated to 2,000 characters by the collection harness.",
]


def _pct(p: dict[str, Any] | None) -> str:
    if not p or p.get("rate") is None:
        return "no data (n = 0)"
    lo, hi = p["ci_exact"]
    return f"{p['rate'] * 100:.0f}% ({p['successes']}/{p['n']}; 95% CI {lo * 100:.0f}-{hi * 100:.0f}%)"


def run_report_data(conn: sqlite3.Connection, run_id: str) -> dict[str, Any]:
    run = expand(one(conn, "SELECT * FROM runs WHERE run_id = ?", (run_id,)))
    if not run:
        raise KeyError(run_id)
    aid = analysis.current_analysis_id(conn, run_id)
    summary = variants.profile_summary(conn, run_id)
    execs = analysis.load_executions(conn, run_id)
    env_run = run_id if run["kind"] == "lab_collection" else run["parent_run_id"]
    man = (expand(one(conn, "SELECT * FROM environment_manifests WHERE run_id = ?", (env_run,))) or {}).get("manifest") or {}
    sensors = rows(conn, """SELECT s.sensor_id, s.name, s.channel, st.state, st.events_collected, st.evidence
                            FROM sensors s LEFT JOIN sensor_status st ON st.sensor_id = s.sensor_id AND st.run_id = ?
                            WHERE s.sensor_id != 'ps_aux' ORDER BY s.sort_order""", (run_id,))
    matrix = []
    for x in execs:
        row = {"experiment_id": x["experiment_id"], "name": x["experiment_name"], "ground_truth": x["ground_truth"]}
        for s in ["combined"] + analysis.SENSOR_SCOPES:
            o = summary["outcomes"][s].get(x["experiment_id"], {})
            row[s] = o.get("outcome")
            row[s + "|cls"] = o.get("classification")
        matrix.append(row)
    dets = [expand(d) for d in rows(conn, "SELECT * FROM detections WHERE analysis_id = ? ORDER BY ts_utc", (aid,))]
    profile = expand(one(conn, "SELECT * FROM profiles WHERE profile_id = ?", (run["profile_id"],))) if run["profile_id"] else None
    ab = one(conn, "SELECT results_json FROM analyses WHERE kind = 'ablation' AND scope = ? AND is_current = 1", (run_id,))
    note = one(conn, "SELECT * FROM author_notes WHERE note_key = ?", (f"interpretation:{run_id}",))
    files = rows(conn, "SELECT rel_path, kind, sha256, size, provenance FROM evidence_files WHERE run_id = ? ORDER BY rel_path", (run_id,))
    m = summary["metrics"]["combined"]
    limits = list(STATIC_LIMITATIONS)
    limits.insert(0, f"Sample: {m['evaluable']} of {m['executions']} execution(s) could be scored at the combined scope "
                     f"({m['positives']} positive, {m['negatives']} negative); {m['excluded_total']} excluded "
                     f"({', '.join(f'{k}: {v}' for k, v in m['excluded'].items()) or 'none'}).")
    return {
        "report_type": "run", "generated_utc": utcnow(), "platform_version": __version__, "analysis_version": ANALYSIS_VERSION,
        "run": {k: run[k] for k in ("run_id", "kind", "label", "started_utc", "finished_utc", "duration_s", "host",
                                    "harness", "data_provenance", "dataset_sha256", "parent_run_id", "notes")},
        "provenance_statement": PROVENANCE_TEXT.get(run["data_provenance"], run["data_provenance"]),
        "analysis_id": aid,
        "overview": {"executions": len(execs), "events": summary["event_total"], "synthetic_events": summary["synthetic_events"],
                     "detections": summary["detections_total"], "detections_synthetic_only": summary["detections_synthetic_only"]},
        "hypothesis": {"profile": profile, "result": summary["hypothesis"],
                       "experiments": [{"experiment_id": x["experiment_id"],
                                        "hypothesis": catalog.BY_ID[x["experiment_id"]]["hypothesis"]} for x in execs]},
        "methodology": {
            "unit_of_analysis": "One execution: an experiment in a run under a profile.",
            "ground_truth": "The harness's safety label recorded at execution time (benign = negative, simulation = positive).",
            "outcome_states": STATE_LABEL,
            "scoring": "TP/FP/TN/FN are assigned only to detected / not-detected outcomes. Missing, unverified and not-applicable outcomes are excluded and listed.",
            "intervals": "Exact (Clopper-Pearson) 95% binomial intervals.",
            "rules": (loads(one(conn, "SELECT params_json p FROM analyses WHERE analysis_id = ?", (aid,))["p"]) or {}).get("rules"),
        },
        "laboratory": {k: man.get(k) for k in ("hostname", "os_caption", "os_build", "ps_version", "is_admin", "defender_realtime",
                                               "defender_signature_version", "sysmon_installed", "sysmon_status",
                                               "scriptblock_logging", "module_logging", "timezone")} | {"manifest_of_run": env_run},
        "sensors": sensors,
        "conditions": {"variables": summary["variables"], "customised": summary["customised"],
                       "experiments": [{"experiment_id": x["experiment_id"], "name": x["experiment_name"],
                                        "ground_truth": x["ground_truth"], "started_utc": x["started_utc"],
                                        "duration_ms": x["duration_ms"], "status": x["exec_status"]} for x in execs]},
        "detection_matrix": matrix,
        "detections": [{k: d[k] for k in ("detection_id", "rule_id", "rule_version", "name", "tier", "severity",
                                          "confidence_class", "execution_id", "ts_utc", "sensors", "event_uids",
                                          "evidence_provenance", "matched")} for d in dets],
        "statistics": {"metrics": summary["metrics"], "sensors": summary["sensors"],
                       "ablation": loads(ab["results_json"]) if ab else None},
        "limitations": limits,
        "interpretation": {"text": note["text"] if note else "", "author": note["author"] if note else "",
                           "updated_utc": note["updated_utc"] if note else None},
        "evidence": files,
    }


def comparison_report_data(conn: sqlite3.Connection, reference_run_id: str, run_ids: list[str]) -> dict[str, Any]:
    cmp = variants.compare(conn, reference_run_id, run_ids)
    note = one(conn, "SELECT * FROM author_notes WHERE note_key = ?", (f"interpretation:compare:{reference_run_id}",))
    return {"report_type": "comparison", "generated_utc": utcnow(), "platform_version": __version__,
            "analysis_version": ANALYSIS_VERSION, "comparison": cmp,
            "provenance_statement": ("BASELINE is measured lab telemetry. Every other profile is an emulation derived from "
                                     "that telemetry. No profile is a bypass and none was executed on a host."),
            "limitations": STATIC_LIMITATIONS + [
                f"All profiles are scored on the same {cmp['n_executions']} execution(s) ({cmp['positives']} positive, "
                f"{cmp['negatives']} negative). Paired tests on a sample this small cannot reach significance."],
            "interpretation": {"text": note["text"] if note else "", "author": note["author"] if note else "",
                               "updated_utc": note["updated_utc"] if note else None}}


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------
_CSS = """
body{font:14px/1.5 'Segoe UI',system-ui,sans-serif;color:#1c2430;max-width:1040px;margin:32px auto;padding:0 24px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:30px 0 8px;padding-bottom:4px;border-bottom:1px solid #d5dbe3}
.meta{color:#5b6675;font-size:12.5px}.prov{border-left:4px solid #2b6cb0;background:#eef4fb;padding:10px 14px;margin:16px 0}
.prov.emu{border-color:#b7791f;background:#fdf6e7}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}th,td{border:1px solid #d5dbe3;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f3f5f8;font-weight:600}td.num{text-align:right;font-variant-numeric:tabular-nums}
.s-detected{background:#fde8e8}.s-not_detected{background:#e8f1fb}.s-missing{background:#f0f0f0;color:#555}
.s-unverified{background:#fdf3d8}.s-not_applicable{background:#fafafa;color:#888}
.empty{color:#8a6d1a;background:#fdf6e7;border:1px dashed #d8b65a;padding:12px}code{font-family:Consolas,monospace;font-size:12px}
ul{margin:6px 0 6px 20px;padding:0}
"""


def _t(rows_: list[list[Any]], header: list[str], classes: list[list[str]] | None = None) -> str:
    out = ["<table><thead><tr>" + "".join(f"<th>{html.escape(str(h))}</th>" for h in header) + "</tr></thead><tbody>"]
    for i, r in enumerate(rows_):
        out.append("<tr>" + "".join(
            f"<td class='{(classes[i][j] if classes else '')}'>{html.escape('' if c is None else str(c))}</td>"
            for j, c in enumerate(r)) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _interp(d: dict[str, Any]) -> str:
    i = d["interpretation"]
    if not i["text"].strip():
        return ("<div class='empty'>No interpretation has been entered. This section is written by the project authors in "
                "the application (Reports &rsaquo; Interpretation). The platform does not generate interpretation.</div>")
    by = f"<p class='meta'>Entered by {html.escape(i['author'] or 'author not named')}, {i['updated_utc']}</p>"
    return "".join(f"<p>{html.escape(p)}</p>" for p in i["text"].split("\n") if p.strip()) + by


def render_html(d: dict[str, Any]) -> str:
    e = html.escape
    if d["report_type"] == "comparison":
        return _render_comparison_html(d)
    r = d["run"]
    emu = r["kind"] != "lab_collection"
    sens = ["combined"] + analysis.SENSOR_SCOPES
    names = {"combined": "Combined"} | {f"sensor:{s[0]}": s[1] for s in catalog.SENSORS}
    mrows, mcls = [], []
    for row in d["detection_matrix"]:
        cells = [row["experiment_id"], row["name"], row["ground_truth"]]
        cls = ["", "", ""]
        for s in sens:
            st = row[s]
            label = STATE_LABEL.get(st, st or "")
            if row[s + "|cls"] == "synthetic_only":
                label += " (synthetic only)"
            cells.append(label)
            cls.append(f"s-{st}")
        mrows.append(cells)
        mcls.append(cls)
    M = d["statistics"]["metrics"]
    srows = [[s, m["tp"], m["fp"], m["tn"], m["fn"], m["excluded_total"], _pct(m["recall"]), _pct(m["precision"]),
              _pct(m["specificity"]), _pct(m["accuracy"])] for s, m in M.items()]
    hyp = d["hypothesis"]
    hyp_html = ""
    if hyp["profile"]:
        res = hyp["result"]
        hyp_html = f"<p><b>{e(hyp['profile']['name'])}.</b> {e(hyp['profile']['hypothesis'])}</p>"
        if res:
            hyp_html += f"<p><b>Result: {e(res['verdict'])}.</b> {e(res['scope_of_claim'])}</p>" + _t(
                [[c["check"], {True: "met", False: "not met", None: "not testable"}[c["passed"]], c["detail"]] for c in res["checks"]],
                ["Criterion", "Status", "Facts"])
    parts = [
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{e(r['label'])} - research report</title><style>{_CSS}</style></head><body>",
        f"<h1>{e(r['label'])}</h1><div class='meta'>AMSI Research &amp; Evaluation Platform {d['platform_version']} &middot; run <code>{e(r['run_id'])}</code> &middot; analysis <code>{e(d['analysis_id'])}</code> &middot; generated {d['generated_utc']}</div>",
        f"<div class='prov {'emu' if emu else ''}'><b>Data provenance.</b> {e(d['provenance_statement'])}</div>",
        "<h2>1. Experiment overview</h2>",
        _t([[d["overview"]["executions"], d["overview"]["events"], d["overview"]["synthetic_events"], d["overview"]["detections"],
             d["overview"]["detections_synthetic_only"], r["started_utc"], r["harness"]]],
           ["Executions", "Events (non-synthetic)", "Synthetic records", "Rule detections", "Detections on synthetic only", "Started (UTC)", "Produced by"]),
        "<h2>2. Research hypothesis</h2>", hyp_html,
        _t([[x["experiment_id"], x["hypothesis"]] for x in hyp["experiments"]], ["Experiment", "Hypothesis"]),
        "<h2>3. Methodology</h2><ul>" + "".join(f"<li><b>{e(k.replace('_', ' ').capitalize())}:</b> {e(str(v))}</li>" for k, v in d["methodology"].items() if k not in ("outcome_states", "rules")) + "</ul>",
        "<p>Rule versions: " + ", ".join(f"<code>{e(k)} v{e(v)}</code>" for k, v in (d["methodology"]["rules"] or {}).items()) + "</p>",
        "<h2>4. Laboratory configuration</h2>",
        _t([[k.replace("_", " "), v] for k, v in d["laboratory"].items()], ["Item", "Value"]),
        _t([[s["name"], s["channel"], s["state"], s["events_collected"], s["evidence"]] for s in d["sensors"]],
           ["Sensor", "Channel", "State", "Events", "Evidence for the state"]),
        "<h2>5. Experimental conditions</h2>",
        (_t([[k.replace("_", " "), json.dumps(v)] for k, v in (d["conditions"]["variables"] or {}).items()], ["Profile variable", "Value"])
         if d["conditions"]["variables"] else "<p>Lab measurement; no profile transformation applied.</p>"),
        _t([[x["experiment_id"], x["name"], x["ground_truth"], x["started_utc"], x["duration_ms"], x["status"]] for x in d["conditions"]["experiments"]],
           ["Experiment", "Name", "Ground truth", "Started (UTC)", "Duration (ms)", "Harness status"]),
        "<h2>6. Detection matrix</h2><p class='meta'>One row per execution. Missing, unverified and not-applicable cells are not counted as non-detections.</p>",
        _t(mrows, ["ID", "Experiment", "Truth"] + [names[s] for s in sens], mcls),
        _t([[x["detection_id"], x["rule_id"] + " v" + x["rule_version"], f"Tier {x['tier']}", x["severity"], x["confidence_class"],
             (x["execution_id"] or "").split(":")[-1], ", ".join(x["sensors"]), x["evidence_provenance"]] for x in d["detections"]],
           ["Detection", "Rule", "Tier", "Severity", "Confidence class", "Execution", "Sensors", "Evidence"]),
        "<h2>7. Statistical findings</h2>",
        _t(srows, ["Scope", "TP", "FP", "TN", "FN", "Excluded", "Recall / coverage", "Precision", "Specificity", "Accuracy"]),
        f"<p class='meta'>{e(M['combined']['accuracy_caveat'])}</p>",
        "<h2>8. Limitations</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in d["limitations"]) + "</ul>",
        "<h2>9. Interpretation</h2>", _interp(d),
        "<h2>10. Evidence references</h2>",
        _t([[f["rel_path"], f["kind"], f["provenance"], f["size"], f["sha256"]] for f in d["evidence"]], ["File", "Kind", "Provenance", "Bytes", "SHA-256"]),
        "</body></html>"]
    return "".join(parts)


def _render_comparison_html(d: dict[str, Any]) -> str:
    e = html.escape
    c = d["comparison"]
    sens = list(catalog.EVALUATED_SENSORS)
    names = {s[0]: s[1] for s in catalog.SENSORS}
    mrows, mcls = [], []
    for p in c["profiles"]:
        row, cls = [p["profile_id"], p["label"], p["data_provenance"]], ["", "", ""]
        for s in sens:
            cell = p["sensors"][s]
            row.append(f"{STATE_LABEL[cell['state']]} ({cell['detected']}/{cell['evaluable']})")
            cls.append(f"s-{cell['state']}")
        mrows.append(row)
        mcls.append(cls)
    srows = []
    for p in c["profiles"]:
        for scope, m in p["metrics"].items():
            srows.append([p["profile_id"], scope, m["tp"], m["fp"], m["tn"], m["fn"], m["excluded_total"], _pct(m["recall"]), _pct(m["precision"])])
    frows = [[p["profile_id"], p["event_total"], p["detections_total"], p["footprint"]["confirmed_detections"],
              p["footprint"]["missed_detections"], p["footprint"]["false_positives"],
              p["footprint"]["tier_outcomes_made_unevaluable"], p["footprint"]["tier_detections_lost_to_non_detection"],
              p["footprint"]["statement"]] for p in c["profiles"] if not p["is_baseline"]]
    hrows = [[p["profile_id"], p["hypothesis"]["hypothesis"], p["hypothesis"]["verdict"],
              "; ".join(f"{x['check']}: {x['detail']}" for x in p["hypothesis"]["checks"])]
             for p in c["profiles"] if p.get("hypothesis")]
    return "".join([
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Baseline versus profiles</title><style>{_CSS}</style></head><body>",
        f"<h1>Baseline versus experimental profiles</h1><div class='meta'>Reference run <code>{e(c['reference_run_id'])}</code> &middot; {c['n_executions']} executions ({c['positives']} positive, {c['negatives']} negative) &middot; generated {d['generated_utc']}</div>",
        f"<div class='prov emu'><b>Data provenance.</b> {e(d['provenance_statement'])}</div>",
        f"<p>{e(c['reading_guide'])}</p>",
        "<h2>Hypotheses</h2>", _t(hrows, ["Profile", "Hypothesis", "Result", "Facts used"]),
        "<h2>Detection matrix: profile by sensor</h2><p class='meta'>Cell = state over positive executions (detected / evaluable).</p>",
        _t(mrows, ["Profile", "Run", "Provenance"] + [names[s] for s in sens], mcls),
        "<h2>Metrics by scope</h2>", _t(srows, ["Profile", "Scope", "TP", "FP", "TN", "FN", "Excluded", "Recall / coverage", "Precision"]),
        "<h2>Detection footprint relative to baseline</h2>",
        _t(frows, ["Profile", "Events", "Rule detections", "Confirmed", "Missed", "False positives", "Outcomes made unevaluable", "Detections lost with rules evaluable", "Statement"]),
        "<h2>Limitations</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in d["limitations"]) + "</ul>",
        "<h2>Interpretation</h2>", _interp(d), "</body></html>"])


def render_csv(d: dict[str, Any]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    if d["report_type"] == "comparison":
        sens = list(catalog.EVALUATED_SENSORS)
        w.writerow(["profile_id", "run_id", "data_provenance"] + [f"{s}_state" for s in sens] + [f"{s}_detected_of_evaluable" for s in sens])
        for p in d["comparison"]["profiles"]:
            w.writerow([p["profile_id"], p["run_id"], p["data_provenance"]] + [p["sensors"][s]["state"] for s in sens] +
                       [f"{p['sensors'][s]['detected']}/{p['sensors'][s]['evaluable']}" for s in sens])
    else:
        sens = ["combined"] + analysis.SENSOR_SCOPES
        w.writerow(["run_id", "data_provenance", "experiment_id", "name", "ground_truth"] +
                   [s.replace("sensor:", "") for s in sens] + ["combined_classification"])
        for row in d["detection_matrix"]:
            w.writerow([d["run"]["run_id"], d["run"]["data_provenance"], row["experiment_id"], row["name"], row["ground_truth"]] +
                       [row[s] for s in sens] + [row["combined|cls"]])
    return buf.getvalue()


def render_pdf(d: dict[str, Any], path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    small = ss["BodyText"].clone("small", fontSize=7.5, leading=9.5)
    body = ss["BodyText"].clone("body", fontSize=9, leading=12)
    fill = {"detected": colors.HexColor("#fde8e8"), "not_detected": colors.HexColor("#e8f1fb"),
            "missing": colors.HexColor("#ececec"), "unverified": colors.HexColor("#fdf3d8"),
            "not_applicable": colors.HexColor("#f8f8f8")}

    def P(t: Any, st=small) -> Paragraph:
        return Paragraph(html.escape("" if t is None else str(t)), st)

    def tbl(header: list[str], data: list[list[Any]], states: list[list[str | None]] | None = None, widths=None) -> Table:
        t = Table([[P(h) for h in header]] + [[P(c) for c in r] for r in data], repeatRows=1, colWidths=widths)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9d0da")),
                 ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f5")), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, r in enumerate(states or []):
            for j, s in enumerate(r):
                if s in fill:
                    style.append(("BACKGROUND", (j, i + 1), (j, i + 1), fill[s]))
        t.setStyle(TableStyle(style))
        return t

    doc = SimpleDocTemplate(str(path), pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm,
                            topMargin=12 * mm, bottomMargin=12 * mm, title="AMSI Research & Evaluation Platform report")
    S: list[Any] = []

    def H(t: str) -> None:
        S.extend([Spacer(1, 5 * mm), Paragraph(html.escape(t), ss["Heading3"])])

    if d["report_type"] == "comparison":
        c = d["comparison"]
        S.append(Paragraph("Baseline versus experimental profiles", ss["Title"]))
        S.append(P(f"Reference run {c['reference_run_id']} - {c['n_executions']} executions ({c['positives']} positive, {c['negatives']} negative) - generated {d['generated_utc']}", body))
        S.append(P("Data provenance. " + d["provenance_statement"], body))
        S.append(P(c["reading_guide"], body))
        H("Hypotheses")
        S.append(tbl(["Profile", "Hypothesis", "Result"], [[p["profile_id"], p["hypothesis"]["hypothesis"], p["hypothesis"]["verdict"]]
                                                           for p in c["profiles"] if p.get("hypothesis")], widths=[22 * mm, 200 * mm, 30 * mm]))
        sens = list(catalog.EVALUATED_SENSORS)
        names = {s[0]: s[1] for s in catalog.SENSORS}
        H("Detection matrix: profile by sensor (detected / evaluable positives)")
        S.append(tbl(["Profile"] + [names[s] for s in sens],
                     [[p["profile_id"]] + [f"{STATE_LABEL[p['sensors'][s]['state']]} ({p['sensors'][s]['detected']}/{p['sensors'][s]['evaluable']})" for s in sens] for p in c["profiles"]],
                     [[None] + [p["sensors"][s]["state"] for s in sens] for p in c["profiles"]]))
        H("Metrics by scope")
        S.append(tbl(["Profile", "Scope", "TP", "FP", "TN", "FN", "Excluded", "Recall / coverage", "Precision"],
                     [[p["profile_id"], sc, m["tp"], m["fp"], m["tn"], m["fn"], m["excluded_total"], _pct(m["recall"]), _pct(m["precision"])]
                      for p in c["profiles"] for sc, m in p["metrics"].items()]))
        H("Detection footprint relative to baseline")
        S.append(tbl(["Profile", "Statement"], [[p["profile_id"], p["footprint"]["statement"]] for p in c["profiles"] if not p["is_baseline"]], widths=[22 * mm, 230 * mm]))
    else:
        r = d["run"]
        S.append(Paragraph(html.escape(r["label"]), ss["Title"]))
        S.append(P(f"Run {r['run_id']} - analysis {d['analysis_id']} - platform {d['platform_version']} - generated {d['generated_utc']}", body))
        S.append(P("Data provenance. " + d["provenance_statement"], body))
        H("1. Experiment overview")
        o = d["overview"]
        S.append(tbl(["Executions", "Events (non-synthetic)", "Synthetic records", "Rule detections", "On synthetic only", "Started (UTC)", "Produced by"],
                     [[o["executions"], o["events"], o["synthetic_events"], o["detections"], o["detections_synthetic_only"], r["started_utc"], r["harness"]]]))
        H("2. Research hypothesis")
        hyp = d["hypothesis"]
        if hyp["profile"]:
            S.append(P(f"{hyp['profile']['name']}. {hyp['profile']['hypothesis']}", body))
            if hyp["result"]:
                S.append(P(f"Result: {hyp['result']['verdict']}. {hyp['result']['scope_of_claim']}", body))
        S.append(tbl(["Experiment", "Hypothesis"], [[x["experiment_id"], x["hypothesis"]] for x in hyp["experiments"]], widths=[22 * mm, 230 * mm]))
        H("3. Methodology")
        for k, v in d["methodology"].items():
            if k not in ("outcome_states", "rules"):
                S.append(P(f"{k.replace('_', ' ').capitalize()}: {v}", body))
        H("4. Laboratory configuration")
        S.append(tbl(["Sensor", "Channel", "State", "Events", "Evidence for the state"],
                     [[s["name"], s["channel"], s["state"], s["events_collected"], s["evidence"]] for s in d["sensors"]],
                     widths=[28 * mm, 62 * mm, 28 * mm, 14 * mm, 120 * mm]))
        H("5. Experimental conditions")
        S.append(P("Profile variables: " + (json.dumps(d["conditions"]["variables"]) if d["conditions"]["variables"] else "none (lab measurement)"), body))
        H("6. Detection matrix")
        sens = ["combined"] + analysis.SENSOR_SCOPES
        names = {"combined": "Combined"} | {f"sensor:{s[0]}": s[1] for s in catalog.SENSORS}
        S.append(tbl(["ID", "Experiment", "Truth"] + [names[s] for s in sens],
                     [[m["experiment_id"], m["name"], m["ground_truth"]] +
                      [STATE_LABEL.get(m[s], "") + (" (synthetic only)" if m[s + "|cls"] == "synthetic_only" else "") for s in sens] for m in d["detection_matrix"]],
                     [[None, None, None] + [m[s] for s in sens] for m in d["detection_matrix"]]))
        H("7. Statistical findings")
        S.append(tbl(["Scope", "TP", "FP", "TN", "FN", "Excluded", "Recall / coverage", "Precision", "Specificity"],
                     [[sc, m["tp"], m["fp"], m["tn"], m["fn"], m["excluded_total"], _pct(m["recall"]), _pct(m["precision"]), _pct(m["specificity"])]
                      for sc, m in d["statistics"]["metrics"].items()]))
    H("Limitations")
    for x in d["limitations"]:
        S.append(P("- " + x, body))
    H("Interpretation")
    i = d["interpretation"]
    S.append(P(i["text"] if i["text"].strip() else
               "No interpretation has been entered. This section is written by the project authors; the platform does not generate interpretation.", body))
    if d["report_type"] == "run":
        H("10. Evidence references")
        S.append(tbl(["File", "Kind", "Provenance", "SHA-256"], [[f["rel_path"], f["kind"], f["provenance"], f["sha256"]] for f in d["evidence"]],
                     widths=[110 * mm, 36 * mm, 22 * mm, 100 * mm]))
    doc.build(S)


def generate(conn: sqlite3.Connection, fmt: str, run_id: str | None = None, reference_run_id: str | None = None,
             compare_run_ids: list[str] | None = None, paths: Paths | None = None) -> dict[str, Any]:
    """Write a report file and register it. Returns its path and checksum."""
    paths = paths or get_paths()
    if fmt not in ("html", "pdf", "csv", "json"):
        raise ValueError(f"Unsupported format {fmt!r}")
    if run_id:
        data, stem, owner = run_report_data(conn, run_id), f"report_{run_id}", run_id
    elif reference_run_id:
        data = comparison_report_data(conn, reference_run_id, compare_run_ids or [])
        stem, owner = f"comparison_{reference_run_id}", reference_run_id
    else:
        raise ValueError("run_id or reference_run_id is required")
    out_dir = paths.generated_reports / owner
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{stem}.{fmt}"
    if fmt == "html":
        path.write_text(render_html(data), encoding="utf-8")
    elif fmt == "json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    elif fmt == "csv":
        path.write_text(render_csv(data), encoding="utf-8", newline="")
    else:
        render_pdf(data, path)
    digest = sha256_file(path)
    with write(conn):
        # A report is a regenerable view, not evidence: its registration follows the current file.
        conn.execute("DELETE FROM evidence_files WHERE rel_path = ?", (paths.rel(path),))
        conn.execute("INSERT INTO evidence_files (run_id, rel_path, kind, sha256, size, provenance, registered_utc) VALUES (?,?,?,?,?,?,?)",
                     (owner, paths.rel(path), f"report_{fmt}", digest, path.stat().st_size, "derived", utcnow()))
    return {"path": paths.rel(path), "format": fmt, "sha256": digest, "size": path.stat().st_size,
            "generated_utc": data["generated_utc"], "interpretation_entered": bool(data["interpretation"]["text"].strip())}
