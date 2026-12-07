"""Generate experiment reports in HTML and Markdown.

Outputs a summary page with:
- Overall statistics
- Per-test-case results table
- Per-sensor comparison table
- Detection-rule evaluation table
- Links to generated charts
"""

from __future__ import annotations

import html as html_mod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from src.analysis.metrics import MetricReport
from src.analysis.comparison import ComparisonReport


def _fmt(val: Optional[float], pct: bool = False) -> str:
    if val is None:
        return "—"
    return f"{val:.1%}" if pct else f"{val:.4f}"


class ReportGenerator:
    """Build experiment report from analysis results."""

    def __init__(
        self,
        run_id: str,
        timestamp: Optional[datetime] = None,
        environment_summary: Optional[dict[str, str]] = None,
    ) -> None:
        self.run_id = run_id
        self.timestamp = timestamp or datetime.now(tz=timezone.utc)
        self.env = environment_summary or {}
        self._test_rows: list[dict[str, Any]] = []
        self._comparison: Optional[ComparisonReport] = None
        self._rule_evals: list[dict[str, Any]] = []
        self._chart_paths: list[str] = []
        self._overall: Optional[MetricReport] = None

    def set_overall_metrics(self, report: MetricReport) -> None:
        self._overall = report

    def add_test_result(
        self,
        test_case_id: str,
        hypothesis: str,
        ground_truth: str,
        detected: bool,
        sensor: str,
        notes: str = "",
    ) -> None:
        self._test_rows.append({
            "test_case_id": test_case_id,
            "hypothesis": hypothesis,
            "ground_truth": ground_truth,
            "detected": detected,
            "sensor": sensor,
            "notes": notes,
        })

    def set_comparison(self, report: ComparisonReport) -> None:
        self._comparison = report

    def add_rule_evaluation(
        self,
        rule_id: str,
        rule_title: str,
        tp: int,
        fp: int,
        fn: int,
        validated: bool,
        notes: str = "",
    ) -> None:
        self._rule_evals.append({
            "rule_id": rule_id,
            "rule_title": rule_title,
            "tp": tp, "fp": fp, "fn": fn,
            "validated": validated,
            "notes": notes,
        })

    def add_chart(self, path: str) -> None:
        self._chart_paths.append(path)

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# Experiment Report — {self.run_id}")
        lines.append(f"\nGenerated: {self.timestamp.isoformat()}Z\n")

        if self.env:
            lines.append("## Environment")
            for k, v in self.env.items():
                lines.append(f"- **{k}**: {v}")
            lines.append("")

        if self._overall:
            m = self._overall
            lines.append("## Overall Metrics")
            lines.append(f"| Metric | Value |")
            lines.append(f"|--------|-------|")
            lines.append(f"| Precision | {_fmt(m.precision, True)} |")
            lines.append(f"| Recall | {_fmt(m.recall, True)} |")
            lines.append(f"| Specificity | {_fmt(m.specificity, True)} |")
            lines.append(f"| F1 Score | {_fmt(m.f1)} |")
            lines.append(f"| Accuracy | {_fmt(m.accuracy, True)} |")
            cm = m.confusion_matrix
            lines.append(f"| TP / FP / TN / FN | {cm.tp} / {cm.fp} / {cm.tn} / {cm.fn} |")
            lines.append("")

        if self._test_rows:
            lines.append("## Per-Test-Case Results")
            lines.append("| Test Case | Ground Truth | Detected | Sensor | Notes |")
            lines.append("|-----------|-------------|----------|--------|-------|")
            for r in self._test_rows:
                det = "Yes" if r["detected"] else "No"
                lines.append(
                    f"| {r['test_case_id']} | {r['ground_truth']} | {det} "
                    f"| {r['sensor']} | {r['notes']} |"
                )
            lines.append("")

        if self._comparison:
            c = self._comparison
            lines.append("## Sensor Comparison")
            lines.append("| Sensor | Recall | Precision | F1 | Unique Detections |")
            lines.append("|--------|--------|-----------|-----|-------------------|")
            for sr in c.sensor_reports:
                m = sr.metric_report
                lines.append(
                    f"| {sr.sensor} | {_fmt(m.recall, True)} | {_fmt(m.precision, True)} "
                    f"| {_fmt(m.f1)} | {len(sr.unique_detections)} |"
                )
            cm_report = c.combined_report
            lines.append(
                f"| **Combined** | {_fmt(cm_report.recall, True)} "
                f"| {_fmt(cm_report.precision, True)} | {_fmt(cm_report.f1)} | — |"
            )
            lines.append("")

        if self._rule_evals:
            lines.append("## Detection Rule Evaluation")
            lines.append("| Rule ID | Title | TP | FP | FN | Validated | Notes |")
            lines.append("|---------|-------|----|----|-----|-----------|-------|")
            for r in self._rule_evals:
                v = "Yes" if r["validated"] else "No"
                lines.append(
                    f"| {r['rule_id']} | {r['rule_title']} | {r['tp']} | {r['fp']} "
                    f"| {r['fn']} | {v} | {r['notes']} |"
                )
            lines.append("")

        if self._chart_paths:
            lines.append("## Charts")
            for p in self._chart_paths:
                name = Path(p).stem.replace("_", " ").title()
                lines.append(f"- [{name}]({p})")
            lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------------

    def to_html(self) -> str:
        md = self.to_markdown()
        body = self._md_to_simple_html(md)
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Experiment Report — {html_mod.escape(self.run_id)}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       max-width: 960px; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; color: #333; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ddd; padding: 0.5rem 0.75rem; text-align: left; }}
th {{ background: #f5f5f5; }}
tr:nth-child(even) {{ background: #fafafa; }}
h1 {{ border-bottom: 2px solid #2196F3; padding-bottom: 0.5rem; }}
h2 {{ color: #1565C0; margin-top: 2rem; }}
</style>
</head>
<body>
{body}
</body>
</html>"""

    @staticmethod
    def _md_to_simple_html(md: str) -> str:
        """Minimal markdown-to-HTML for reports (headers, tables, lists)."""
        lines = md.split("\n")
        out: list[str] = []
        in_table = False

        for line in lines:
            stripped = line.strip()

            if stripped.startswith("|") and "---" in stripped:
                continue

            if stripped.startswith("|"):
                cells = [c.strip() for c in stripped.split("|")[1:-1]]
                if not in_table:
                    out.append("<table>")
                    tag = "th"
                    in_table = True
                else:
                    tag = "td"
                row = "".join(f"<{tag}>{html_mod.escape(c)}</{tag}>" for c in cells)
                out.append(f"<tr>{row}</tr>")
                continue

            if in_table:
                out.append("</table>")
                in_table = False

            if stripped.startswith("# "):
                out.append(f"<h1>{html_mod.escape(stripped[2:])}</h1>")
            elif stripped.startswith("## "):
                out.append(f"<h2>{html_mod.escape(stripped[3:])}</h2>")
            elif stripped.startswith("- "):
                out.append(f"<li>{html_mod.escape(stripped[2:])}</li>")
            elif stripped:
                out.append(f"<p>{html_mod.escape(stripped)}</p>")

        if in_table:
            out.append("</table>")

        return "\n".join(out)

    # ------------------------------------------------------------------
    # File export
    # ------------------------------------------------------------------

    def save(self, output_dir: str | Path) -> dict[str, Path]:
        d = Path(output_dir)
        d.mkdir(parents=True, exist_ok=True)

        md_path = d / f"report_{self.run_id}.md"
        md_path.write_text(self.to_markdown(), encoding="utf-8")

        html_path = d / f"report_{self.run_id}.html"
        html_path.write_text(self.to_html(), encoding="utf-8")

        return {"markdown": md_path, "html": html_path}
