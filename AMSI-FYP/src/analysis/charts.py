"""Publication-quality chart generation for AMSI research.

Every function accepts data and an output path, saves a PNG, and returns
the path.  All charts include title, legend (where applicable), axis
labels with units, and a descriptive caption embedded as a figure
suptitle.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np

from src.analysis.metrics import ConfusionMatrix, MetricReport
from src.analysis.comparison import ComparisonReport
from src.analysis.ablation import AblationReport

FIGSIZE = (10, 6)
DPI = 150
STYLE_CONTEXT = "seaborn-v0_8-whitegrid"
PALETTE = ["#2196F3", "#FF9800", "#4CAF50", "#F44336", "#9C27B0", "#00BCD4"]


def _save(fig: plt.Figure, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(str(p), dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return p


def detection_coverage_by_sensor(
    sensor_names: Sequence[str],
    coverage_values: Sequence[float],
    output_path: str | Path,
    title: str = "Detection Coverage by Sensor",
) -> Path:
    """Horizontal bar chart of per-sensor detection rates."""
    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=FIGSIZE)
        y = np.arange(len(sensor_names))
        bars = ax.barh(y, coverage_values, color=PALETTE[: len(sensor_names)], height=0.6)
        ax.set_yticks(y)
        ax.set_yticklabels(sensor_names)
        ax.set_xlabel("Detection Rate")
        ax.set_xlim(0, 1.05)
        for bar, val in zip(bars, coverage_values):
            ax.text(bar.get_width() + 0.02, bar.get_y() + bar.get_height() / 2,
                    f"{val:.1%}", va="center", fontsize=9)
        ax.set_title(title)
        fig.suptitle(
            "Fraction of actual-positive test cases detected by each sensor",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def detection_latency_comparison(
    sensor_names: Sequence[str],
    latencies_seconds: Sequence[float],
    output_path: str | Path,
    title: str = "Mean Detection Latency by Sensor",
) -> Path:
    """Bar chart comparing average detection latency per sensor."""
    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=FIGSIZE)
        x = np.arange(len(sensor_names))
        bars = ax.bar(x, latencies_seconds, color=PALETTE[: len(sensor_names)], width=0.5)
        ax.set_xticks(x)
        ax.set_xticklabels(sensor_names, rotation=30, ha="right")
        ax.set_ylabel("Latency (seconds)")
        for bar, val in zip(bars, latencies_seconds):
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.3,
                    f"{val:.1f}s", ha="center", fontsize=9)
        ax.set_title(title)
        fig.suptitle(
            "Average time from event occurrence to detection, per sensor",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def fp_fn_comparison(
    rule_names: Sequence[str],
    fp_counts: Sequence[int],
    fn_counts: Sequence[int],
    output_path: str | Path,
    title: str = "False Positives vs False Negatives by Rule",
) -> Path:
    """Grouped bar chart of FP and FN counts across detection rules."""
    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=FIGSIZE)
        x = np.arange(len(rule_names))
        w = 0.35
        ax.bar(x - w / 2, fp_counts, w, label="False Positives", color="#FF9800")
        ax.bar(x + w / 2, fn_counts, w, label="False Negatives", color="#F44336")
        ax.set_xticks(x)
        ax.set_xticklabels(rule_names, rotation=30, ha="right")
        ax.set_ylabel("Count")
        ax.legend()
        ax.set_title(title)
        fig.suptitle(
            "Error counts per detection rule across the labelled test matrix",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def confusion_matrix_heatmap(
    cm: ConfusionMatrix,
    output_path: str | Path,
    title: str = "Confusion Matrix",
    label: str = "",
) -> Path:
    """Annotated heatmap of a confusion matrix."""
    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=(6, 5))
        matrix = np.array([[cm.tp, cm.fp], [cm.fn, cm.tn]])
        im = ax.imshow(matrix, cmap="Blues", aspect="auto")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Predicted Positive", "Predicted Negative"])
        ax.set_yticklabels(["Actual Positive", "Actual Negative"])
        for i in range(2):
            for j in range(2):
                val = matrix[i][j]
                ax.text(j, i, str(val), ha="center", va="center",
                        fontsize=16, fontweight="bold",
                        color="white" if val > matrix.max() / 2 else "black")
        fig.colorbar(im, ax=ax, shrink=0.8)
        full_title = f"{title} — {label}" if label else title
        ax.set_title(full_title)
        fig.suptitle(
            "Rows = actual class, columns = predicted class",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def ablation_impact_chart(
    report: AblationReport,
    output_path: str | Path,
    title: str = "Ablation Analysis — Recall Impact",
) -> Path:
    """Bar chart showing how much recall drops when each feature is removed."""
    ranked = report.ranked_by_recall_impact()
    names = [r.removed_feature for r in ranked]
    drops = [r.recall_drop if r.recall_drop is not None else 0.0 for r in ranked]

    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=FIGSIZE)
        y = np.arange(len(names))
        colors = ["#F44336" if d > 0 else "#4CAF50" for d in drops]
        ax.barh(y, drops, color=colors, height=0.6)
        ax.set_yticks(y)
        ax.set_yticklabels(names)
        ax.set_xlabel("Recall Drop (absolute)")
        ax.axvline(0, color="black", linewidth=0.5)
        ax.set_title(title)
        fig.suptitle(
            "Decrease in recall when each feature is removed from the detection stack",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def event_timeline(
    events: Sequence[dict],
    output_path: str | Path,
    title: str = "Event Timeline",
) -> Path:
    """Timeline scatter plot for events in a single test case.

    Each event dict must have 'timestamp' (datetime), 'source' (str),
    and optionally 'label' (str).
    """
    from datetime import datetime

    sources = sorted({e["source"] for e in events})
    source_idx = {s: i for i, s in enumerate(sources)}

    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=(12, max(4, len(sources) * 0.8)))
        for e in events:
            y = source_idx[e["source"]]
            color = PALETTE[y % len(PALETTE)]
            ax.scatter(e["timestamp"], y, color=color, s=80, zorder=3)
            if "label" in e:
                ax.annotate(e["label"], (e["timestamp"], y),
                            textcoords="offset points", xytext=(5, 5), fontsize=7)
        ax.set_yticks(range(len(sources)))
        ax.set_yticklabels(sources)
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
        fig.autofmt_xdate()
        ax.set_xlabel("Time (UTC)")
        ax.set_title(title)
        fig.suptitle(
            "Chronological event sequence across telemetry sources",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def sensor_overlap_chart(
    sensor_sets: dict[str, set[str]],
    output_path: str | Path,
    title: str = "Sensor Detection Overlap",
) -> Path:
    """Stacked bar chart showing shared and unique detections per sensor.

    (A true Venn diagram is impractical for >3 sensors; this is more readable.)
    """
    sensors = sorted(sensor_sets)
    all_ids = set()
    for ids in sensor_sets.values():
        all_ids |= ids

    with plt.style.context(STYLE_CONTEXT):
        fig, ax = plt.subplots(figsize=FIGSIZE)
        x = np.arange(len(sensors))

        unique_counts = []
        shared_counts = []
        for s in sensors:
            ids = sensor_sets[s]
            others = set()
            for other_s, other_ids in sensor_sets.items():
                if other_s != s:
                    others |= other_ids
            unique = ids - others
            shared = ids & others
            unique_counts.append(len(unique))
            shared_counts.append(len(shared))

        ax.bar(x, unique_counts, label="Unique detections", color="#2196F3", width=0.5)
        ax.bar(x, shared_counts, bottom=unique_counts, label="Shared detections",
               color="#FF9800", width=0.5)
        ax.set_xticks(x)
        ax.set_xticklabels(sensors, rotation=30, ha="right")
        ax.set_ylabel("Positive Test Cases Detected")
        ax.legend()
        ax.set_title(title)
        fig.suptitle(
            "Unique vs shared detections across sensors",
            fontsize=9, y=-0.02, color="grey",
        )
    return _save(fig, output_path)


def generate_all_charts(
    comparison_report: Optional[ComparisonReport] = None,
    ablation_report: Optional[AblationReport] = None,
    timeline_events: Optional[Sequence[dict]] = None,
    output_dir: str | Path = "reports/figures",
) -> list[Path]:
    """Generate all available charts and return their file paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []

    if comparison_report:
        cr = comparison_report
        sensors = [sr.sensor for sr in cr.sensor_reports]
        coverages = []
        for sr in cr.sensor_reports:
            r = sr.metric_report.recall
            coverages.append(r if r is not None else 0.0)

        paths.append(detection_coverage_by_sensor(sensors, coverages, out / "coverage_by_sensor.png"))

        fp_counts = [sr.metric_report.confusion_matrix.fp for sr in cr.sensor_reports]
        fn_counts = [sr.metric_report.confusion_matrix.fn for sr in cr.sensor_reports]
        paths.append(fp_fn_comparison(sensors, fp_counts, fn_counts, out / "fp_fn_comparison.png"))

        paths.append(confusion_matrix_heatmap(
            cr.combined_report.confusion_matrix, out / "confusion_matrix_combined.png",
            label="Combined Sensors",
        ))

        overlap = cr.overlap
        if overlap.sensor_sets:
            paths.append(sensor_overlap_chart(overlap.sensor_sets, out / "sensor_overlap.png"))

    if ablation_report:
        paths.append(ablation_impact_chart(ablation_report, out / "ablation_impact.png"))

    if timeline_events:
        paths.append(event_timeline(timeline_events, out / "event_timeline.png"))

    return paths
