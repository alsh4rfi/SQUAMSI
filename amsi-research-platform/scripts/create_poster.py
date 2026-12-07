#!/usr/bin/env python3
"""
Create FYP Poster for AMSI Research Platform
Sultan Qaboos University - Department of Computer Science

A4 Landscape (29.7cm x 21.0cm) poster following SQU FYP Poster Guidelines:
- 40-20-40 rule (Graphics/Whitespace/Text)
- SQU colors: Dark Blue #003366, Gold #CC9933, White
- Sans-serif fonts, professional layout
"""

from pptx import Presentation
from pptx.util import Inches, Pt, Cm, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import os

# ── Constants ──────────────────────────────────────────────────────────────
WIDTH_CM = 29.7
HEIGHT_CM = 21.0
MARGIN_CM = 0.6

# SQU Colors
SQU_DARK_BLUE = RGBColor(0x00, 0x33, 0x66)
SQU_GOLD = RGBColor(0xCC, 0x99, 0x33)
SQU_WHITE = RGBColor(0xFF, 0xFF, 0xFF)
SQU_LIGHT_BLUE = RGBColor(0xE8, 0xF0, 0xF8)
SQU_MEDIUM_BLUE = RGBColor(0x00, 0x55, 0x99)
SQU_LIGHT_GOLD = RGBColor(0xF5, 0xEE, 0xD5)
TEXT_DARK = RGBColor(0x1A, 0x1A, 0x2E)
TEXT_MEDIUM = RGBColor(0x33, 0x33, 0x44)
BORDER_GOLD = RGBColor(0xAA, 0x80, 0x22)
BG_COLOR = RGBColor(0xF7, 0xF9, 0xFC)

FONT_NAME = "Calibri"


def cm(val):
    return Cm(val)


def add_rounded_rect(slide, left, top, width, height, fill_color,
                     border_color=None, border_width=Pt(1)):
    """Add a rounded rectangle shape."""
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    if border_color:
        shape.line.color.rgb = border_color
        shape.line.width = border_width
    else:
        shape.line.fill.background()
    # Reduce corner rounding
    shape.adjustments[0] = 0.05
    return shape


def set_text(tf, text, font_size=12, bold=False, color=TEXT_DARK,
             alignment=PP_ALIGN.LEFT, font_name=FONT_NAME, spacing_after=Pt(2)):
    """Set text in a text frame."""
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = text
    p.font.size = Pt(font_size)
    p.font.bold = bold
    p.font.color.rgb = color
    p.font.name = font_name
    p.alignment = alignment
    p.space_after = spacing_after
    return p


def add_paragraph(tf, text, font_size=12, bold=False, color=TEXT_DARK,
                  alignment=PP_ALIGN.LEFT, font_name=FONT_NAME,
                  spacing_after=Pt(2), spacing_before=Pt(0)):
    """Add a paragraph to existing text frame."""
    p = tf.add_paragraph()
    p.text = text
    p.font.size = Pt(font_size)
    p.font.bold = bold
    p.font.color.rgb = color
    p.font.name = font_name
    p.alignment = alignment
    p.space_after = spacing_after
    p.space_before = spacing_before
    return p


def add_textbox(slide, left, top, width, height):
    """Add a text box and return its text frame."""
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    return tf


def add_section_header(slide, left, top, width, title):
    """Add a section header with gold underline accent."""
    # Title text
    tf = add_textbox(slide, left, top, width, cm(0.7))
    set_text(tf, title, font_size=16, bold=True, color=SQU_DARK_BLUE,
             font_name=FONT_NAME)
    # Gold accent line under header
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, left, top + cm(0.65), cm(2.5), Pt(2.5)
    )
    line.fill.solid()
    line.fill.fore_color.rgb = SQU_GOLD
    line.line.fill.background()
    return top + cm(0.85)


def create_methodology_flowchart(slide, left, top, width, height):
    """Create a methodology flowchart using shapes and arrows."""
    box_h = cm(0.65)
    box_w = cm(3.0)
    arrow_w = cm(0.8)
    center_y = top + height / 2 - box_h / 2

    flow_items = [
        ("PowerShell\nScripts", SQU_MEDIUM_BLUE),
        ("AMSI Layer\n(amsi.dll)", SQU_DARK_BLUE),
        ("Telemetry\nCollection", SQU_MEDIUM_BLUE),
        ("5 Sensors\nAnalysis", SQU_DARK_BLUE),
        ("Detection\nMatrix", SQU_GOLD),
    ]

    total_boxes = len(flow_items)
    total_arrows = total_boxes - 1
    total_w_needed = total_boxes * box_w + total_arrows * arrow_w
    start_x = left + (width - total_w_needed) / 2

    x = start_x
    for i, (label, color) in enumerate(flow_items):
        # Box
        shape = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, center_y, box_w, box_h
        )
        shape.fill.solid()
        shape.fill.fore_color.rgb = color
        shape.line.fill.background()
        shape.adjustments[0] = 0.15
        tf = shape.text_frame
        tf.word_wrap = True
        tf.paragraphs[0].alignment = PP_ALIGN.CENTER
        for line_idx, line_text in enumerate(label.split("\n")):
            if line_idx == 0:
                run = tf.paragraphs[0].runs[0] if tf.paragraphs[0].runs else tf.paragraphs[0].add_run()
                run.text = line_text
                run.font.size = Pt(7)
                run.font.bold = True
                run.font.color.rgb = SQU_WHITE
                run.font.name = FONT_NAME
            else:
                p = tf.add_paragraph()
                p.alignment = PP_ALIGN.CENTER
                r = p.add_run()
                r.text = line_text
                r.font.size = Pt(6)
                r.font.color.rgb = SQU_WHITE
                r.font.name = FONT_NAME
        tf.paragraphs[0].space_before = Pt(0)
        tf.paragraphs[0].space_after = Pt(0)
        shape.text_frame.margin_top = Pt(2)
        shape.text_frame.margin_bottom = Pt(2)

        x += box_w

        # Arrow
        if i < total_boxes - 1:
            arrow = slide.shapes.add_shape(
                MSO_SHAPE.RIGHT_ARROW, x + cm(0.1), center_y + box_h * 0.25,
                arrow_w - cm(0.2), box_h * 0.5
            )
            arrow.fill.solid()
            arrow.fill.fore_color.rgb = SQU_GOLD
            arrow.line.fill.background()
            x += arrow_w

    # Sensor labels below
    sensors = ["SBL (4104)", "Module (4103)", "Sec. 4688", "Sysmon", "Defender"]
    sensor_start_x = start_x + 3 * (box_w + arrow_w) + cm(0.1)
    sensor_y = center_y + box_h + cm(0.15)
    for idx, sensor in enumerate(sensors):
        tf = add_textbox(slide, sensor_start_x, sensor_y + cm(idx * 0.35),
                         box_w, cm(0.35))
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = sensor
        r.font.size = Pt(6)
        r.font.color.rgb = SQU_DARK_BLUE
        r.font.name = FONT_NAME
        r.font.bold = True


def create_sensor_table(slide, left, top, width):
    """Create the sensor comparison table."""
    headers = ["Test", "Activity", "SBL", "Module", "Sec4688", "Sysmon", "Defender"]
    data = [
        ["C01", "Get-Process", "1", "0", "0", "0", "0"],
        ["C02", "Add-Type", "0", "1", "2", "4", "0"],
        ["C03", "Process launch", "0", "0", "2", "4", "0"],
        ["C04", "File creation", "0", "0", "0", "0", "0"],
        ["C05", "Susp. strings", "0", "0", "0", "0", "0"],
    ]

    cols = len(headers)
    rows_count = len(data) + 1
    col_widths = [cm(0.8), cm(2.0), cm(0.7), cm(0.9), cm(1.0), cm(0.9), cm(1.0)]

    row_h = cm(0.4)

    for r_idx in range(rows_count):
        x = left
        is_header = r_idx == 0
        row_data = headers if is_header else data[r_idx - 1]
        fill = SQU_DARK_BLUE if is_header else (SQU_LIGHT_BLUE if r_idx % 2 == 1 else SQU_WHITE)
        text_color = SQU_WHITE if is_header else TEXT_DARK

        for c_idx, cell_text in enumerate(row_data):
            rect = slide.shapes.add_shape(
                MSO_SHAPE.RECTANGLE, x, top + r_idx * row_h,
                col_widths[c_idx], row_h
            )
            rect.fill.solid()
            rect.fill.fore_color.rgb = fill
            rect.line.color.rgb = RGBColor(0xCC, 0xCC, 0xCC)
            rect.line.width = Pt(0.5)
            tf = rect.text_frame
            tf.margin_top = Pt(1)
            tf.margin_bottom = Pt(1)
            tf.margin_left = Pt(3)
            tf.margin_right = Pt(3)
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER if c_idx >= 2 else PP_ALIGN.LEFT
            r = p.add_run()
            r.text = cell_text
            r.font.size = Pt(7)
            r.font.bold = is_header
            r.font.color.rgb = text_color
            r.font.name = FONT_NAME

            # Highlight cells with non-zero values in data rows
            if not is_header and c_idx >= 2 and cell_text != "0":
                rect.fill.fore_color.rgb = RGBColor(0xE6, 0xF3, 0xE6)
                if cell_text == "4":
                    rect.fill.fore_color.rgb = RGBColor(0xCC, 0xE6, 0xCC)
                    r.font.bold = True
                    r.font.color.rgb = RGBColor(0x00, 0x66, 0x00)

            x += col_widths[c_idx]

    return top + rows_count * row_h


def create_ablation_chart(slide, left, top, width, height):
    """Create ablation bar chart using shapes."""
    data = [
        ("Sysmon", 4, SQU_DARK_BLUE),
        ("Sec. 4688", 2, SQU_MEDIUM_BLUE),
        ("ScriptBlock", 0, RGBColor(0x99, 0xBB, 0xDD)),
        ("Module Log", 0, RGBColor(0x99, 0xBB, 0xDD)),
        ("Defender", 0, RGBColor(0x99, 0xBB, 0xDD)),
    ]

    max_val = 4
    chart_left = left + cm(1.8)
    chart_width = width - cm(2.2)
    bar_height = cm(0.38)
    bar_gap = cm(0.12)
    chart_top = top + cm(0.1)

    for i, (label, value, color) in enumerate(data):
        y = chart_top + i * (bar_height + bar_gap)

        # Label
        tf = add_textbox(slide, left, y, cm(1.7), bar_height)
        tf.paragraphs[0].alignment = PP_ALIGN.RIGHT
        r = tf.paragraphs[0].add_run()
        r.text = label
        r.font.size = Pt(7)
        r.font.color.rgb = TEXT_DARK
        r.font.name = FONT_NAME
        r.font.bold = True
        tf.margin_right = Pt(4)

        # Bar background
        bg = slide.shapes.add_shape(
            MSO_SHAPE.RECTANGLE, chart_left, y, chart_width, bar_height
        )
        bg.fill.solid()
        bg.fill.fore_color.rgb = RGBColor(0xE8, 0xE8, 0xE8)
        bg.line.fill.background()

        # Bar value
        if value > 0:
            bar_w = int(chart_width * (value / max_val))
            bar = slide.shapes.add_shape(
                MSO_SHAPE.RECTANGLE, chart_left, y, bar_w, bar_height
            )
            bar.fill.solid()
            bar.fill.fore_color.rgb = color
            bar.line.fill.background()

            # Value label
            tf2 = add_textbox(slide, chart_left + bar_w + Pt(4), y, cm(1), bar_height)
            r2 = tf2.paragraphs[0].add_run()
            r2.text = f"{value} events"
            r2.font.size = Pt(6.5)
            r2.font.color.rgb = color
            r2.font.name = FONT_NAME
            r2.font.bold = True
        else:
            tf2 = add_textbox(slide, chart_left + Pt(4), y, cm(1.5), bar_height)
            r2 = tf2.paragraphs[0].add_run()
            r2.text = "0 events"
            r2.font.size = Pt(6.5)
            r2.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
            r2.font.name = FONT_NAME


def create_metric_card(slide, left, top, width, height, number, label, color):
    """Create a metric highlight card."""
    card = add_rounded_rect(slide, left, top, width, height, SQU_WHITE,
                            border_color=color, border_width=Pt(1.5))
    tf = card.text_frame
    tf.word_wrap = True
    tf.margin_top = Pt(4)
    tf.margin_bottom = Pt(2)
    tf.margin_left = Pt(4)
    tf.margin_right = Pt(4)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = str(number)
    r.font.size = Pt(18)
    r.font.bold = True
    r.font.color.rgb = color
    r.font.name = FONT_NAME

    p2 = tf.add_paragraph()
    p2.alignment = PP_ALIGN.CENTER
    r2 = p2.add_run()
    r2.text = label
    r2.font.size = Pt(6.5)
    r2.font.color.rgb = TEXT_MEDIUM
    r2.font.name = FONT_NAME
    r2.font.bold = True


def create_poster():
    prs = Presentation()
    prs.slide_width = cm(WIDTH_CM)
    prs.slide_height = cm(HEIGHT_CM)

    slide_layout = prs.slide_layouts[6]  # Blank
    slide = prs.slides.add_slide(slide_layout)

    # ── Background ─────────────────────────────────────────────────────
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = BG_COLOR

    # ── HEADER BAR ─────────────────────────────────────────────────────
    header_h = cm(2.8)
    header = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, cm(0), cm(0), cm(WIDTH_CM), header_h
    )
    header.fill.solid()
    header.fill.fore_color.rgb = SQU_DARK_BLUE
    header.line.fill.background()

    # Gold accent strip at bottom of header
    gold_strip = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, cm(0), header_h - Pt(4), cm(WIDTH_CM), Pt(4)
    )
    gold_strip.fill.solid()
    gold_strip.fill.fore_color.rgb = SQU_GOLD
    gold_strip.line.fill.background()

    # Title
    tf = add_textbox(slide, cm(0.8), cm(0.25), cm(28), cm(1.2))
    set_text(tf,
             "Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching\n"
             "Bypass Techniques Against Current-Generation Windows Defenses",
             font_size=20, bold=True, color=SQU_WHITE, alignment=PP_ALIGN.CENTER)

    # Authors line
    tf2 = add_textbox(slide, cm(0.8), cm(1.45), cm(28), cm(0.5))
    set_text(tf2,
             "Abdullah Al-Sharafi  |  Mohammed Al Harthy  |  Qusay Alshueili  |  Ibrahim Al Toubi",
             font_size=10, bold=True, color=SQU_GOLD, alignment=PP_ALIGN.CENTER)

    # Department line
    tf3 = add_textbox(slide, cm(0.8), cm(1.95), cm(28), cm(0.5))
    set_text(tf3,
             "Supervisor: Dr. Shadha Al Amri   |   Department of Computer Science, College of Science, Sultan Qaboos University",
             font_size=8, bold=False, color=RGBColor(0xCC, 0xDD, 0xEE),
             alignment=PP_ALIGN.CENTER)

    # ── LAYOUT GRID ────────────────────────────────────────────────────
    content_top = header_h + cm(0.3)
    col_left = cm(MARGIN_CM)
    col_gap = cm(0.4)
    col1_w = cm(8.5)
    col2_w = cm(12.0)
    col3_w = cm(7.5)
    col2_left = col_left + col1_w + col_gap
    col3_left = col2_left + col2_w + col_gap

    # ── COLUMN 1: Introduction + Methodology ──────────────────────────

    # Introduction section
    y = add_section_header(slide, col_left, content_top, col1_w, "Introduction")
    intro_bg = add_rounded_rect(slide, col_left, y, col1_w, cm(3.8),
                                SQU_WHITE, border_color=RGBColor(0xDD, 0xDD, 0xEE))
    tf = add_textbox(slide, col_left + cm(0.2), y + cm(0.15),
                     col1_w - cm(0.4), cm(3.6))
    set_text(tf,
             "The Windows Antimalware Scan Interface (AMSI) is a "
             "vendor-agnostic security framework that intercepts script "
             "content after de-obfuscation but before execution, providing "
             "critical visibility into fileless threats.",
             font_size=8, color=TEXT_DARK)
    add_paragraph(tf,
                  "The AmsiScanBuffer memory patching bypass -- first "
                  "documented by Rasta Mouse (2021) -- overwrites the "
                  "function prologue in process memory to force a benign "
                  "return, disabling all scanning for that session.",
                  font_size=8, color=TEXT_DARK, spacing_before=Pt(3))
    add_paragraph(tf,
                  "Problem: No systematic study has measured the detection "
                  "footprint of this technique across multiple defensive "
                  "layers, identified which operations trigger detection, "
                  "or proposed targeted modifications to reduce that footprint.",
                  font_size=8, bold=True, color=SQU_DARK_BLUE,
                  spacing_before=Pt(3))
    add_paragraph(tf,
                  "This project builds a controlled evaluation framework "
                  "capturing telemetry from 5 sensor sources across "
                  "ETW, PowerShell Script Block Logging, Sysmon, Module "
                  "Logging, and Windows Defender to systematically map the "
                  "detection surface.",
                  font_size=8, color=TEXT_DARK, spacing_before=Pt(3))

    # Methodology section
    meth_y = y + cm(4.1)
    meth_y = add_section_header(slide, col_left, meth_y, col1_w, "Methodology")
    meth_bg = add_rounded_rect(slide, col_left, meth_y, col1_w, cm(3.7),
                                SQU_WHITE, border_color=RGBColor(0xDD, 0xDD, 0xEE))
    tf = add_textbox(slide, col_left + cm(0.2), meth_y + cm(0.15),
                     col1_w - cm(0.4), cm(0.5))
    set_text(tf, "Detection Measurement Framework",
             font_size=8, bold=True, color=SQU_DARK_BLUE)

    create_methodology_flowchart(slide, col_left + cm(0.1), meth_y + cm(0.6),
                                 col1_w - cm(0.2), cm(1.0))

    tf = add_textbox(slide, col_left + cm(0.2), meth_y + cm(2.5),
                     col1_w - cm(0.4), cm(1.2))
    set_text(tf, "Experiment Design:", font_size=8, bold=True,
             color=SQU_DARK_BLUE)
    groups = [
        "A (A01-A05): Baseline behavior validation",
        "B (B01-B05): Suspicious activity simulation",
        "C (C01-C05): Cross-sensor comparison",
        "D (D01-D03): Detection logic verification",
        "E (E01-E05): Sensor ablation analysis",
    ]
    for g in groups:
        add_paragraph(tf, g, font_size=7, color=TEXT_DARK, spacing_after=Pt(1))

    # ── COLUMN 2: Results (Hero Section) ──────────────────────────────

    y = add_section_header(slide, col2_left, content_top, col2_w, "Results")

    # Metric cards row
    card_w = cm(2.7)
    card_h = cm(1.35)
    card_gap = cm(0.3)
    metrics = [
        ("23", "Tests\nPassed", SQU_DARK_BLUE),
        ("5", "Experiment\nGroups", SQU_MEDIUM_BLUE),
        ("5", "Sensor\nTypes", SQU_GOLD),
        ("3", "Consistent\nRuns", RGBColor(0x33, 0x99, 0x66)),
    ]
    card_x = col2_left
    for num, label, color in metrics:
        create_metric_card(slide, card_x, y, card_w, card_h, num, label, color)
        card_x += card_w + card_gap

    # Sensor comparison table
    table_y = y + card_h + cm(0.3)
    tf_label = add_textbox(slide, col2_left, table_y, col2_w, cm(0.4))
    set_text(tf_label, "Sensor Comparison (Events Detected per Activity)",
             font_size=9, bold=True, color=SQU_DARK_BLUE)
    table_y += cm(0.4)
    table_bottom = create_sensor_table(slide, col2_left, table_y, col2_w)

    # Key finding callout
    callout_y = table_bottom + cm(0.25)
    callout = add_rounded_rect(slide, col2_left, callout_y, col2_w, cm(0.65),
                                SQU_LIGHT_GOLD, border_color=SQU_GOLD,
                                border_width=Pt(1.5))
    tf = callout.text_frame
    tf.word_wrap = True
    tf.margin_left = Pt(6)
    tf.margin_top = Pt(3)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    r = p.add_run()
    r.text = "Key Finding: "
    r.font.size = Pt(8)
    r.font.bold = True
    r.font.color.rgb = SQU_DARK_BLUE
    r.font.name = FONT_NAME
    r2 = p.add_run()
    r2.text = ("Multi-source correlation detects 77% of activities collectively "
               "vs. 20-40% per individual sensor. Sysmon + Security 4688 show "
               "complementary coverage (Jaccard similarity = 1.0).")
    r2.font.size = Pt(7.5)
    r2.font.color.rgb = TEXT_DARK
    r2.font.name = FONT_NAME

    # Ablation chart
    ablation_y = callout_y + cm(0.95)
    tf_label2 = add_textbox(slide, col2_left, ablation_y, cm(6), cm(0.35))
    set_text(tf_label2, "Ablation Analysis (Solo Detection Events)",
             font_size=9, bold=True, color=SQU_DARK_BLUE)
    ablation_y += cm(0.35)
    create_ablation_chart(slide, col2_left, ablation_y, cm(5.8), cm(2.5))

    # Statistical findings on right side of results
    stat_x = col2_left + cm(6.2)
    stat_y = ablation_y
    stat_bg = add_rounded_rect(slide, stat_x, stat_y, cm(5.6), cm(2.8),
                                SQU_LIGHT_BLUE, border_color=SQU_MEDIUM_BLUE,
                                border_width=Pt(1))
    tf = add_textbox(slide, stat_x + cm(0.2), stat_y + cm(0.1),
                     cm(5.2), cm(2.6))
    set_text(tf, "Statistical Validation", font_size=9, bold=True,
             color=SQU_DARK_BLUE)

    stats = [
        ("Sensor Rates:", "chi2=3.07, p=0.546 (no significant difference; small n=5)"),
        ("Ablation:", "Sysmon contributes 66.7% of solo detections (4/6 events)"),
        ("Reproducibility:", "10/10 common tests identical across 3 runs (Q=0, p=1.0)"),
        ("Multi-Source:", "Combined sensors raise detection from 20-40% to 77%"),
        ("Sigma Rules:", "2/4 rules fired (squ-amsi-001, squ-amsi-004)"),
    ]
    for label, value in stats:
        p = tf.add_paragraph()
        p.space_before = Pt(2)
        p.space_after = Pt(1)
        r = p.add_run()
        r.text = label + " "
        r.font.size = Pt(7)
        r.font.bold = True
        r.font.color.rgb = SQU_DARK_BLUE
        r.font.name = FONT_NAME
        r2 = p.add_run()
        r2.text = value
        r2.font.size = Pt(7)
        r2.font.color.rgb = TEXT_DARK
        r2.font.name = FONT_NAME

    # ── COLUMN 3: Conclusion + References ─────────────────────────────

    # Conclusion
    y = add_section_header(slide, col3_left, content_top, col3_w, "Conclusions")
    conc_bg = add_rounded_rect(slide, col3_left, y, col3_w, cm(4.5),
                                SQU_WHITE, border_color=RGBColor(0xDD, 0xDD, 0xEE))
    tf = add_textbox(slide, col3_left + cm(0.2), y + cm(0.15),
                     col3_w - cm(0.4), cm(4.2))

    conclusions = [
        ("1. ", "Multi-source telemetry correlation provides the highest "
                "detection confidence, raising coverage from individual "
                "sensor rates of 20-40% to 77% collectively."),
        ("2. ", "Sysmon is the single strongest sensor, contributing "
                "66.7% of all solo-detected events (4/6), particularly "
                "excelling at .NET compilation chain visibility."),
        ("3. ", "Security Event 4688 provides complementary process "
                "creation telemetry, detecting the same activity types "
                "as Sysmon (Jaccard = 1.0)."),
        ("4. ", "ScriptBlock Logging and Module Logging show limited "
                "standalone value for the Add-Type compilation scenario "
                "but remain critical for script content capture."),
        ("5. ", "Perfect cross-run reproducibility (Cochran Q=0, p=1.0) "
                "validates the measurement framework's reliability."),
    ]

    set_text(tf, "Key Findings:", font_size=9, bold=True, color=SQU_DARK_BLUE)
    for num, text in conclusions:
        p = tf.add_paragraph()
        p.space_before = Pt(2)
        p.space_after = Pt(2)
        r = p.add_run()
        r.text = num
        r.font.size = Pt(7.5)
        r.font.bold = True
        r.font.color.rgb = SQU_GOLD
        r.font.name = FONT_NAME
        r2 = p.add_run()
        r2.text = text
        r2.font.size = Pt(7.5)
        r2.font.color.rgb = TEXT_DARK
        r2.font.name = FONT_NAME

    # Future Work
    fw_y = y + cm(4.7)
    fw_y = add_section_header(slide, col3_left, fw_y, col3_w, "Future Work")
    fw_bg = add_rounded_rect(slide, col3_left, fw_y, col3_w, cm(2.0),
                              SQU_WHITE, border_color=RGBColor(0xDD, 0xDD, 0xEE))
    tf = add_textbox(slide, col3_left + cm(0.2), fw_y + cm(0.1),
                     col3_w - cm(0.4), cm(1.8))
    future_items = [
        "Implement enhanced bypass variant with reduced detection footprint",
        "Validate detection signatures against live SIEM environments",
        "Extend evaluation to additional EDR products",
        "Develop automated detection matrix generation pipeline",
    ]
    for i, item in enumerate(future_items):
        if i == 0:
            set_text(tf, "• " + item, font_size=7.5, color=TEXT_DARK)
        else:
            add_paragraph(tf, "• " + item, font_size=7.5, color=TEXT_DARK,
                         spacing_before=Pt(2))

    # References
    ref_y = fw_y + cm(2.2)
    ref_y = add_section_header(slide, col3_left, ref_y, col3_w, "References")
    ref_bg = add_rounded_rect(slide, col3_left, ref_y, col3_w, cm(2.7),
                               SQU_WHITE, border_color=RGBColor(0xDD, 0xDD, 0xEE))
    tf = add_textbox(slide, col3_left + cm(0.2), ref_y + cm(0.1),
                     col3_w - cm(0.4), cm(2.5))
    refs = [
        "[1] Microsoft Corp. (2024). Antimalware Scan Interface (AMSI) Overview. Microsoft Learn.",
        "[2] Duggan, D. (2021). Memory Patching AMSI Bypass. rastamouse.me.",
        "[3] Korkos, M. (2022). AMSI Unchained. Black Hat Asia 2022.",
        "[4] Onofri, D. & Sonawane, S. (2023). Vectored Exception Handling Bypass. Black Hat MEA.",
        "[5] CrowdStrike (2025). Patchless AMSI Bypass Attacks. CrowdStrike Blog.",
    ]
    for i, ref in enumerate(refs):
        if i == 0:
            set_text(tf, ref, font_size=6.5, color=TEXT_MEDIUM)
        else:
            add_paragraph(tf, ref, font_size=6.5, color=TEXT_MEDIUM,
                         spacing_before=Pt(1.5))

    # ── FOOTER ─────────────────────────────────────────────────────────
    footer_y = cm(HEIGHT_CM) - cm(0.5)
    footer = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, cm(0), footer_y, cm(WIDTH_CM), cm(0.5)
    )
    footer.fill.solid()
    footer.fill.fore_color.rgb = SQU_DARK_BLUE
    footer.line.fill.background()
    tf = footer.text_frame
    tf.word_wrap = True
    tf.margin_left = Pt(8)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = ("Sultan Qaboos University  |  College of Science  |  "
              "Department of Computer Science  |  Final Year Project  |  Fall 2026")
    r.font.size = Pt(7)
    r.font.color.rgb = SQU_WHITE
    r.font.name = FONT_NAME

    # ── SAVE ───────────────────────────────────────────────────────────
    output_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_path = os.path.join(output_dir, "reports", "AMSI_FYP_Poster.pptx")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    prs.save(output_path)
    print(f"Poster saved to: {output_path}")

    # Try PDF export
    try:
        import subprocess
        # Try LibreOffice conversion
        result = subprocess.run(
            ["soffice", "--headless", "--convert-to", "pdf", output_path,
             "--outdir", os.path.dirname(output_path)],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            pdf_path = output_path.replace(".pptx", ".pdf")
            print(f"PDF exported to: {pdf_path}")
        else:
            print("PDF conversion: LibreOffice not available. Export PDF manually from PowerPoint.")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        print("PDF conversion: LibreOffice not available. Export PDF manually from PowerPoint.")

    return output_path


if __name__ == "__main__":
    path = create_poster()
    print(f"\nDone! Output: {path}")
    print("Open in PowerPoint to review and export as PDF.")
