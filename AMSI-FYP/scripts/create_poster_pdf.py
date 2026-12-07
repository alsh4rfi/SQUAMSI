#!/usr/bin/env python3
"""Create the FYP poster as a PDF -- A4 landscape, SQU poster guidelines.

Guideline targets: 1 cm safe zone on every edge, title 36 pt, section
headers 24 pt, body 12 pt (nothing below 10 pt), sans-serif (Calibri),
2-3 colours (SQU navy + gold), flow from top-left to bottom-right.

Every block is measured before it is drawn and the layout raises if a
column would overflow its area, so text can never be pushed over other
text. Run scripts/check_poster.py afterwards to verify.
"""
import csv
from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "AMSI_FYP_Poster.pdf"
MATRIX_CSV = ROOT / "reports" / "detection_matrix.csv"
LOGO = ROOT.parent / "Sultan_Qaboos_University_Logo.png"

FONT_DIR = Path("C:/Windows/Fonts")
pdfmetrics.registerFont(TTFont("Calibri", str(FONT_DIR / "calibri.ttf")))
pdfmetrics.registerFont(TTFont("Calibri-Bold", str(FONT_DIR / "calibrib.ttf")))
pdfmetrics.registerFont(TTFont("Calibri-Italic", str(FONT_DIR / "calibrii.ttf")))
pdfmetrics.registerFont(TTFont("Calibri-BoldItalic", str(FONT_DIR / "calibriz.ttf")))
pdfmetrics.registerFontFamily("Calibri", normal="Calibri", bold="Calibri-Bold",
                              italic="Calibri-Italic", boldItalic="Calibri-BoldItalic")

# SQU palette: navy + gold, with neutrals only
NAVY = HexColor("#0B2E59")
NAVY_SOFT = HexColor("#E8EEF6")
GOLD = HexColor("#C9973A")
GOLD_SOFT = HexColor("#FBF4E6")
INK = HexColor("#1F2933")
MUTED = HexColor("#5B6573")
RULE = HexColor("#D5DCE6")
HEADER_SUB = HexColor("#C9D6E8")

PAGE_W, PAGE_H = landscape(A4)
M = 1.0 * cm                       # safe zone
CONTENT_W = PAGE_W - 2 * M

TITLE = ("Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching "
         "Bypass Techniques Against Current-Generation Windows Defenses")
TITLE_LINES = ["Systematic Evaluation and Enhancement of",
               "AmsiScanBuffer Memory Patching Bypass Techniques",
               "Against Current-Generation Windows Defenses"]
AUTHORS = "Abdullah Al-Sharafi  \u00b7  Mohammed Al Harthy  \u00b7  Qusay Alshueili  \u00b7  Ibrahim Al Toubi"
AFFIL = ("Supervisor: Dr. Shadha Al Amri  |  Department of Computer Science, "
         "College of Science, Sultan Qaboos University")

BODY = ParagraphStyle("body", fontName="Calibri", fontSize=12, leading=14.4, textColor=INK)
BULLET = ParagraphStyle("bullet", parent=BODY, leftIndent=11, bulletIndent=0,
                        bulletFontName="Calibri-Bold", bulletColor=GOLD)
NUMBERED = ParagraphStyle("numbered", parent=BODY, leftIndent=17, bulletIndent=0,
                          bulletFontName="Calibri-Bold", bulletColor=GOLD)
CALLOUT = ParagraphStyle("callout", parent=BODY, fontName="Calibri", textColor=NAVY)
STEP_T = ParagraphStyle("stept", parent=BODY, fontName="Calibri-Bold", textColor=NAVY)
STEP_D = ParagraphStyle("stepd", parent=BODY, fontSize=10.5, leading=12.6, textColor=MUTED)
CAPTION = ParagraphStyle("caption", fontName="Calibri-Italic", fontSize=10, leading=12,
                         textColor=MUTED)
REF = ParagraphStyle("ref", fontName="Calibri", fontSize=10, leading=12, textColor=MUTED,
                     leftIndent=18, bulletIndent=0)
KPI_LBL = ParagraphStyle("kpil", fontName="Calibri", fontSize=10, leading=11.5,
                         textColor=MUTED, alignment=TA_CENTER)

SECTION_H = 34                     # space taken by a 24 pt section header


class Column:
    """Vertical flow inside a fixed box; raises instead of overflowing."""

    def __init__(self, c, x, top, w, bottom, name):
        self.c, self.x, self.y, self.w, self.bottom, self.name = c, x, top, w, bottom, name

    overflows = []

    def need(self, h):
        if self.y - h < self.bottom - 0.01:
            Column.overflows.append(f"{self.name}: overflow by {self.bottom - (self.y - h):.1f} pt")

    def gap(self, h):
        self.y -= h

    def section(self, title):
        self.need(SECTION_H)
        c = self.c
        c.setFont("Calibri-Bold", 24)
        c.setFillColor(NAVY)
        c.drawString(self.x, self.y - 19, title)
        c.setFillColor(GOLD)
        c.rect(self.x, self.y - 27, 34, 2.6, fill=1, stroke=0)
        self.y -= SECTION_H

    def para(self, text, style, indent=0, w=None):
        p = Paragraph(text, style)
        _, h = p.wrap((w or self.w) - indent, 9999)
        self.need(h)
        p.drawOn(self.c, self.x + indent, self.y - h)
        self.y -= h
        return h


def para_height(text, style, w):
    return Paragraph(text, style).wrap(w, 9999)[1]


def load_group_coverage():
    """Tests with >=1 event per sensor, grouped by test group letter."""
    sensors = ["scriptblock_4104", "module_4103", "security_4688", "sysmon", "defender"]
    groups = {}
    with open(MATRIX_CSV, newline="") as f:
        for row in csv.DictReader(f):
            g = groups.setdefault(row["test_id"][0], {"n": 0, **{s: 0 for s in sensors}})
            g["n"] += 1
            for s in sensors:
                g[s] += int(row[s]) > 0
    return sensors, groups


def draw_header(c):
    """Navy band: title (3 lines, 36 pt), then logo + authors row."""
    title_size, title_lead = 36, 38
    row_h = 46
    top = PAGE_H - M
    title_block = title_lead * (len(TITLE_LINES) - 1) + title_size * 0.78
    row_top = top - title_block - 10
    band_bottom = row_top - row_h - 6

    c.setFillColor(NAVY)
    c.rect(0, band_bottom, PAGE_W, PAGE_H - band_bottom, fill=1, stroke=0)
    c.setFillColor(GOLD)
    c.rect(0, band_bottom - 4, PAGE_W, 4, fill=1, stroke=0)

    # Title: tracked -0.01 em, the usual tightening for display type
    c.setFillColor(white)
    track = -0.36
    for i, line in enumerate(TITLE_LINES):
        w = pdfmetrics.stringWidth(line, "Calibri-Bold", title_size) + track * (len(line) - 1)
        if w > CONTENT_W:
            raise RuntimeError(f"title line too wide: {line!r}")
        t = c.beginText((PAGE_W - w) / 2, top - title_size * 0.78 - i * title_lead)
        t.setFont("Calibri-Bold", title_size)
        t.setCharSpace(track)
        t.textLine(line)
        c.drawText(t)

    # Divider between title and byline
    c.setStrokeColor(HexColor("#2A4D7A"))
    c.setLineWidth(0.6)
    c.line(M, row_top + 4, PAGE_W - M, row_top + 4)

    # Logo + byline
    logo_h = row_h - 4
    logo_w = logo_h * 1117 / 1393
    c.drawImage(str(LOGO), M, row_top - row_h + 2, logo_w, logo_h,
                preserveAspectRatio=True, mask="auto")
    tx = M + logo_w + 12
    c.setFillColor(GOLD)
    c.setFont("Calibri-Bold", 15)
    c.drawString(tx, row_top - 19, AUTHORS)
    c.setFillColor(HEADER_SUB)
    c.setFont("Calibri", 12)
    c.drawString(tx, row_top - 37, AFFIL)

    c.setFont("Calibri-Bold", 12)
    c.setFillColor(white)
    c.drawRightString(PAGE_W - M, row_top - 19, "COMP5900 Final Year Project")
    c.setFont("Calibri", 12)
    c.setFillColor(HEADER_SUB)
    c.drawRightString(PAGE_W - M, row_top - 37, "Fall 2026")
    return band_bottom - 4


def draw_intro_and_method(col):
    c = col.c
    col.section("Introduction")
    for t in ["<b>AMSI</b> lets antivirus inspect PowerShell and .NET "
              "scripts just before they run.",
              "<b>AmsiScanBuffer memory patching</b> forces every scan to return "
              "\u201cclean\u201d, silently switching AMSI off."]:
        col.para(t, BULLET.clone("b", bulletText="\u2022"))
        col.gap(5)

    # Research-gap callout
    gap_txt = ("<b>Research gap:</b> no study has measured which Windows "
               "telemetry sources actually detect this activity.")
    pad = 7
    h = para_height(gap_txt, CALLOUT, col.w - 2 * pad - 3) + 2 * pad
    col.need(h)
    c.setFillColor(GOLD_SOFT)
    c.rect(col.x, col.y - h, col.w, h, fill=1, stroke=0)
    c.setFillColor(GOLD)
    c.rect(col.x, col.y - h, 3, h, fill=1, stroke=0)
    p = Paragraph(gap_txt, CALLOUT)
    p.wrap(col.w - 2 * pad - 3, h)
    p.drawOn(c, col.x + 3 + pad, col.y - h + pad)
    col.gap(h + 12)

    col.section("Methodology")
    steps = [("Test suite", "23 safe simulations, groups A\u2013E"),
             ("Isolated lab", "Windows 11 VM, 3 independent runs"),
             ("5 telemetry sensors", "4104 \u00b7 4103 \u00b7 4688 \u00b7 Sysmon \u00b7 Defender"),
             ("Statistical analysis", "\u03c7\u00b2, Cochran\u2019s Q, ablation, Jaccard")]
    r = 9                                   # step circle radius
    tx = col.x + 2 * r + 8
    tw = col.w - (tx - col.x)
    step_gap = 7
    heights = [para_height(t, STEP_T, tw) + para_height(d, STEP_D, tw) for t, d in steps]
    col.need(sum(heights) + step_gap * (len(steps) - 1))
    centers = []
    for (title, desc), h in zip(steps, heights):
        centers.append(col.y - 8)
        col.para(title, STEP_T, indent=tx - col.x)
        col.para(desc, STEP_D, indent=tx - col.x)
        col.gap(step_gap)
    # connector line, then numbered circles on top
    c.setStrokeColor(GOLD)
    c.setLineWidth(1.6)
    c.line(col.x + r, centers[0], col.x + r, centers[-1])
    for i, cy in enumerate(centers):
        c.setFillColor(NAVY)
        c.circle(col.x + r, cy, r, fill=1, stroke=0)
        c.setFillColor(white)
        c.setFont("Calibri-Bold", 11)
        c.drawCentredString(col.x + r, cy - 3.8, str(i + 1))


def draw_results(col):
    c = col.c
    col.section("Results")

    # KPI tiles
    kpis = [("23/23", "tests passed in every run"),
            ("Q = 0", "identical across 3 runs"),
            ("77%", "fused-sensor detection"),
            ("66.7%", "Sysmon share of ablation")]
    tg = 8
    tw = (col.w - tg * (len(kpis) - 1)) / len(kpis)
    lbl_h = max(para_height(l, KPI_LBL, tw - 10) for _, l in kpis)
    th = 8 + 22 + 4 + lbl_h + 7
    col.need(th)
    for i, (num, lbl) in enumerate(kpis):
        x = col.x + i * (tw + tg)
        c.setFillColor(NAVY_SOFT)
        c.roundRect(x, col.y - th, tw, th, 4, fill=1, stroke=0)
        c.setFillColor(GOLD if num == "77%" else NAVY)
        c.setFont("Calibri-Bold", 22)
        c.drawCentredString(x + tw / 2, col.y - 8 - 17, num)
        p = Paragraph(lbl, KPI_LBL)
        p.wrap(tw - 10, 999)
        p.drawOn(c, x + 5, col.y - th + 7)
    col.gap(th + 14)

    # Figure: per-group coverage heatmap + detection-rate bars sharing row labels
    sensors, groups = load_group_coverage()
    names = ["ScriptBlock 4104", "Module 4103", "Security 4688", "Sysmon", "Defender"]
    rates = [0.20, 0.20, 0.40, 0.40, 0.00]          # C01-C05, statistical_analysis.json
    combined = 0.77                                 # P(>=1 sensor detects)
    letters = sorted(groups)

    lab_w = 80
    cell_w, row_h = 25, 19
    hm_x = col.x + lab_w
    hm_w = cell_w * len(letters)
    bar_x0 = hm_x + hm_w + 16
    bar_max = col.x + col.w - 30 - bar_x0           # leave room for value labels
    head_h = 30
    fig_h = head_h + row_h * (len(names) + 1) + 6
    col.need(fig_h)
    y0 = col.y

    c.setFont("Calibri-Bold", 10)
    c.setFillColor(NAVY)
    c.drawCentredString(hm_x + hm_w / 2, y0 - 10, "Tests detected per group")
    c.drawString(bar_x0, y0 - 10, "Detection rate, tests C01\u2013C05")
    c.setFont("Calibri-Bold", 10.5)
    for j, g in enumerate(letters):
        c.drawCentredString(hm_x + (j + 0.5) * cell_w, y0 - 25, g)
    c.setStrokeColor(RULE)
    c.setLineWidth(0.6)
    c.line(bar_x0, y0 - head_h + 1, bar_x0, y0 - head_h - row_h * (len(names) + 1) + 3)

    for i, (name, key, rate) in enumerate(zip(names, sensors, rates)):
        ry = y0 - head_h - (i + 1) * row_h
        c.setFont("Calibri", 10.5)
        c.setFillColor(INK)
        c.drawRightString(hm_x - 6, ry + 6, name)
        for j, g in enumerate(letters):
            hit, n = groups[g][key], groups[g]["n"]
            frac = hit / n
            cx = hm_x + j * cell_w
            if hit:
                shade = 0.18 + 0.82 * frac
                c.setFillColor(HexColor(_mix("#E8EEF6", "#0B2E59", shade)))
            else:
                c.setFillColor(HexColor("#F4F6F9"))
            c.rect(cx + 1, ry + 1, cell_w - 2, row_h - 2, fill=1, stroke=0)
            c.setFont("Calibri-Bold" if hit else "Calibri", 10)
            c.setFillColor(white if hit and frac > 0.45 else (NAVY if hit else HexColor("#9AA5B4")))
            c.drawCentredString(cx + cell_w / 2, ry + 6, f"{hit}/{n}" if hit else "\u2013")
        bw = bar_max * rate
        c.setFillColor(NAVY)
        if bw:
            c.rect(bar_x0, ry + 4, bw, row_h - 8, fill=1, stroke=0)
        c.setFont("Calibri-Bold", 10)
        c.drawString(bar_x0 + bw + 4, ry + 6, f"{rate:.0%}")

    # combined row
    ry = y0 - head_h - (len(names) + 1) * row_h
    c.setStrokeColor(RULE)
    c.line(col.x, ry + row_h + 0.5, col.x + col.w, ry + row_h + 0.5)
    c.setFont("Calibri-Bold", 10.5)
    c.setFillColor(GOLD)
    c.drawRightString(bar_x0 - 6, ry + 6, "All five sensors combined*")
    c.rect(bar_x0, ry + 4, bar_max * combined, row_h - 8, fill=1, stroke=0)
    c.setFont("Calibri-Bold", 10)
    c.drawString(bar_x0 + bar_max * combined + 4, ry + 6, f"{combined:.0%}")
    col.gap(fig_h)

    col.para("<b>Fig. 1</b> \u2013 Sensor coverage. Groups: A Baseline, B Suspicious, "
             "C Sensor comparison, D Detection logic, E Ablation. "
             "*Probability that at least one sensor detects.", CAPTION)
    col.gap(10)

    # Key finding callout
    kf = ("<b>Key finding:</b> fusing sensors lifts detection from 40% (best single "
          "sensor) to 77%; Defender alone saw nothing.")
    pad = 7
    h = para_height(kf, CALLOUT, col.w - 2 * pad - 3) + 2 * pad
    col.need(h)
    c.setFillColor(GOLD_SOFT)
    c.rect(col.x, col.y - h, col.w, h, fill=1, stroke=0)
    c.setFillColor(GOLD)
    c.rect(col.x, col.y - h, 3, h, fill=1, stroke=0)
    p = Paragraph(kf, CALLOUT)
    p.wrap(col.w - 2 * pad - 3, h)
    p.drawOn(c, col.x + 3 + pad, col.y - h + pad)
    col.gap(h)


def draw_conclusion(col):
    col.section("Conclusion")
    items = ["<b>Multi-source monitoring is essential:</b> no sensor exceeds 40% on its own.",
             "<b>Sysmon is the highest-value sensor;</b> Security 4688 fully "
             "overlaps it (Jaccard&nbsp;=&nbsp;1.0).",
             "<b>Signatures are not enough:</b> Defender raised no events, so behavioural "
             "telemetry must catch these bypasses."]
    for i, t in enumerate(items, 1):
        col.para(t, NUMBERED.clone(f"n{i}", bulletText=f"{i}."))
        col.gap(5)
    col.gap(2)
    col.para("<b><font color='#0B2E59'>Future work:</font></b> test real patching "
             "variants, convert the 4 Sigma rules to SPL/KQL, and compare EDR products.", BODY)
    col.gap(14)

    col.section("References")
    refs = ["Microsoft (2024). <i>AMSI Overview.</i>",
            "D. Duggan (2021). <i>Memory Patching AMSI Bypass.</i>",
            "M. Korkos (2022). <i>AMSI Unchained.</i> Black Hat Asia.",
            "CrowdStrike (2025). <i>Patchless AMSI Bypass.</i>"]
    for i, r in enumerate(refs, 1):
        col.para(r, REF.clone(f"r{i}", bulletText=f"[{i}]"))
        col.gap(3)


def _mix(a, b, t):
    a, b = HexColor(a), HexColor(b)
    ch = [round(255 * (x + (y - x) * t)) for x, y in
          ((a.red, b.red), (a.green, b.green), (a.blue, b.blue))]
    return "#%02X%02X%02X" % tuple(ch)


def create_poster():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(OUTPUT), pagesize=landscape(A4))
    c.setTitle(TITLE)
    c.setAuthor("Abdullah Al-Sharafi, Mohammed Al Harthy, Qusay Alshueili, Ibrahim Al Toubi")
    c.setSubject("COMP5900 Final Year Project Poster - Sultan Qaboos University")

    header_bottom = draw_header(c)

    top = header_bottom - 12
    bottom = M
    gap = 20
    w1, w2 = 205, 338
    w3 = CONTENT_W - w1 - w2 - 2 * gap
    x1 = M
    x2 = x1 + w1 + gap
    x3 = x2 + w2 + gap

    # hairline column dividers
    c.setStrokeColor(RULE)
    c.setLineWidth(0.6)
    for x in (x2 - gap / 2, x3 - gap / 2):
        c.line(x, top - 4, x, bottom + 4)

    draw_intro_and_method(Column(c, x1, top, w1, bottom, "Column 1"))
    draw_results(Column(c, x2, top, w2, bottom, "Column 2"))
    draw_conclusion(Column(c, x3, top, w3, bottom, "Column 3"))

    c.save()
    if Column.overflows:
        raise RuntimeError("; ".join(Column.overflows))
    print(f"PDF poster saved to: {OUTPUT}")
    print(f"Page: {PAGE_W / cm:.1f} x {PAGE_H / cm:.1f} cm | content top {top:.0f} pt")


if __name__ == "__main__":
    create_poster()
