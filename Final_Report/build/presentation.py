"""Build the SQUAMSI project presentation. One colour (navy) and its tints."""
from pathlib import Path

from lxml import etree
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

HERE = Path(__file__).resolve().parent
FIG = HERE.parent / "figures_mono"
OUT = HERE.parent / "SQUAMSI_FYP_Presentation.pptx"

NAVY = RGBColor(0x1F, 0x3A, 0x5F)
MID = RGBColor(0x44, 0x66, 0x8F)
SOFT = RGBColor(0x6F, 0x8F, 0xB5)
PALE = RGBColor(0xD9, 0xE3, 0xEF)
MIST = RGBColor(0xF0, 0xF3, 0xF8)
INK = RGBColor(0x1A, 0x1A, 0x1A)
GREY = RGBColor(0x5A, 0x5F, 0x66)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
FONT = "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
SW, SH = 13.333, 7.5
LM, CW = 0.7, 13.333 - 1.4          # left margin, content width
TOP, BOTTOM = 1.55, 6.75            # content band
SHORT = "Evaluation and enhancement of AmsiScanBuffer patching against current Windows defences"


def rect(slide, x, y, w, h, fill, line=None):
    s = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(0.75)
    s.shadow.inherit = False
    return s


def text(slide, x, y, w, h, value, size=18, bold=False, color=INK, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         italic=False):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    tf.margin_top = tf.margin_bottom = Inches(0.03)
    lines = value if isinstance(value, list) else [value]
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        r = p.add_run()
        r.text = line
        r.font.size, r.font.bold, r.font.italic, r.font.name = Pt(size), bold, italic, FONT
        r.font.color.rgb = color
        p.alignment = align
    return tb


def bullets(slide, x, y, w, h, items, size=18, gap=9):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.05)
    for i, item in enumerate(items):
        sub = isinstance(item, tuple)
        value = item[1] if sub else item
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap if not sub else gap - 3)
        r = p.add_run()
        r.text = value
        r.font.size, r.font.name = Pt(size - 2 if sub else size), FONT
        r.font.color.rgb = GREY if sub else INK
        ppr = p._p.get_or_add_pPr()
        indent = 0.52 if sub else 0.26
        ppr.set("marL", str(int(Inches(indent))))
        ppr.set("indent", str(-int(Inches(0.24))))
        clr = etree.SubElement(ppr, qn("a:buClr"))
        etree.SubElement(clr, qn("a:srgbClr")).set("val", "44668F")
        etree.SubElement(ppr, qn("a:buFont")).set("typeface", "Arial")
        etree.SubElement(ppr, qn("a:buChar")).set("char", "–" if sub else "•")
    return tb


def figure(slide, name, x, y, w, h, caption=None):
    """Place a figure inside the box (x, y, w, h), keeping its proportions and centring it."""
    path = FIG / name
    iw, ih = Image.open(path).size
    cap_h = 0.32 if caption else 0
    bw, bh = w, h - cap_h
    scale = min(bw / iw, bh / ih)
    pw, ph = iw * scale, ih * scale
    px, py = x + (bw - pw) / 2, y + (bh - ph) / 2
    slide.shapes.add_picture(str(path), Inches(px), Inches(py), Inches(pw), Inches(ph))
    if caption:
        text(slide, x, py + ph + 0.04, w, 0.3, caption, size=11, color=GREY, align=PP_ALIGN.CENTER, italic=True)


def table(slide, x, y, w, col_w, header, rows, size=13, row_h=0.42, head_h=0.42):
    shape = slide.shapes.add_table(len(rows) + 1, len(header), Inches(x), Inches(y), Inches(w),
                                   Inches(head_h + row_h * len(rows)))
    tbl = shape.table
    tblpr = shape._element.graphic.graphicData.tbl.tblPr
    for a in ("firstRow", "bandRow"):
        tblpr.set(a, "0")
    style = tblpr.find(qn("a:tableStyleId"))
    if style is not None:
        style.text = "{5940675A-B579-460E-94D1-54222C63F5DA}"   # no style, table grid
    for j, cw in enumerate(col_w):
        tbl.columns[j].width = Inches(cw)
    tbl.rows[0].height = Inches(head_h)
    for i in range(len(rows)):
        tbl.rows[i + 1].height = Inches(row_h)
    for i, row in enumerate([header] + rows):
        for j, value in enumerate(row):
            cell = tbl.cell(i, j)
            cell.fill.solid()
            cell.fill.fore_color.rgb = NAVY if i == 0 else (MIST if i % 2 == 0 else WHITE)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = cell.margin_right = Inches(0.1)
            cell.margin_top = cell.margin_bottom = Inches(0.04)
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            r = p.add_run()
            r.text = str(value)
            r.font.size, r.font.name = Pt(size), FONT
            r.font.bold = i == 0 or (j == 0)
            r.font.color.rgb = WHITE if i == 0 else (NAVY if j == 0 else INK)
            tcpr = cell._tc.get_or_add_tcPr()
            for edge in ("a:lnL", "a:lnR", "a:lnT", "a:lnB"):
                ln = etree.SubElement(tcpr, qn(edge))
                ln.set("w", "6350")
                etree.SubElement(etree.SubElement(ln, qn("a:solidFill")), qn("a:srgbClr")).set("val", "D9E3EF")
            # line elements must precede the fill element
            fill = tcpr.find(qn("a:solidFill"))
            if fill is not None:
                tcpr.remove(fill)
                tcpr.append(fill)
    return shape


COUNT = [0]


def new(title=None, notes=None, kicker=None):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    COUNT[0] += 1
    if title:
        if kicker:
            text(slide, LM, 0.42, CW, 0.3, kicker.upper(), size=11, bold=True, color=SOFT)
        text(slide, LM, 0.68, CW, 0.7, title, size=30, bold=True, color=NAVY, anchor=MSO_ANCHOR.MIDDLE)
        rect(slide, LM + 0.05, 1.38, CW - 0.1, 0.025, NAVY)
        rect(slide, LM + 0.05, 7.0, CW - 0.1, 0.01, PALE)
        text(slide, LM, 7.05, 10, 0.3, SHORT, size=10, color=GREY)
        text(slide, SW - LM - 1.5, 7.05, 1.5, 0.3, str(COUNT[0]), size=10, color=GREY, align=PP_ALIGN.RIGHT)
    if notes:
        slide.notes_slide.notes_text_frame.text = notes
    return slide


# ------------------------------------------------------------------ 1 title
s = new(notes="Greet the committee, give the project title, introduce the four team members and the supervisor. "
              "About 20 seconds.")
rect(s, 0, 0, SW, 0.28, NAVY)
rect(s, 0, SH - 0.28, SW, 0.28, NAVY)
LOGO = HERE.parent.parent / "Sultan_Qaboos_University_Logo.png"
s.shapes.add_picture(str(LOGO), Inches(SW / 2 - 0.46), Inches(0.5), height=Inches(1.15))
text(s, 1.2, 1.75, SW - 2.4, 0.4, "FINAL YEAR PROJECT  |  COMP5900", size=13, bold=True, color=SOFT, align=PP_ALIGN.CENTER)
text(s, 1.2, 2.1, SW - 2.4, 1.6,
     ["Systematic Evaluation and Enhancement of AmsiScanBuffer",
      "Memory Patching Bypass Techniques Against",
      "Current-Generation Windows Defenses"], size=28, bold=True, color=NAVY, align=PP_ALIGN.CENTER,
     anchor=MSO_ANCHOR.MIDDLE)
rect(s, SW / 2 - 1.6, 3.82, 3.2, 0.03, NAVY)
text(s, 1.2, 3.95, SW - 2.4, 0.4, "The SQUAMSI project", size=18, color=MID, align=PP_ALIGN.CENTER)
names = [("Abdullah Al-Sharafi", "135631"), ("Mohammed Sultan Salim Al Harthy", "138970"),
         ("Qusay Amur Ali Alshueili", "136722"), ("Ibrahim Ahmed Ibrahim Al Toubi", "139337")]
for i, (n, sid) in enumerate(names):
    x, y = 2.2 + (i % 2) * 4.6, 4.62 + (i // 2) * 0.45
    text(s, x, y, 4.4, 0.4, f"{n}  ({sid})", size=14, bold=True, color=INK, align=PP_ALIGN.CENTER)
text(s, 1.2, 5.75, SW - 2.4, 0.35, "Supervisor: Dr. Shadha Al Amri", size=15, color=INK, align=PP_ALIGN.CENTER)
text(s, 1.2, 6.15, SW - 2.4, 0.6, ["Department of Computer Science, College of Science", "Sultan Qaboos University, Fall 2026"],
     size=13, color=GREY, align=PP_ALIGN.CENTER)

# ------------------------------------------------------------------ 2 outline
s = new("Outline", notes="Read the four headings only. Ten seconds.")
parts = [("1", "Background and problem", "AMSI, the patching technique, problem statement, objectives"),
         ("2", "Related work and hypotheses", "Bypass families, detection research, the gap, what we predicted"),
         ("3", "Design and implementation", "Method, architecture, the four SQUAMSI layers, harness, platform"),
         ("4", "Results and conclusion", "Detection matrix, ablation, implications, limitations, future work")]
for i, (n, head, sub) in enumerate(parts):
    y = TOP + 0.25 + i * 1.22
    rect(s, LM + 0.05, y, 0.85, 0.95, NAVY)
    text(s, LM + 0.05, y, 0.85, 0.95, n, size=30, bold=True, color=WHITE, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    rect(s, LM + 0.9, y, CW - 0.95, 0.95, MIST)
    text(s, LM + 1.15, y + 0.1, CW - 1.4, 0.4, head, size=20, bold=True, color=NAVY)
    text(s, LM + 1.15, y + 0.5, CW - 1.4, 0.35, sub, size=14, color=GREY)

# ================================================================== PART 1
s = new("The Antimalware Scan Interface", kicker="Background",
        notes="AMSI was introduced with Windows 10. A script host such as PowerShell hands the content to the registered "
              "antimalware product before running it. The important property is timing: the host submits the content "
              "after it has decoded it, so obfuscation does not hide the script. The second property is that amsi.dll "
              "is loaded inside the process it protects, which is what the attack uses.")
bullets(s, LM, TOP + 0.15, 4.7, 5.0, [
    "Introduced with Windows 10 in 2015 [1]",
    "Script hosts submit content to the antimalware provider before running it",
    "Content is submitted after decoding, so obfuscation does not hide it [2]",
    "Used by PowerShell, Windows Script Host, Office VBA and .NET",
    "amsi.dll is loaded inside the process it protects",
], size=18)
figure(s, "fig_amsi_architecture.png", 5.5, TOP + 0.05, SW - LM - 5.5, 5.1, "AMSI components and the path of a scan request")

s = new("AmsiScanBuffer memory patching", kicker="Background",
        notes="The technique was published by Daniel Duggan in 2021. From PowerShell it compiles a small helper with "
              "Add-Type, finds AmsiScanBuffer, makes the page writable, and overwrites the start of the function so "
              "every later scan returns an error. PowerShell treats a failed scan as clean. The lower row of the "
              "figure shows where a defender could observe each step. This is the map our measurement follows.")
bullets(s, LM, TOP + 0.1, CW, 1.9, [
    "Published by D. Duggan (Rasta Mouse) in 2021 [4]; MITRE ATT&CK T1562.001 [14]",
    "Code already running in the process overwrites the start of AmsiScanBuffer, so later scans return an error",
    "PowerShell treats a failed scan as clean: the interface fails open [5]",
    "Needs no administrator rights; each step is a place where a defender can look",
], size=17, gap=6)
figure(s, "fig_attack_flow.png", LM + 0.3, 3.2, CW - 0.6, 3.65, "Steps of the published technique and where each can be observed")

s = new("Problem statement", kicker="Background",
        notes="Two gaps. Offensive write-ups publish a bypass and do not report what telemetry it leaves. Defensive "
              "rules are published and not tested against modified versions of the technique. So a defender cannot "
              "tell whether a rule survives a small change, or which log source is worth collecting. Then read the "
              "research question.")
bullets(s, LM, TOP + 0.2, CW, 2.6, [
    "Bypass write-ups rarely report the telemetry the technique leaves behind",
    "Detection rules are rarely tested against modified versions of the technique they target",
    "A defender cannot tell whether a rule survives a small change to the attack",
    "A defender cannot tell which log source is worth the cost of collecting",
], size=19, gap=10)
rect(s, LM + 0.05, 4.55, CW - 0.1, 1.75, MIST)
rect(s, LM + 0.05, 4.55, 0.09, 1.75, NAVY)
text(s, LM + 0.4, 4.65, 3, 0.35, "RESEARCH QUESTION", size=12, bold=True, color=SOFT)
text(s, LM + 0.4, 4.98, CW - 0.8, 1.2,
     "Which Windows telemetry sources record the AmsiScanBuffer patching technique, and which of them still "
     "record it after the technique is structurally modified?", size=20, bold=True, color=NAVY, anchor=MSO_ANCHOR.MIDDLE)

s = new("Project objectives", kicker="Background",
        notes="These are the six objectives from the approved proposal. Objectives 1 and 2 are the measurement. "
              "3 and 4 are the modified variant. 5 is the evaluation. 6 is the defensive deliverable. Then hand over: "
              "'We now review the related work and where the gap is.'")
objs = [("Reproduce", "the baseline bypass on Windows 11 with current Defender signatures"),
        ("Measure", "the telemetry it generates with a purpose-built collection framework"),
        ("Isolate", "individual detection triggers with variants that change one aspect each"),
        ("Enhance", "the technique into a variant with fewer detection triggers (SQUAMSI)"),
        ("Evaluate", "the enhanced variant against the same telemetry sources"),
        ("Detect", "it: produce detection signatures and hunting queries for defenders")]
for i, (verb, rest) in enumerate(objs):
    col, row = i % 2, i // 2
    x, y = LM + 0.05 + col * (CW / 2), TOP + 0.3 + row * 1.62
    w = CW / 2 - 0.3
    rect(s, x, y, w, 1.32, MIST)
    rect(s, x, y, 0.75, 1.32, NAVY)
    text(s, x, y, 0.75, 1.32, str(i + 1), size=26, bold=True, color=WHITE, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, x + 0.95, y + 0.12, w - 1.1, 0.4, verb, size=19, bold=True, color=NAVY)
    text(s, x + 0.95, y + 0.52, w - 1.1, 0.75, rest, size=14, color=INK)

# ================================================================== PART 2
s = new("AMSI bypass families", kicker="Related work",
        notes="The literature groups bypasses into five families. Patching amsi.dll is the one we study. Korkos and "
              "Deep Instinct patch the provider instead. Onofri and Sonawane use hardware breakpoints with vectored "
              "exception handling and write nothing to the code. All of them need code already running inside the "
              "process, and in PowerShell that usually means compiling helper code first.")
figure(s, "fig_taxonomy.png", LM + 0.9, TOP + 0.05, CW - 1.8, 3.55, "Families of AMSI bypass in the literature")
bullets(s, LM, 5.25, CW, 1.6, [
    "All families need code already running inside the consumer process",
    "They differ in where the tampering happens: amsi.dll, the provider [5], [6], or the CPU debug registers [7], [8]",
    "This project studies the first family, the best documented and the one with clear vendor signatures",
], size=16, gap=5)

s = new("Detection research and the gap", kicker="Related work",
        notes="Trend Micro catalogue the bypass families and their indicators, mostly strings. Red Canary describe the "
              "AMSI event provider as a data source. CrowdStrike report tampering by real intrusion groups. What none "
              "of them gives is a controlled measurement of which sensor sees which step, or a test of what happens "
              "when one step is done differently. That is the gap.")
text(s, LM, TOP + 0.15, 6.0, 0.4, "What exists", size=19, bold=True, color=NAVY)
bullets(s, LM, TOP + 0.65, 5.9, 4.2, [
    "Trend Micro: catalogue of bypass families and their indicators [9]",
    "Red Canary: AMSI as a telemetry data source [10]",
    "CrowdStrike: AMSI tampering observed in real intrusions [8]",
    "Public Sigma and vendor rules keyed to the published code [13], [17]",
], size=17)
rect(s, 7.0, TOP + 0.15, SW - LM - 7.0, 4.7, MIST)
rect(s, 7.0, TOP + 0.15, SW - LM - 7.0, 0.09, NAVY)
text(s, 7.3, TOP + 0.4, 5, 0.4, "What is missing", size=19, bold=True, color=NAVY)
bullets(s, 7.25, TOP + 0.95, SW - LM - 7.5, 3.8, [
    "A controlled measurement of which sensor records which step",
    "A test of each rule against modified versions of the technique",
    "An ablation: change one step at a time and observe what detection is lost",
    "Detection content derived from measured telemetry",
], size=17)

s = new("Telemetry sources measured", kicker="Related work",
        notes="We planned four sources. Script Block Logging records script text. Module Logging records each command "
              "with its parameters, including the source code passed to Add-Type. Sysmon records the compiler child "
              "processes. Defender gives the real-time verdict on the compiled assembly. In the final campaign, "
              "Defender and Module Logging were fully measured; the other two were not available, which we explain "
              "under limitations.")
figure(s, "fig_telemetry_layers.png", LM, TOP + 0.1, 7.4, 4.9, "The four telemetry sources and what each records")
table(s, 8.35, TOP + 0.55, SW - LM - 8.35, [2.5, 1.78], ["Source", "Events"],
      [["Defender", "1116, 1117"], ["Script Block Logging", "4104"], ["Module Logging", "4103"], ["Sysmon", "1, 5"]],
      size=14, row_h=0.6, head_h=0.5)
text(s, 8.35, 5.35, SW - LM - 8.35, 1.0,
     "Defender and Module Logging were fully measured in the final campaign.", size=14, color=GREY, italic=True)

s = new("Hypotheses", kicker="Related work",
        notes="Before running anything we wrote down what we expected, so the results could be judged against a "
              "prediction. H1 is about the baseline. H2 to H4 each tie one modification to one detection it should "
              "remove. H5 and H6 are about targets and combinations. We return to these with verdicts in the "
              "results. Hand over: 'We now describe how the system was designed and built.'")
table(s, LM + 0.05, TOP + 0.3, CW - 0.1, [0.9, 5.4, 5.53], ["ID", "Hypothesis", "Tested by"],
      [["H1", "The baseline is detected by Defender and visible in the logs", "Baseline runs against all sources"],
       ["H2", "Encoding API names removes the script block match", "Encrypted strings layer"],
       ["H3", "Computing the patch bytes removes the Defender detection", "Arithmetic patch layer"],
       ["H4", "Manual resolution and a direct system call remove API-monitoring detections", "Manual resolve and direct syscall layers"],
       ["H5", "Alternative AMSI functions are less monitored than AmsiScanBuffer", "AmsiOpenSession and AmsiInitialize targets"],
       ["H6", "All four layers together leave fewer detecting sources than one", "Single layers against the full combination"]],
      size=15, row_h=0.68, head_h=0.5)

# ================================================================== PART 3
s = new("Methodology", kicker="Design and implementation",
        notes="Four phases. Phase 1: lab setup and baseline measurement. Phase 2: design and build the enhanced "
              "variant. Phase 3: compare both on the same harness. Phase 4: write detection rules from what was "
              "observed. Findings fed back into the next iteration, which is how the harness reached version 2.1.")
figure(s, "fig_methodology.png", LM + 0.3, TOP + 0.1, CW - 0.6, 3.1, "The four project phases")
bullets(s, LM, 4.85, CW, 1.9, [
    "Controlled experiment: one host, one variable changed per variant, three repetitions",
    "Same collection harness for the baseline and every modified variant",
    "All offensive code ran only on an authorised test machine; Defender real-time protection stayed on",
], size=17, gap=6)

s = new("System architecture", kicker="Design and implementation",
        notes="Two halves. On the test host: the campaign runner, the harness and the technique under test. The only "
              "thing that leaves it is one JSON result file per run. On the analysis side: the platform ingests the "
              "files, stores them with provenance, runs the rule engine and statistics, and serves a dashboard. The "
              "platform never executes an experiment. It only replays recorded telemetry.")
figure(s, "fig_system_architecture.png", LM, TOP + 0.05, 7.6, 5.15, "Collection on the test host, analysis on a separate workstation")
bullets(s, 8.55, TOP + 0.35, SW - LM - 8.55, 4.8, [
    "Collection and analysis are separated",
    "One JSON result file per run is the only artefact that leaves the test host",
    "The platform replays recorded telemetry and never executes an experiment",
    "Python, Flask and SQLite; about 5,200 lines in the platform package",
], size=16)

s = new("SQUAMSI: four evasion layers", kicker="Design and implementation",
        notes="SQUAMSI is our enhanced variant. It has four layers that can be switched on and off independently. "
              "Go through the table row by row: what the layer changes, and which detection point it is aimed at. "
              "The design choice that matters is independence: because each layer is a switch, we can test each one "
              "alone. We describe the layers at this level only; the report does not reproduce the variant code.")
table(s, LM + 0.05, TOP + 0.25, CW - 0.1, [2.6, 4.9, 4.33], ["Layer", "What it changes", "Detection point it targets"],
      [["Encrypted strings", "API and function names are stored encoded and decoded at run time", "String signatures in the compiled helper"],
       ["Arithmetic patch", "Patch bytes are computed instead of stored as a constant", "Byte-pattern signatures"],
       ["Manual resolve", "The function address is found by walking the export table", "Monitoring of the function-lookup API"],
       ["Direct syscall", "The memory protection change is requested by a direct system call", "User-mode hooks on the protection API"]],
      size=16, row_h=0.86, head_h=0.5)
text(s, LM + 0.05, 6.15, CW - 0.1, 0.8,
     "Each layer is an independent switch, so every layer can be tested alone and in combination.",
     size=17, bold=True, color=NAVY)

s = new("Experimental design", kicker="Design and implementation",
        notes="Thirteen variants. The baseline with no layers. Each of the four layers alone. Three pairs. All four "
              "together. Then the baseline and the full combination repeated against two other AMSI functions, "
              "AmsiOpenSession and AmsiInitialize. Three runs each gives 39 runs.")
figure(s, "fig_ablation_design.png", LM, TOP + 0.15, 8.2, 4.7, "Layer combinations tested")
for i, (num, lab) in enumerate([("13", "variants"), ("3", "runs per variant"), ("39", "runs in total"), ("3", "AMSI target functions")]):
    y = TOP + 0.3 + i * 1.18
    rect(s, 9.3, y, SW - LM - 9.3, 1.0, MIST)
    text(s, 9.3, y, 1.3, 1.0, num, size=30, bold=True, color=NAVY, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 10.6, y, SW - LM - 10.7, 1.0, lab, size=16, color=INK, anchor=MSO_ANCHOR.MIDDLE)

s = new("Measurement harness", kicker="Design and implementation",
        notes="Five steps per run: snapshot the last record number of each log, run one variant, wait for "
              "asynchronous events, collect only events newer than the snapshot, and export a JSON file. The key "
              "improvement in version 2.1 is process isolation. In our first campaign all runs shared one PowerShell "
              "session, so the compiled helper was cached and later runs were not independent. We found this in the "
              "timing data and fixed it: every run now starts in a new process with AMSI unpatched.")
figure(s, "fig_harness_sequence.png", LM + 0.2, TOP + 0.05, CW - 0.4, 2.75, "The five steps of one measured run")
bullets(s, LM, 4.45, 6.3, 2.4, [
    "Events are tied to a run by record number, not by time window",
    "Defender alerts are filtered to those raised during the run",
    "Raw events are kept in every result file",
], size=16, gap=6)
rect(s, 7.3, 4.45, SW - LM - 7.3, 2.25, MIST)
rect(s, 7.3, 4.45, 0.09, 2.25, NAVY)
text(s, 7.6, 4.55, 5, 0.35, "PROCESS ISOLATION (HARNESS 2.1)", size=12, bold=True, color=SOFT)
text(s, 7.6, 4.9, SW - LM - 7.9, 1.7,
     "Every run starts in a new PowerShell process, so the helper is compiled again and AMSI starts unpatched. "
     "The 39 runs are independent observations.", size=16, color=INK)

s = new("Analysis platform and detection content", kicker="Design and implementation",
        notes="The platform scores rules in four tiers. Tier 1 is a single keyword. Tier 4 is an ordered sequence of "
              "events in one process. Higher tiers need more evidence and give fewer false positives. The detection "
              "content is 10 Sigma rules, 7 YARA rules and 4 correlation rules, with conversions for Splunk, Elastic "
              "and KQL. 450 automated tests pass. Hand over: 'We now present the results.'")
figure(s, "fig_detection_tiers.png", LM, TOP + 0.2, 7.3, 3.2, "Rule tiers: more evidence required, fewer false positives expected")
bullets(s, LM, 5.2, 7.3, 1.6, [
    "Exact (Clopper-Pearson) intervals and Fisher's exact test for every rate",
    "Evidence packages with checksums for each run",
], size=16, gap=5)
for i, (num, lab) in enumerate([("10", "Sigma rules"), ("7", "YARA rules"), ("4", "correlation rules"), ("450", "automated tests, all passing")]):
    y = TOP + 0.3 + i * 1.18
    rect(s, 8.5, y, SW - LM - 8.5, 1.0, MIST)
    text(s, 8.5, y, 1.5, 1.0, num, size=30, bold=True, color=NAVY, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 10.0, y, SW - LM - 10.1, 1.0, lab, size=16, color=INK, anchor=MSO_ANCHOR.MIDDLE)

# ================================================================== PART 4
s = new("Headline results", kicker="Results",
        notes="The campaign ran on 7 December 2026 with Defender signatures 1.463.646.0. Defender blocked the "
              "published baseline in all nine runs, so it never completed. Twenty-nine of the thirty SQUAMSI runs "
              "raised no Defender alert, and all thirty completed. The Add-Type record in Module Logging was present "
              "in all 39 runs. For the AmsiScanBuffer target the comparison is 3 of 3 against 0 of 24, Fisher's "
              "exact p equals 0.00034.")
tiles = [("9 / 9", "baseline runs detected and blocked by Defender"),
         ("29 / 30", "SQUAMSI runs with no Defender alert"),
         ("30 / 30", "SQUAMSI runs completed the bypass"),
         ("39 / 39", "runs recorded by Module Logging (event 4103)")]
tw = (CW - 0.1 - 3 * 0.25) / 4
shades = [NAVY, NAVY, MID, MID]
for i, (num, lab) in enumerate(tiles):
    x = LM + 0.05 + i * (tw + 0.25)
    rect(s, x, TOP + 0.3, tw, 2.75, shades[i])
    text(s, x, TOP + 0.5, tw, 1.1, num, size=44, bold=True, color=WHITE, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    text(s, x + 0.2, TOP + 1.7, tw - 0.4, 1.2, lab, size=15, color=WHITE, align=PP_ALIGN.CENTER)
table(s, LM + 0.05, 4.95, CW - 0.1, [2.3, 3.0, 3.0, 3.53], ["Host", "Defender signatures", "Date", "Fisher's exact test (AmsiScanBuffer)"],
      [["Windows 11, build 26300", "1.463.646.0, real-time protection on", "7 December 2026", "3/3 against 0/24 detected, p = 0.00034"]],
      size=13, row_h=0.75, head_h=0.45)

s = new("Detection matrix", kicker="Results",
        notes="Each row is a variant, each column a source, each cell is detections out of three runs. Defender "
              "column: 3 of 3 for the three baseline rows, then 0 of 3 for every modified variant except one run "
              "against AmsiOpenSession. Module Logging column: 3 of 3 everywhere. The Script Block Logging and "
              "Sysmon columns are empty for a reason we state openly: Sysmon was not installed on this host and "
              "the folder exclusion suppressed script block logging, so those two columns are not evidence of evasion.")
figure(s, "fig_detection_matrix.png", LM, TOP + 0.05, 8.3, 5.2, "Detections out of three runs, by variant and telemetry source")
bullets(s, 9.2, TOP + 0.3, SW - LM - 9.2, 3.2, [
    "Defender: every baseline run, one of 30 modified runs",
    "Module Logging: every run, baseline and modified",
    "The one modified detection was against AmsiOpenSession",
], size=16)
rect(s, 9.2, 5.0, SW - LM - 9.2, 1.6, MIST)
text(s, 9.35, 5.08, SW - LM - 9.5, 1.45,
     "Sysmon was not installed, and the test-folder exclusion suppressed Script Block Logging. These two columns "
     "are not counted as evasion.", size=13, color=GREY, italic=True, anchor=MSO_ANCHOR.MIDDLE)

s = new("Ablation: each layer is sufficient alone", kicker="Results",
        notes="This is the ablation result. Each of the four layers, switched on alone, was enough to avoid the "
              "Defender detection: 0 of 3 for every single-layer variant, and 0 of 24 over all AmsiScanBuffer "
              "variants. So the signature matches the published helper as a whole, and any structural change breaks "
              "the match. The chart compares the baseline with the full combination, with exact 95 percent "
              "intervals. The intervals are wide because n is 9.")
figure(s, "fig_source_rates.png", LM, TOP + 0.05, 6.9, 5.2, "Detection rate by source with exact 95% intervals (n = 9 each)")
table(s, 8.0, TOP + 0.3, SW - LM - 8.0, [2.9, 1.73], ["Variant (AmsiScanBuffer)", "Defender"],
      [["Baseline", "3 / 3"], ["Encrypted strings", "0 / 3"], ["Arithmetic patch", "0 / 3"], ["Manual resolve", "0 / 3"],
       ["Direct syscall", "0 / 3"], ["Three pairs", "0 / 9"], ["All four layers", "0 / 3"]],
      size=14, row_h=0.43, head_h=0.45)
text(s, 8.0, 5.55, SW - LM - 8.0, 1.2,
     "The signature matches the published helper as a whole. Any single structural change removes the match.",
     size=15, bold=True, color=NAVY)

s = new("Hypotheses and objectives", kicker="Results",
        notes="Verdicts. H1, H3 and H5 are supported. H2 could not be tested because script block logging was "
              "suppressed. H4 is partly supported: both layers avoided Defender, but we had no sensor for API "
              "monitoring. H6 changed meaning: one layer was already enough, so the combination adds redundancy, "
              "not extra evasion. On the right: all six objectives were met; objective 6 with the qualification "
              "that the rules have not yet been run in a production SIEM.")
table(s, LM + 0.05, TOP + 0.25, 7.0, [0.75, 2.35, 3.9], ["ID", "Verdict", "Basis"],
      [["H1", "Supported", "Defender 9/9 and event 4103 9/9 on baseline"],
       ["H2", "Not testable", "Script Block Logging suppressed in this campaign"],
       ["H3", "Supported", "Arithmetic patch alone: 0/3 detected"],
       ["H4", "Partly supported", "Both layers avoid Defender; no API-monitoring sensor"],
       ["H5", "Supported", "Only modified detection was on AmsiOpenSession (1/6)"],
       ["H6", "Reframed", "One layer is already sufficient; combining adds redundancy"]],
      size=13, row_h=0.62, head_h=0.45)
table(s, 8.05, TOP + 0.25, SW - LM - 8.05, [3.35, 1.23], ["Objective", "Status"],
      [["1  Reproduce the baseline", "Met"], ["2  Measurement framework", "Met"], ["3  Isolate triggers", "Met"],
       ["4  Enhanced variant", "Met"], ["5  Multi-source evaluation", "Met"], ["6  Detection content", "Met*"]],
      size=13, row_h=0.62, head_h=0.45)
text(s, 8.05, 6.5, SW - LM - 8.05, 0.4, "* rules not yet validated in a production SIEM", size=11, color=GREY, italic=True)

s = new("Implications for defenders", kicker="Discussion",
        notes="What a defender should take from this. One: do not rely on the antimalware verdict for AMSI "
              "tampering, because it covered the published code only. Two: turn on Module Logging. The Add-Type "
              "record was the only signal present in every run. Three: Add-Type alone is noisy, because "
              "administrators use it, so use it as an anchor in a correlated rule. Four: where possible, constrain "
              "Add-Type, because every variant we tested needs it.")
recs = [("Do not rely on the signature", "Defender recognised the published code only. One structural change was enough to avoid it."),
        ("Enable Module Logging", "The event 4103 record of Add-Type was the only signal present in all 39 runs."),
        ("Correlate, do not alert on one event", "Add-Type alone is common in administration. Pair it with protection-change text in the same process."),
        ("Constrain compilation", "Every tested variant needs Add-Type. Constrained Language Mode or application control removes that step.")]
for i, (head, body) in enumerate(recs):
    col, row = i % 2, i // 2
    x, y = LM + 0.05 + col * (CW / 2), TOP + 0.3 + row * 2.5
    w = CW / 2 - 0.3
    rect(s, x, y, w, 2.2, MIST)
    rect(s, x, y, w, 0.09, NAVY)
    text(s, x + 0.25, y + 0.3, w - 0.5, 0.45, head, size=19, bold=True, color=NAVY)
    text(s, x + 0.25, y + 0.85, w - 0.5, 1.25, body, size=15, color=INK)

s = new("Limitations and future work", kicker="Discussion",
        notes="We state the limits plainly. One host and one signature version: a signature update could change the "
              "Defender result. Three runs per variant. Sysmon was not installed, and the folder exclusion "
              "suppressed script block logging. No EDR product was tested. The future work answers each limit "
              "directly.")
text(s, LM, TOP + 0.15, 5.8, 0.4, "Limitations", size=19, bold=True, color=NAVY)
bullets(s, LM, TOP + 0.65, 5.8, 4.5, [
    "One host and one Defender signature version",
    "Three runs per variant",
    "Sysmon not installed on the test host",
    "Script Block Logging suppressed by the test-folder exclusion",
    "No commercial EDR product tested",
    "Rules scored in-sample, not yet in a SIEM",
], size=17, gap=8)
rect(s, 6.9, TOP + 0.15, SW - LM - 6.9, 4.95, MIST)
rect(s, 6.9, TOP + 0.15, SW - LM - 6.9, 0.09, NAVY)
text(s, 7.2, TOP + 0.4, 5, 0.4, "Future work", size=19, bold=True, color=NAVY)
bullets(s, 7.15, TOP + 0.95, SW - LM - 7.4, 4.0, [
    "Repeat with Sysmon installed and without the exclusion",
    "At least ten runs per variant across several signature versions",
    "Evaluate against an EDR product and the AMSI event provider",
    "Replay the campaign through a SIEM and freeze the rules",
    "Extend the harness to patchless techniques and PowerShell 7",
], size=17, gap=8)

s = new("Conclusion", kicker="Conclusion",
        notes="Three sentences. We built a process-isolated harness and measured 13 variants in 39 independent runs. "
              "Defender caught the published technique every time and missed the SQUAMSI variants in 29 of 30 runs, "
              "with any single layer sufficient. The compilation record in Module Logging survived every variant, "
              "and that is where we anchored the detection rules we deliver. Then thank the committee.")
concl = [("Measured", "A process-isolated harness produced 39 independent runs over 13 variants, with raw telemetry kept for each."),
         ("Demonstrated", "Defender blocked the published technique in 9 of 9 runs and raised no alert in 29 of 30 SQUAMSI runs. Any single layer was sufficient."),
         ("Delivered", "The compilation record survived every variant. It anchors the 21 detection rules and the analysis platform we deliver.")]
for i, (head, body) in enumerate(concl):
    y = TOP + 0.3 + i * 1.72
    rect(s, LM + 0.05, y, 2.6, 1.45, NAVY if i < 2 else MID)
    text(s, LM + 0.05, y, 2.6, 1.45, head, size=21, bold=True, color=WHITE, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    rect(s, LM + 2.65, y, CW - 2.7, 1.45, MIST)
    text(s, LM + 2.95, y, CW - 3.3, 1.45, body, size=17, color=INK, anchor=MSO_ANCHOR.MIDDLE)

s = new("Selected references", kicker="References", notes="Do not read this slide. It is there for the committee.")
refs = [
    "[1]  Microsoft, \"Antimalware Scan Interface (AMSI),\" Microsoft Learn, 2024.",
    "[2]  Microsoft, \"How the Antimalware Scan Interface (AMSI) helps you defend against malware,\" Microsoft Learn, 2024.",
    "[4]  D. Duggan (Rasta Mouse), \"Memory patching AMSI bypass,\" 2021.",
    "[5]  M. Korkos, \"AMSI unchained: Review of known AMSI bypass techniques and introducing a new one,\" Black Hat Asia, 2022.",
    "[6]  Deep Instinct Research Team, \"Antimalware Scan Interface (AMSI) unchained,\" white paper, 2022.",
    "[7]  D. Onofri and S. Sonawane, \"Unmasking the dark art of vectored exception handling,\" Black Hat MEA, 2023.",
    "[8]  CrowdStrike, \"CrowdStrike investigates the threat of patchless AMSI bypass attacks,\" 2025.",
    "[9]  Trend Micro Research, \"Detecting Windows AMSI bypass techniques,\" 2022.",
    "[10] J. Astle and M. Graeber, \"Better know a data source: Antimalware Scan Interface,\" Red Canary, 2022.",
    "[13] Elastic Security, \"Potential Antimalware Scan Interface bypass via PowerShell,\" prebuilt detection rule, 2026.",
    "[14] MITRE, \"Impair defenses: Disable or modify tools (T1562.001),\" MITRE ATT&CK.",
    "[17] SigmaHQ, \"Sigma: Generic signature format for SIEM systems.\"",
]
tb = text(s, LM, TOP + 0.15, CW, 5.0, refs, size=13, color=INK)
for p in tb.text_frame.paragraphs:
    p.space_after = Pt(7)
text(s, LM, 6.55, CW, 0.3, "Numbering follows the reference list of the final report.", size=11, color=GREY, italic=True)

s = new(notes="Thank the committee and invite questions. Whoever owns the topic of a question answers it.")
rect(s, 0, 0, SW, 0.28, NAVY)
rect(s, 0, SH - 0.28, SW, 0.28, NAVY)
text(s, 1, 2.4, SW - 2, 1.0, "Thank you", size=46, bold=True, color=NAVY, align=PP_ALIGN.CENTER)
rect(s, SW / 2 - 1.6, 3.55, 3.2, 0.03, NAVY)
text(s, 1, 3.8, SW - 2, 0.6, "Questions and discussion", size=22, color=MID, align=PP_ALIGN.CENTER)
text(s, 1, 5.3, SW - 2, 0.7, ["Department of Computer Science, Sultan Qaboos University", "Supervisor: Dr. Shadha Al Amri"],
     size=13, color=GREY, align=PP_ALIGN.CENTER)

prs.save(OUT)
print("slides", len(prs.slides), "->", OUT)
