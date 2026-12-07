"""Build the presentation preparation guide (PDF). One colour (navy) and its tints."""
from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer,
                                Table, TableStyle)
from scipy.stats import beta, fisher_exact

OUT = Path(__file__).resolve().parent.parent / "SQUAMSI_Presentation_Prep_Guide.pdf"

NAVY, MID, SOFT = HexColor("#1F3A5F"), HexColor("#44668F"), HexColor("#6F8FB5")
PALE, MIST, INK, GREY = HexColor("#D9E3EF"), HexColor("#F0F3F8"), HexColor("#1A1A1A"), HexColor("#5A5F66")
W = A4[0] - 4.4 * cm


def cp(x, n):
    lo = 0.0 if x == 0 else beta.ppf(0.025, x, n - x + 1)
    hi = 1.0 if x == n else beta.ppf(0.975, x + 1, n - x)
    return f"{100 * lo:.1f}% to {100 * hi:.1f}%"


P_ASB = fisher_exact([[3, 0], [0, 24]])[1]
P_ALL = fisher_exact([[9, 0], [1, 29]])[1]

ST = {
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=26, leading=31, textColor=NAVY, alignment=TA_LEFT),
    "sub": ParagraphStyle("sub", fontName="Helvetica", fontSize=13, leading=18, textColor=MID),
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=NAVY, spaceBefore=4, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=12, spaceAfter=5),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=10, leading=14.5, textColor=INK, spaceAfter=6),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=GREY),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=9, leading=12, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=NAVY),
    "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=white),
    "q": ParagraphStyle("q", fontName="Helvetica-Bold", fontSize=10, leading=14, textColor=NAVY),
    "a": ParagraphStyle("a", fontName="Helvetica", fontSize=10, leading=14.5, textColor=INK),
    "bul": ParagraphStyle("bul", fontName="Helvetica", fontSize=10, leading=14.5, textColor=INK, leftIndent=14,
                          bulletIndent=3, spaceAfter=3),
    "slide": ParagraphStyle("slide", fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=NAVY),
    "kick": ParagraphStyle("kick", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=SOFT),
}
story = []


def h1(t):
    story.append(Paragraph(t, ST["h1"]))
    line = Table([[""]], colWidths=[W], rowHeights=[2])
    line.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY)]))
    story.extend([line, Spacer(1, 8)])


def h2(t):
    story.append(Paragraph(t, ST["h2"]))


def p(t):
    story.append(Paragraph(t, ST["body"]))


def bl(items):
    for i in items:
        story.append(Paragraph(i, ST["bul"], bulletText="•"))
    story.append(Spacer(1, 4))


def tbl(header, rows, widths, first_bold=True):
    data = [[Paragraph(h, ST["head"]) for h in header]]
    for r in rows:
        data.append([Paragraph(str(c), ST["cellb"] if (j == 0 and first_bold) else ST["cell"]) for j, c in enumerate(r)])
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, MIST]),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, PALE), ("BOX", (0, 0), (-1, -1), 0.4, PALE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([t, Spacer(1, 10)])


def box(label, body_text):
    inner = [Paragraph(label.upper(), ST["kick"]), Spacer(1, 2), Paragraph(body_text, ST["a"])]
    t = Table([[inner]], colWidths=[W])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), MIST), ("LINEBEFORE", (0, 0), (0, -1), 3, NAVY),
                           ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    story.extend([t, Spacer(1, 8)])


def slide(num, name, secs, say):
    head = Table([[Paragraph(f"Slide {num}: {name}", ST["slide"]), Paragraph(f"{secs} s", ST["small"])]],
                 colWidths=[W - 1.6 * cm, 1.6 * cm])
    head.setStyle(TableStyle([("ALIGN", (1, 0), (1, 0), "RIGHT"), ("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
                              ("LINEBELOW", (0, 0), (-1, 0), 0.5, PALE), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story.append(KeepTogether([head, Spacer(1, 3), Paragraph(say, ST["body"]), Spacer(1, 3)]))


def qa(q, a):
    t = Table([[Paragraph("Q", ST["q"]), Paragraph(q, ST["q"])], [Paragraph("A", ST["kick"]), Paragraph(a, ST["a"])]],
              colWidths=[0.7 * cm, W - 0.7 * cm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                           ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
                           ("LINEBELOW", (0, 1), (-1, 1), 0.4, PALE)]))
    story.append(KeepTogether([t, Spacer(1, 6)]))


def part(n, name, slides, minutes, focus):
    band = Table([[Paragraph(f"PART {n}", ParagraphStyle("pb", fontName="Helvetica-Bold", fontSize=10, textColor=PALE)),
                   Paragraph(f"Slides {slides}  |  {minutes}", ParagraphStyle("pr", fontName="Helvetica", fontSize=10,
                                                                             textColor=white, alignment=2))],
                  [Paragraph(name, ParagraphStyle("pn", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=white)), ""]],
                 colWidths=[W * 0.6, W * 0.4])
    band.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("SPAN", (0, 1), (1, 1)),
                              ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                              ("TOPPADDING", (0, 0), (-1, 0), 10), ("BOTTOMPADDING", (0, 1), (-1, 1), 12)]))
    story.extend([band, Spacer(1, 10)])
    p(focus)


# ------------------------------------------------------------------ cover
from reportlab.platypus import Image as RLImage
story.append(Spacer(1, 2.2 * cm))
_logo = RLImage(str(OUT.parent.parent / "Sultan_Qaboos_University_Logo.png"), width=2.6 * cm, height=2.6 * cm * 1393 / 1117)
_logo.hAlign = "LEFT"
story.extend([_logo, Spacer(1, 1.0 * cm)])
story.append(Paragraph("FINAL YEAR PROJECT  |  COMP5900", ST["kick"]))
story.append(Spacer(1, 8))
story.append(Paragraph("Presentation preparation guide", ST["title"]))
story.append(Spacer(1, 8))
story.append(Paragraph("Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques "
                       "Against Current-Generation Windows Defenses", ST["sub"]))
story.append(Spacer(1, 1.2 * cm))
rule = Table([[""]], colWidths=[5 * cm], rowHeights=[2])
rule.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY)]))
rule.hAlign = "LEFT"
story.extend([rule, Spacer(1, 14)])
p("Study material for the 15-minute presentation and the question session. For the project team only.")
p("Department of Computer Science, Sultan Qaboos University. Fall 2026. Supervisor: Dr. Shadha Al Amri.")
story.append(Spacer(1, 2 * cm))
tbl(["Section", "Contents"],
    [["1", "How to use this guide and the timing plan"], ["2", "The project in one page"],
     ["3", "Numbers to know"], ["4 to 7", "Parts 1 to 4: what to say on each slide, and likely questions"],
     ["8", "Hard questions about the weak points"], ["9", "General questions any member may get"],
     ["10", "Glossary"], ["11", "Delivery and handovers"]], [2.2, 14.4])
story.append(PageBreak())

# ------------------------------------------------------------------ 1
h1("1. How to use this guide")
p("The presentation has 25 slides in four parts, one part per team member. Read section 2 and section 3 first, "
  "whichever part you present. Then learn your own part slide by slide, and read the questions for every part, "
  "because the committee can direct a question to anyone.")
p("The text under each slide is what to say in your own words. Do not memorise it word for word. The slide "
  "numbers match the number printed at the bottom right of each slide, and the same talking points are in the "
  "speaker notes of the PowerPoint file.")
h2("Timing plan")
tbl(["Part", "Topic", "Slides", "Time", "Clock"],
    [["1", "Background and problem", "1 to 6", "3 min 30 s", "0:00 to 3:30"],
     ["2", "Related work and hypotheses", "7 to 10", "3 min 15 s", "3:30 to 6:45"],
     ["3", "Design and implementation", "11 to 16", "4 min 15 s", "6:45 to 11:00"],
     ["4", "Results and conclusion", "17 to 25", "4 min 00 s", "11:00 to 15:00"]], [1.3, 6.3, 2.6, 3.0, 3.4])
p("Parts 1 and 2 are the theoretical half. Parts 3 and 4 are the technical half. If the team is running late, "
  "Part 4 can shorten slide 20 (hypotheses and objectives) to one sentence and still finish with the conclusion.")

h1("2. The project in one page")
p("<b>The setting.</b> AMSI is the Windows interface through which PowerShell and other script hosts hand content "
  "to the antimalware product before running it. It runs inside the process it protects. A technique published in "
  "2021 uses this: code already running in the process overwrites the start of the AmsiScanBuffer function, every "
  "later scan fails, and PowerShell treats a failed scan as clean.")
p("<b>The problem.</b> Bypass write-ups do not report what telemetry the technique leaves. Detection rules are not "
  "tested against modified versions of it. A defender cannot tell which rule survives a small change.")
p("<b>What we built.</b> A measurement harness that runs one variant in a new PowerShell process, collects the new "
  "events from each log, and writes one JSON file per run. An enhanced variant, SQUAMSI, with four layers that can "
  "be switched on independently. An analysis platform with a rule engine, statistics and a dashboard. Detection "
  "content: 10 Sigma, 7 YARA and 4 correlation rules.")
p("<b>What we ran.</b> 13 variants, 3 runs each, 39 runs, on 7 December 2026, on Windows 11 with Defender "
  "real-time protection on and signatures 1.463.646.0.")
p("<b>What we found.</b> Defender blocked the published baseline in 9 of 9 runs. It raised no alert in 29 of 30 "
  "SQUAMSI runs, and any single layer was enough. The Module Logging record of the Add-Type compilation "
  "(event 4103) appeared in all 39 runs.")
p("<b>What it means.</b> The antimalware signature recognises the published code and not the technique. The step "
  "that every variant shares, compiling the helper, stays visible in a log that defenders can switch on. Our rules "
  "are anchored on that step.")
story.append(PageBreak())

# ------------------------------------------------------------------ 3
h1("3. Numbers to know")
p("Every member should be able to give these without looking at the slides.")
tbl(["Quantity", "Value", "What it means"],
    [["Variants, runs", "13 variants, 3 runs each, 39 runs", "1 baseline, 4 single layers, 3 pairs, 1 full combination, and the baseline and full combination repeated on 2 other targets"],
     ["Baseline against Defender", "9 of 9 detected", f"Blocked at the first step each time. Threat name Trojan:Win32/AmsiTamper.B. Exact 95% interval {cp(9, 9)}"],
     ["SQUAMSI against Defender", "1 of 30 detected", f"29 of 30 runs raised no alert. Exact 95% interval for the detection rate {cp(1, 30)}"],
     ["SQUAMSI on AmsiScanBuffer", "0 of 24 detected", f"All eight layer combinations, three runs each. Exact 95% interval {cp(0, 24)}"],
     ["Single layers", "0 of 3 each", "Encrypted strings, arithmetic patch, manual resolve and direct syscall each avoided Defender alone"],
     ["The one detection", "AmsiOpenSession target", "1 of 3 runs of the full combination against AmsiOpenSession. AmsiInitialize: 0 of 3"],
     ["Bypass completed", "30 of 30 SQUAMSI, 0 of 9 baseline", "Checked by the functional test after each run"],
     ["Module Logging 4103", "39 of 39", "The Add-Type call was recorded in every run"],
     ["Fisher's exact test", f"p = {P_ASB:.5f}", f"AmsiScanBuffer target: 3 of 3 baseline against 0 of 24 modified. Over all targets (9 of 9 against 1 of 30) p is about {P_ALL:.0e}"],
     ["Detection content", "10 + 7 + 4 = 21 rules", "Sigma, YARA, correlation. Conversions: 9 Splunk, 8 Elastic, 2 KQL"],
     ["Automated tests", "450, all passing", "As of 7 December 2026"],
     ["Environment", "Windows 11 build 26300, PowerShell 5.1", "Defender signatures 1.463.646.0, real-time protection on, harness version 2.1"],
     ["Not measured", "Sysmon, Script Block Logging", "Sysmon was not installed. Script Block Logging was suppressed by the test-folder exclusion"]],
    [3.6, 4.2, 8.8])
box("Say the Fisher result correctly",
    "The value p = 0.00034 belongs to the AmsiScanBuffer comparison: 3 of 3 baseline runs detected against 0 of 24 "
    "modified runs. Do not attach it to the 9 of 9 against 1 of 30 comparison, which gives a much smaller p. "
    "If asked how it is computed: with 27 runs of which 3 were detected, there is exactly one way out of 2,925 for "
    "all three detections to fall in the baseline group, and 1 divided by 2,925 is 0.00034.")
story.append(PageBreak())

# ------------------------------------------------------------------ Part 1
part(1, "Background and problem", "1 to 6", "3 min 30 s",
     "Your job is to make the committee understand what AMSI is, how the attack works, and why measuring it is a "
     "real problem. Keep it simple. The technical depth comes later.")
h2("What to say")
slide(1, "Title", 20, "Greet the committee. Give the project title once, introduce the four members and the supervisor.")
slide(2, "Outline", 10, "Name the four parts in one sentence. Do not read the sub-lines.")
slide(3, "The Antimalware Scan Interface", 50,
      "AMSI came with Windows 10 in 2015. A script host such as PowerShell passes the content to the registered "
      "antimalware product before running it. Two properties matter. First, timing: the host submits the content "
      "after decoding it, so obfuscation does not hide the script. Second, location: amsi.dll is loaded inside the "
      "process it protects. Point at the middle box of the figure when you say this.")
slide(4, "AmsiScanBuffer memory patching", 55,
      "The technique was published by Daniel Duggan in 2021. Walk along the top row of the figure: compile a small "
      "helper with Add-Type, locate the function, make the memory writable, overwrite the start of the function. "
      "From then on every scan returns an error, and PowerShell treats an error as clean. Then point at the bottom "
      "row: each step is a place where a defender could see it. That row is the map of our measurement.")
slide(5, "Problem statement", 40,
      "Offensive write-ups publish a bypass without saying what telemetry it leaves. Defensive rules are published "
      "without being tested against modified versions. So a defender does not know which rule survives a small "
      "change, or which log is worth collecting. Read the research question aloud.")
slide(6, "Project objectives", 35,
      "Six objectives from the approved proposal. Group them: 1 and 2 measure the baseline, 3 and 4 build and "
      "isolate the modifications, 5 evaluates them, 6 gives defenders something to use. Hand over to Part 2.")
h2("Likely questions")
qa("What exactly does AMSI scan, and when?",
   "The content the script host is about to execute, at the moment it reaches the scripting engine. In PowerShell "
   "that is each script block after any decoding the script performs on itself. The host calls AmsiScanBuffer, "
   "amsi.dll passes the buffer to the provider, and the provider returns a result value.")
qa("Why does PowerShell continue when the scan fails?",
   "AmsiScanBuffer returns two things: a status that says whether the call worked, and a verdict. PowerShell's "
   "wrapper maps a failed call to a result of not detected. The interface fails open. Korkos documents this in "
   "reference [5]. The patch makes the function return an invalid-argument error immediately.")
qa("Why this technique and not a newer one?",
   "It is the best documented AMSI bypass and the one for which a vendor signature clearly exists, so there is a "
   "known detection to measure against. We do not claim it is the most common in the field. None of our sources "
   "measures that.")
qa("Does the attacker need administrator rights?",
   "No. The process modifies its own memory, which any process is allowed to do. That is why the technique is "
   "attractive, and why MITRE lists it under T1562.001, Impair Defenses.")
qa("Is this an attack project?",
   "It is a measurement project with a defensive deliverable. The technique is public since 2021. We measure what "
   "sensors record and we deliver detection rules. The report does not reproduce the variant code, and all runs "
   "were on a machine we were authorised to use.")
story.append(PageBreak())

# ------------------------------------------------------------------ Part 2
part(2, "Related work and hypotheses", "7 to 10", "3 min 15 s",
     "Your job is to place the project in the literature, show the gap, and state what the team predicted before "
     "running anything. Use the reference numbers on the slides when you name a source.")
h2("What to say")
slide(7, "AMSI bypass families", 50,
      "The literature groups bypasses into five families. Patching functions in amsi.dll is the family we study. "
      "Korkos and Deep Instinct patch the provider's scanning code instead. Onofri and Sonawane use hardware "
      "breakpoints with vectored exception handling, which changes the function's behaviour without writing to it. "
      "The last two families change engine state or avoid the scan. All of them need code already running in the "
      "process.")
slide(8, "Detection research and the gap", 50,
      "Left side: Trend Micro catalogue the families and their indicators, mostly strings. Red Canary describe AMSI "
      "as a data source. CrowdStrike report tampering in real intrusions. Public rules are keyed to the published "
      "code. Right side: nobody has measured which sensor records which step, tested rules against modified "
      "versions, or changed one step at a time. That is what this project does.")
slide(9, "Telemetry sources measured", 45,
      "Four sources were planned. Script Block Logging records script text. Module Logging records each command "
      "with its parameters, and for Add-Type that includes the source code being compiled. Sysmon records the "
      "compiler processes. Defender gives the verdict on the compiled file. Say plainly that Defender and Module "
      "Logging were fully measured in the final campaign and that the other two are discussed under limitations.")
slide(10, "Hypotheses", 50,
      "We wrote the hypotheses before the campaign. H1 is about the baseline. H2, H3 and H4 each link one layer to "
      "the detection it should remove. H5 is about other AMSI functions. H6 is about combining layers. Do not give "
      "the verdicts here. Say that Part 4 returns to them, and hand over to Part 3.")
h2("Likely questions")
qa("How does a patchless bypass differ from what you tested?",
   "A patchless bypass sets a hardware breakpoint on the function and uses an exception handler to change the "
   "result, so nothing is written to amsi.dll and memory integrity checks see nothing. We reviewed it and did not "
   "test it. It is a different family and would need its own campaign. It is listed as future work.")
qa("What is the gap in one sentence?",
   "No published work measures, under controlled conditions, which Windows telemetry source records which step of "
   "the technique, and what is lost when one step is changed.")
qa("What is the difference between Script Block Logging and Module Logging?",
   "Script Block Logging, event 4104, records the text of script blocks as the engine compiles them. Module "
   "Logging, event 4103, records each command that is invoked together with its parameter values. For Add-Type "
   "the parameter is the source code of the helper, so the 4103 record contains that source.")
qa("Why is Sysmon relevant to a PowerShell technique?",
   "In PowerShell 5.1, Add-Type starts the C# compiler, csc.exe, as a child process, and that starts cvtres.exe. "
   "Sysmon event 1 records process creation with the parent, so PowerShell starting a compiler is visible there.")
qa("Where do your hypotheses come from?",
   "From the attack flow on slide 4. Each step of the technique has a place where it can be observed, and each "
   "layer changes one step, so each hypothesis predicts which observation that layer removes.")
qa("Are there academic papers, or only blogs and talks?",
   "Most primary sources on AMSI bypasses are conference talks and vendor research, because the field moves "
   "through practitioners. We also cite peer-reviewed work, for example Hendler, Kels and Rubin at ASIA CCS 2020 "
   "on AMSI-based detection of malicious PowerShell, and Clopper and Pearson for the interval method.")
story.append(PageBreak())

# ------------------------------------------------------------------ Part 3
part(3, "Design and implementation", "11 to 16", "4 min 15 s",
     "Your job is to explain how the experiment was built so that the results can be trusted. The two points the "
     "committee must remember are the four independent layers and process isolation.")
h2("What to say")
slide(11, "Methodology", 30,
      "Four phases: baseline measurement, building the enhanced variant, comparing both on the same harness, and "
      "writing detection content. One host, one variable changed per variant, three repetitions.")
slide(12, "System architecture", 45,
      "Two halves. On the test host: the campaign runner, the harness, and the technique under test. One JSON file "
      "per run is the only thing that leaves it. On the analysis side: ingestion, a SQLite store with provenance, "
      "the rule engine and statistics, and a Flask dashboard. The platform never executes an experiment. It replays "
      "recorded telemetry.")
slide(13, "SQUAMSI: four evasion layers", 55,
      "Go through the table row by row. Encrypted strings: names are stored encoded, aimed at string signatures. "
      "Arithmetic patch: the bytes are computed, aimed at byte patterns. Manual resolve: the address is found by "
      "walking the export table, aimed at monitoring of the lookup function. Direct syscall: the protection change "
      "goes straight to the kernel, aimed at user-mode hooks. Finish with the sentence at the bottom: each layer is "
      "an independent switch.")
slide(14, "Experimental design", 35,
      "Thirteen variants: the baseline, each layer alone, three pairs, all four, and the baseline and full "
      "combination repeated against AmsiOpenSession and AmsiInitialize. Three runs each, 39 in total.")
slide(15, "Measurement harness", 50,
      "Five steps per run: snapshot, execute, wait, collect, export. Events are tied to the run by record number. "
      "Then the key point: in the first campaign all runs shared one PowerShell session, the compiled helper was "
      "cached, and later runs were not independent. We saw it in the timing data and fixed it in version 2.1. Every "
      "run now starts in a new process.")
slide(16, "Analysis platform and detection content", 40,
      "Rules are scored in four tiers, from a single keyword to an ordered sequence of events. Higher tiers need "
      "more evidence and give fewer false positives. The content is 10 Sigma, 7 YARA and 4 correlation rules. "
      "450 automated tests pass. Hand over to Part 4.")
h2("Likely questions")
qa("What was wrong with the first campaign, precisely?",
   "The campaign runner called the harness inside its own PowerShell process. Add-Type compiles a class once per "
   "process and then reuses it, and the patch stays applied for the life of the process. So after the first "
   "modified run, later runs did not compile anything and started with AMSI already patched. Their durations were "
   "4 to 12 milliseconds instead of several hundred. Version 2.1 starts a new powershell.exe for each run.")
qa("How do you know a run belongs to the events you collected?",
   "Before the run the harness stores the last record number of each event log. After the run it reads only "
   "records with a higher number. Defender alerts are also filtered by the run's start time, because the threat "
   "history query returns old detections too.")
qa("How does a direct system call avoid monitoring?",
   "Normally a program calls a Windows API function, which is a wrapper in a system library that ends in a system "
   "call instruction. Security products can place hooks in those wrappers. Issuing the system call directly skips "
   "the wrapper, so a hook placed there does not run. Kernel-level monitoring still sees the request.")
qa("What does manual resolution mean?",
   "A DLL lists its exported functions in a table inside the file format. The usual way to find a function is to "
   "ask Windows with a lookup call, and that call can be monitored. Manual resolution reads the table directly "
   "from memory and finds the address without making the call.")
qa("Why Add-Type at all?",
   "PowerShell 5.1 cannot call arbitrary Windows API functions directly. The usual route is to compile a small C# "
   "class with Add-Type that declares them. All 13 variants do this, and none of the four layers changes it. That "
   "is why the 4103 record appears in every run.")
qa("What are the four rule tiers?",
   "Tier 1, basic: one field, a keyword match. Tier 2, contextual: several fields with process context. Tier 3, "
   "correlated: events from two sensors in one process. Tier 4, behavioural: an ordered sequence within a time "
   "window, for example compile, then convert, then protect.")
qa("How were the rules validated?",
   "On the platform dataset of nine labelled executions, which includes a benign control, and on test fixtures. In "
   "that data the single-event tiers produced one false positive on the benign control and the correlated tiers "
   "produced none. The rules have not yet been run in a production SIEM, which is why objective 6 carries a "
   "qualification.")
qa("What do the 450 tests cover?",
   "The library layer, the API and safety checks, the engines, the research pipeline, ingestion and parsing, and "
   "browser tests of the dashboard. The safety tests fail the suite if code able to modify AMSI or disable "
   "Defender appears in the platform package.")
story.append(PageBreak())

# ------------------------------------------------------------------ Part 4
part(4, "Results and conclusion", "17 to 25", "4 min 00 s",
     "Your job is to present the numbers exactly, say what they mean for defenders, and be the first to state the "
     "limits. A committee trusts results more when the presenter names the limits before being asked.")
h2("What to say")
slide(17, "Headline results", 40,
      "Read the four tiles left to right. Defender blocked the baseline in 9 of 9 runs. 29 of 30 SQUAMSI runs "
      "raised no alert. All 30 completed. Module Logging recorded all 39. Then the table: the host, the signature "
      "version, the date, and Fisher's exact test for the AmsiScanBuffer target, p equals 0.00034.")
slide(18, "Detection matrix", 45,
      "Rows are variants, columns are sources, cells are detections out of three. Defender column: full for the "
      "three baseline rows, empty below except one run against AmsiOpenSession. Module Logging column: full "
      "everywhere. Then read the note: Sysmon was not installed and Script Block Logging was suppressed, so those "
      "two columns are not counted as evasion.")
slide(19, "Ablation: each layer is sufficient alone", 40,
      "Use the table on the right. Each single layer: 0 of 3. Pairs: 0 of 9. All four: 0 of 3. So the signature "
      "matches the published helper as a whole, and any one structural change removes the match. The chart shows "
      "the same comparison with exact 95 percent intervals, which are wide because n is 9.")
slide(20, "Hypotheses and objectives", 35,
      "H1, H3 and H5 supported. H2 not testable in this campaign. H4 partly supported. H6 reframed: one layer was "
      "already enough, so combining adds redundancy. All six objectives met, the sixth with a qualification.")
slide(21, "Implications for defenders", 35,
      "Four recommendations: do not rely on the signature, enable Module Logging, correlate instead of alerting on "
      "one event, and constrain compilation where possible.")
slide(22, "Limitations and future work", 25,
      "One host, one signature version, three runs per variant, no Sysmon, no Script Block Logging, no EDR. Each "
      "item of future work answers one limitation.")
slide(23, "Conclusion", 20,
      "Three sentences: what we measured, what we demonstrated, what we delivered. Thank the committee.")
slide("24 and 25", "References, thank you", 0, "Do not present the references. Leave slide 25 up for questions.")
h2("Likely questions")
qa("How do you know the bypass actually worked?",
   "After each run the harness performs a functional test: it submits a harmless string that Defender is known to "
   "flag and checks whether AMSI still blocks it. In all 9 baseline runs AMSI still blocked it. In all 30 SQUAMSI "
   "runs it did not. The limit is that the test runs in the same process as the variant. An independent check "
   "from outside the process is future work.")
qa("Why was one SQUAMSI run detected?",
   "It was one of three runs of the full combination against AmsiOpenSession. The other two runs of the same code "
   "were not detected, so the detection is not deterministic. We did not investigate the cause and we report it "
   "as observed. It is the reason we say 29 of 30 and not 30 of 30.")
qa("If one layer is enough, what is the point of four?",
   "The ablation answers a question about the defender, not the attacker: it shows the signature depends on the "
   "published code as a whole. For the variant, the extra layers add redundancy. If a future signature covers one "
   "artefact, the others remain. We did not measure that, so we present it as reasoning and not as a result.")
qa("What does p = 0.00034 allow you to claim?",
   "That the difference in Defender detection between the baseline and the modified variants on AmsiScanBuffer is "
   "very unlikely to be chance. It does not say the result holds on another machine or another signature version. "
   "All runs came from one host on one day.")
qa("Three runs per variant is very small. Why should we believe it?",
   f"Per variant it is small, and the exact interval for 0 of 3 is wide. The claim rests on the pooled result: "
   f"0 of 24 on AmsiScanBuffer, with an exact 95% interval of {cp(0, 24)}, against 9 of 9 for the baseline, "
   f"{cp(9, 9)}. The two intervals do not overlap. More runs are listed as future work.")
qa("What is the single most useful thing for a defender?",
   "Turn on PowerShell Module Logging and look for Add-Type whose source contains memory-protection calls, "
   "correlated in one process. That record was present in all 39 runs and no layer removed it.")
qa("Could an attacker avoid the 4103 record?",
   "Possibly. A variant that reached the Windows API without Add-Type, for example through reflection, would not "
   "produce it. We did not test one. An attacker with enough privilege could also disable the logging, which is a "
   "detectable event of its own.")
story.append(PageBreak())

# ------------------------------------------------------------------ 8
h1("8. Hard questions about the weak points")
p("These are the questions most likely to decide the grade. Answer directly, admit the limit, then say what the "
  "result still supports. Every member should be able to answer all of them.")
qa("You excluded the test folder from Defender. Does that not invalidate the result?",
   "No, for a specific reason. Defender real-time protection was on for every run. The exclusion covers only the "
   "folder that holds the scripts. The file Defender detects is the compiled helper that Add-Type writes to the "
   "user's temporary folder, which is outside the exclusion. The proof is in the data: with the same exclusion in "
   "place, the baseline was detected in 9 of 9 runs, at that temporary path. Baseline and SQUAMSI were measured "
   "under identical conditions.")
qa("Why was the exclusion needed?",
   "With a new process per run, each process loads the script file from disk, and AMSI scanned and blocked the "
   "file at load time, before the experiment could start. All 39 runs failed that way on the first attempt. The "
   "exclusion lets the script load so that the technique itself can be measured.")
qa("So without the exclusion, AMSI would have stopped SQUAMSI anyway?",
   "The script file was blocked at load on this host, yes. That file contains both the baseline code and the "
   "enhanced code, so the block cannot be attributed to either part, and we did not test the enhanced code in a "
   "file of its own. Our claim is therefore limited: it concerns Defender's verdict on the compiled helper and "
   "what the logs record, not an end-to-end undetected attack. Running without the exclusion is the first item of "
   "future work.")
qa("Your matrix shows zero for Script Block Logging and Sysmon, even for the baseline. Is that evasion?",
   "No, and the slide says so. Sysmon was not installed on the machine used for the final campaign. Automatic "
   "Script Block Logging did not fire because the exclusion suppressed the AMSI scan that triggers it. Both "
   "columns are missing data. The findings rest on Defender and Module Logging only.")
qa("Why was the final campaign not run on the lab virtual machine?",
   "The lab machine was not available when the campaign had to be repeated with the corrected harness, so it ran "
   "on a team member's Windows 11 machine, used with authorisation. That machine had current Defender signatures "
   "but no Sysmon. The earlier lab campaign of 23 November had Sysmon but was affected by session reuse, so we do "
   "not use it for conclusions.")
qa("Is SQUAMSI a new bypass?",
   "No. It is the same technique with four implementation changes, and each change is known individually in the "
   "literature. Our contribution is the controlled measurement, the ablation that shows any one change defeats "
   "the signature, and the detection content.")
qa("Microsoft can update the signature tomorrow. What remains of your result?",
   "The specific numbers belong to signature version 1.463.646.0. What remains is the structural finding: a "
   "signature keyed to one implementation was defeated by a single change, while the record of the compilation "
   "step was unaffected by all of them. That argues for detection on behaviour, whatever the signature version.")
qa("You found a serious flaw in your own first campaign. Why should we trust the second?",
   "Because the flaw was found from our own raw data, documented, and fixed at its cause. The result files of the "
   "second campaign show the evidence of independence: every run has a compilation time of hundreds of "
   "milliseconds or more and a full step log. The known limitations file in the repository records the flaw and "
   "the fix.")
qa("Did you test against an EDR product?",
   "No. None was available. An EDR adds kernel telemetry and memory integrity checks that our log-based "
   "measurement does not cover, and it may well detect what Defender's signature did not. We state this as a "
   "limitation and as future work.")
story.append(PageBreak())

# ------------------------------------------------------------------ 9
h1("9. General questions any member may get")
qa("How was the work divided among the four of you?",
   "Prepare this answer together before the presentation and make sure all four give the same one. State who led "
   "the literature review, the harness and variants, the analysis platform and rules, and the report. This guide "
   "does not supply an answer because only the team knows it.")
qa("How did you use AI tools?",
   "Follow the declaration in the report. An AI coding assistant was used to audit the repository, to write most "
   "of the analysis platform, its tests and its documentation, to revise the detection rules, and to prepare a "
   "first draft of the report from the recorded results. The file docs/AI_USE_RECORD.md lists each session. Be "
   "ready to say what each of you reviewed and which results you re-derived by hand. The bracketed paragraph in "
   "the declaration must be completed before submission.")
qa("What was the hardest part?",
   "Finding that the first campaign's runs were not independent, and repeating the campaign with process "
   "isolation. It taught us to keep raw data, because the problem was visible only in timings and step logs.")
qa("What ethical controls did you apply?",
   "All runs were on a machine the team was authorised to use, under supervision. Defender real-time protection "
   "was never turned off. No other system was targeted. The report omits the variant code. The proposal commits "
   "us to discussing disclosure to Microsoft with the supervisor before any public presentation.")
qa("What would you do with three more months?",
   "Repeat the campaign with Sysmon and without the exclusion, increase to ten runs per variant across several "
   "signature versions, test one EDR product, and replay the events through a SIEM to validate the rules "
   "out of sample.")
qa("What did you learn?",
   "That an experiment needs isolation of the thing under test and not only of the logs, that a result which "
   "looks too uniform should be checked before it is reported, and that every number has to be traced back to "
   "the raw data by a person.")
qa("Who would use your deliverables?",
   "A security operations team running PowerShell 5.1 hosts can use the logging recommendations and the rules. A "
   "researcher can reuse the harness and result format for another bypass family.")

h1("10. Glossary")
tbl(["Term", "Meaning"],
    [["AMSI", "Antimalware Scan Interface. Lets script hosts submit content to the antimalware provider before running it"],
     ["AmsiScanBuffer", "The amsi.dll function that submits a buffer for scanning. The function the technique overwrites"],
     ["Fail open", "On error, the content is allowed. PowerShell treats a failed scan call as not detected"],
     ["Add-Type", "PowerShell command that compiles C# source into a class at run time. In PowerShell 5.1 it starts csc.exe"],
     ["Event 4103", "PowerShell Module Logging: a command invocation with its parameter values"],
     ["Event 4104", "PowerShell Script Block Logging: the text of a script block as compiled"],
     ["Events 1116, 1117", "Defender detected a threat, and Defender acted on a threat"],
     ["Sysmon", "Sysinternals service that logs process creation (event 1), termination (event 5) and other activity"],
     ["Ablation", "Changing or removing one component at a time to see its individual effect"],
     ["Process isolation", "Each run starts in its own new PowerShell process, so nothing carries over between runs"],
     ["Direct system call", "Requesting a kernel service without going through the usual library wrapper"],
     ["Export table", "The list inside a DLL of the functions it offers and their addresses"],
     ["Fisher's exact test", "Test for a difference between two proportions that stays valid for small samples"],
     ["Clopper-Pearson interval", "Exact confidence interval for a proportion, used for every rate in the report"],
     ["Sigma, YARA", "Sigma: vendor-neutral format for log detection rules. YARA: pattern rules for files and memory"],
     ["SIEM, EDR", "Central log analysis system. Endpoint detection and response product"],
     ["T1562.001", "MITRE ATT&amp;CK technique: Impair Defenses, Disable or Modify Tools"]], [3.8, 12.8])

h1("11. Delivery and handovers")
h2("Handover sentences")
bl(["Part 1 to Part 2: \"Those are our objectives. We now turn to the related work and where the gap is.\"",
    "Part 2 to Part 3: \"Those are the predictions. We now describe how the system was designed and built.\"",
    "Part 3 to Part 4: \"That is how the data was produced. We now present the results.\"",
    "End of Part 4: \"Thank you. We welcome your questions.\""])
h2("During the talk")
bl(["Face the committee and stand beside the screen. Point at the figure when you refer to it.",
    "Say each number once, slowly, and pause. Do not read the bullets.",
    "Use the same terms as the slides: baseline, SQUAMSI, layer, Module Logging, process isolation.",
    "Rehearse the full talk together at least three times with a timer, including the handovers."])
h2("During questions")
bl(["Let the member who owns the topic answer. Add to an answer only if something is missing.",
    "Answer the question first, in one sentence, then explain. Keep answers under a minute.",
    "If you do not know, say so, and say how you would find out. Do not guess a number.",
    "When a limitation is raised, agree with it, then state what the Defender and Module Logging results still show."])


def page(canvas, doc):
    canvas.saveState()
    if doc.page > 1:
        canvas.setStrokeColor(PALE)
        canvas.setLineWidth(0.6)
        canvas.line(2.2 * cm, 1.6 * cm, A4[0] - 2.2 * cm, 1.6 * cm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(GREY)
        canvas.drawString(2.2 * cm, 1.15 * cm, "Presentation preparation guide  |  For the project team")
        canvas.drawRightString(A4[0] - 2.2 * cm, 1.15 * cm, str(doc.page))
    else:
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 1.1 * cm, A4[0], 1.1 * cm, stroke=0, fill=1)
        canvas.rect(0, 0, A4[0], 1.1 * cm, stroke=0, fill=1)
    canvas.restoreState()


doc = BaseDocTemplate(str(OUT), pagesize=A4, leftMargin=2.2 * cm, rightMargin=2.2 * cm, topMargin=2 * cm,
                      bottomMargin=2.2 * cm, title="Presentation preparation guide", author="SQUAMSI project team")
doc.addPageTemplates(PageTemplate(id="p", frames=[Frame(2.2 * cm, 2.2 * cm, W, A4[1] - 4.2 * cm, id="f",
                                                         leftPadding=0, rightPadding=0)], onPage=page))
doc.build(story)
print("saved", OUT)
