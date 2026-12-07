"""Assemble the FYP report (.docx) from the content modules and generated figures."""
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

import content_front
import content_main
import content_back
import content_extra1
import content_extra2
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = ROOT / "figures"
OUTFILE = ROOT / "SQUAMSI_FYP_Final_Report_v2.docx"
LOGO = ROOT.parent / "Sultan_Qaboos_University_Logo.png"

doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
sec.left_margin, sec.right_margin = Cm(3.0), Cm(2.5)
sec.top_margin, sec.bottom_margin = Cm(2.5), Cm(2.5)
TEXT_W = 21.0 - 3.0 - 2.5


def set_font(style, name="Times New Roman", size=12, bold=None, color=None):
    style.font.name = name
    style.font.size = Pt(size)
    if bold is not None:
        style.font.bold = bold
    if color is not None:
        style.font.color.rgb = color
    rpr = style.element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rf.set(qn(a), name)
    for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if rf.get(qn(a)) is not None:
            del rf.attrib[qn(a)]


BLACK = RGBColor(0, 0, 0)
normal = doc.styles["Normal"]
set_font(normal)
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.space_after = Pt(8)
for name, size in (("Heading 1", 16), ("Heading 2", 13), ("Heading 3", 12)):
    st = doc.styles[name]
    set_font(st, size=size, bold=True, color=BLACK)
    st.paragraph_format.space_before = Pt(14 if name != "Heading 1" else 0)
    st.paragraph_format.space_after = Pt(8)
    st.paragraph_format.keep_with_next = True
doc.styles["Heading 1"].paragraph_format.page_break_before = True
cap = doc.styles["Caption"]
set_font(cap, size=10, bold=False, color=BLACK)
cap.font.italic = False
cap.paragraph_format.space_after = Pt(12)


def field(par, instr, placeholder=""):
    r = par.add_run()
    for kind in ("begin", None, "separate", "text", "end"):
        if kind is None:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = instr
        elif kind == "text":
            el = OxmlElement("w:t")
            el.text = placeholder
        else:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), kind)
            if kind == "begin":
                el.set(qn("w:dirty"), "true")
        r._r.append(el)
    return r


def para(text, align=WD_ALIGN_PARAGRAPH.JUSTIFY, style=None, size=None, bold=False, italic=False, after=None):
    p = doc.add_paragraph(style=style)
    p.alignment = align
    r = p.add_run(text)
    r.bold, r.italic = bold, italic
    if size:
        r.font.size = Pt(size)
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    return p


def page_break():
    pass  # Heading 1 carries page-break-before


def caption(kind, text):
    p = doc.add_paragraph(style="Caption")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(f"{kind} ")
    r.bold = True
    f = field(p, f"SEQ {kind} \\* ARABIC", "1")
    f.bold = True
    p.add_run(f". {text}")
    return p


def figure(fname, text, width=None):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.space_after = Pt(4)
    p.add_run().add_picture(str(FIG / fname), width=Cm(width or TEXT_W))
    caption("Figure", text)


def shade(cell, hexcolor):
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hexcolor)
    tcpr.append(shd)


def table(text, header, rows, widths=None, size=9.5, cap_it=True):
    if cap_it:
        c = caption("Table", text)
        c.paragraph_format.keep_with_next = True
        c.paragraph_format.space_after = Pt(4)
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        cell = t.rows[0].cells[i]
        cell.text = ""
        r = cell.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(size)
        shade(cell, "E6E6E6")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(str(v))
            r.font.size = Pt(size)
    for row in t.rows:
        for i, cell in enumerate(row.cells):
            for p in cell.paragraphs:
                p.paragraph_format.line_spacing = 1.1
                p.paragraph_format.space_after = Pt(2)
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            if widths:
                cell.width = Cm(widths[i])
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def code(text):
    for line in text.strip("\n").split("\n"):
        p = doc.add_paragraph()
        p.paragraph_format.line_spacing = 1.0
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Cm(0.5)
        r = p.add_run(line if line else " ")
        r.font.name = "Consolas"
        r._r.get_or_add_rPr().append(OxmlElement("w:noProof"))
        r.font.size = Pt(8.5)
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def render(items):
    for it in items:
        k = it[0]
        if k == "h1":
            doc.add_heading(it[1], level=1)
        elif k == "h2":
            doc.add_heading(it[1], level=2)
        elif k == "h3":
            doc.add_heading(it[1], level=3)
        elif k == "p":
            para(it[1])
        elif k == "bul":
            for b in it[1]:
                p = doc.add_paragraph(b, style="List Bullet")
                p.paragraph_format.space_after = Pt(3)
        elif k == "num":
            for i, b in enumerate(it[1], 1):
                p = para(f"{i}.	{b}", align=WD_ALIGN_PARAGRAPH.LEFT)
                p.paragraph_format.left_indent = Cm(1.0)
                p.paragraph_format.first_line_indent = Cm(-0.7)
                p.paragraph_format.tab_stops.add_tab_stop(Cm(1.0))
                p.paragraph_format.space_after = Pt(3)
        elif k == "fig":
            figure(it[1], it[2], it[3] if len(it) > 3 else None)
        elif k == "tab":
            table(it[1], it[2], it[3], it[4] if len(it) > 4 else None, size=8.5 if len(it[2]) >= 9 else 9.5)
        elif k == "code":
            code(it[1])
        elif k == "file":
            code(Path(it[1]).read_text(encoding="utf-8"))
        elif k == "ref":
            for i, r in enumerate(it[1], 1):
                p = para(f"[{i}] {r}", align=WD_ALIGN_PARAGRAPH.LEFT)
                p.paragraph_format.left_indent = Cm(1.0)
                p.paragraph_format.first_line_indent = Cm(-1.0)
                p.paragraph_format.line_spacing = 1.15
        elif k == "pb":
            page_break()
        else:
            raise ValueError(k)


def page_number_footer(section, fmt=None, start=None):
    section.footer.is_linked_to_previous = False
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for r in list(p.runs):
        r._r.getparent().remove(r._r)
    field(p, "PAGE", "1")
    pg = OxmlElement("w:pgNumType")
    if fmt:
        pg.set(qn("w:fmt"), fmt)
    if start is not None:
        pg.set(qn("w:start"), str(start))
    section._sectPr.append(pg)


# ---------------------------------------------------------------- title page
T = content_front.TITLE
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
if LOGO.exists():
    p.add_run().add_picture(str(LOGO), width=Cm(3.6))
C = WD_ALIGN_PARAGRAPH.CENTER
para("Sultan Qaboos University", C, size=16, bold=True, after=2)
para("College of Science", C, size=13, after=2)
para("Department of Computer Science", C, size=13, after=28)
para(T["title"], C, size=18, bold=True, after=26)
para("Final Year Project Report (COMP5900)", C, size=13, after=2)
para("BSc Computer Science", C, size=13, after=24)
para("Prepared by", C, size=12, italic=True, after=4)
for name, sid in T["students"]:
    para(f"{name} ({sid})", C, size=12, after=2)
para("", C, after=14)
para("Supervised by", C, size=12, italic=True, after=4)
para(T["supervisor"], C, size=12, after=26)
para(T["term"], C, size=12, after=0)

doc.add_section(WD_SECTION.NEW_PAGE)
page_number_footer(doc.sections[1], fmt="lowerRoman", start=2)
doc.sections[0].footer.is_linked_to_previous = False

render(content_front.FRONT)

doc.add_heading("Table of contents", level=1)
field(doc.add_paragraph(), 'TOC \\o "1-3" \\h \\z \\u', "Update this field in Word (right-click, Update Field).")
page_break()
doc.add_heading("List of figures", level=1)
field(doc.add_paragraph(), 'TOC \\h \\z \\c "Figure"', "Update this field in Word.")
page_break()
doc.add_heading("List of tables", level=1)
field(doc.add_paragraph(), 'TOC \\h \\z \\c "Table"', "Update this field in Word.")
page_break()
doc.add_heading("List of abbreviations", level=1)
table("", ["Abbreviation", "Meaning"], content_front.ABBREVIATIONS, [3.5, 11.5], cap_it=False)

doc.add_section(WD_SECTION.NEW_PAGE)
page_number_footer(doc.sections[2], fmt="decimal", start=1)

LEVEL = {"h1": 1, "h2": 2, "h3": 3}


def legacy(items):
    """Turn the hard-coded numbers of the first edition into labels."""
    figs = [Path(it[1]).stem for it in items if it[0] == "fig"]
    out, tn = [], 0
    for it in items:
        if it[0] == "tab":
            tn += 1
            it = tuple(it) + ((None,) if len(it) < 5 else ()) + (f"old{tn}",)
        elif it[0] == "p":
            t = re.sub(r"Figure (\d+)", lambda m: "{F:%s}" % figs[int(m.group(1)) - 1], it[1])
            t = re.sub(r"Table (\d+)", lambda m: "{T:old%s}" % m.group(1), t)
            it = ("p", t)
        out.append(it)
    return out


def merge(items, inserts, rename):
    items = [(it[0], rename.get(it[1], it[1])) + tuple(it[2:]) if it[0] in LEVEL else it for it in items]
    for mode, anchor, new in inserts:
        anchor = rename.get(anchor, anchor)
        idx = [i for i, it in enumerate(items) if it[0] in LEVEL and it[1] == anchor]
        assert len(idx) == 1, anchor
        i = idx[0]
        if mode == "before":
            pos = i
        else:
            lvl = LEVEL[items[i][0]]
            pos = len(items)
            for j in range(i + 1, len(items)):
                if items[j][0] in LEVEL and LEVEL[items[j][0]] <= lvl:
                    pos = j
                    break
        items[pos:pos] = list(new)
    return items


def number(items):
    F, T = {}, {}
    for it in items:
        if it[0] == "fig":
            F[Path(it[1]).stem] = len(F) + 1
        elif it[0] == "tab" and len(it) > 5:
            T[it[5]] = len(T) + 1
        elif it[0] == "tab":
            T[f"anon{len(T)}"] = len(T) + 1

    def fix(t):
        t = re.sub(r"\{F:([^}]+)\}", lambda m: "Figure %d" % F[m.group(1)], t)
        return re.sub(r"\{T:([^}]+)\}", lambda m: "Table %d" % T[m.group(1)], t)

    out = []
    for it in items:
        if it[0] == "p":
            it = ("p", fix(it[1]))
        elif it[0] in ("bul", "num"):
            it = (it[0], [fix(x) for x in it[1]])
        out.append(it)
    print("figures", len(F), "tables", len(T))
    return out


body = legacy(content_main.MAIN + content_back.BACK)
body = merge(body, content_extra1.INSERT + content_extra2.INSERT, content_extra1.RENAME)
render(number(body))

doc.core_properties.title = T["title"]
doc.core_properties.author = "; ".join(n for n, _ in T["students"])
doc.save(OUTFILE)
print("saved", OUTFILE)
