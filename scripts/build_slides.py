"""Build the 7-slide hackathon deck from the university template.

    .venv/bin/pip install python-pptx
    .venv/bin/python scripts/build_slides.py

Keeps the template's title slide (logo, frame, team table), removes its other
slides, and adds content slides on the same layout so the master's logo and
rounded frame carry over.  Charts come from reports/charts (run
`python3 -m phishsim report` first).
"""

from __future__ import annotations

import copy
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "docs" / "23UG006 - Approval Presentation Review 2.pptx"
OUT = ROOT / "docs" / "PhishSim_Presentation.pptx"
CHARTS = ROOT / "reports" / "charts"

FONT = "Times New Roman"
INK = RGBColor(0x19, 0x19, 0x19)
MUTED = RGBColor(0x55, 0x55, 0x55)
FRAME_BLUE = RGBColor(0x66, 0x99, 0xFF)
HEADER_BLUE = RGBColor(0x48, 0x98, 0xCA)
ROW_TINT = RGBColor(0xE4, 0xF0, 0xF8)
BOX_FILL = RGBColor(0xEE, 0xF3, 0xFF)
RED = RGBColor(0xC0, 0x39, 0x2B)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)


# ----------------------------------------------------------------- helpers
def style_run(run, size, bold=False, color=INK, italic=False):
    f = run.font
    f.name, f.size, f.bold, f.italic = FONT, Pt(size), bold, italic
    f.color.rgb = color


def set_bullet(p, char="•", marl_emu=285750, hang_emu=285750):
    pPr = p._p.get_or_add_pPr()
    pPr.set("marL", str(marl_emu))
    pPr.set("indent", str(-hang_emu))
    for tag in ("a:buNone", "a:buChar", "a:buFont"):
        for el in pPr.findall(qn(tag)):
            pPr.remove(el)
    bf = pPr.makeelement(qn("a:buFont"), {"typeface": "Arial"})
    bc = pPr.makeelement(qn("a:buChar"), {"char": char})
    pPr.append(bf)
    pPr.append(bc)


def no_bullet(p):
    pPr = p._p.get_or_add_pPr()
    pPr.set("marL", "0")
    pPr.set("indent", "0")
    pPr.append(pPr.makeelement(qn("a:buNone"), {}))


def add_text(slide, x, y, w, h, items, size=16, space=6, anchor=MSO_ANCHOR.TOP):
    """items: list of str | (str, opts). opts: bullet, level, bold, color, size, heading.
    A str may contain **bold** segments."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    for m in ("margin_left", "margin_right"):
        setattr(tf, m, Inches(0.05))
    first = True
    for item in items:
        text, o = (item, {}) if isinstance(item, str) else item
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.space_before = Pt(o.get("space", space))
        sz = o.get("size", size)
        if o.get("heading"):
            no_bullet(p)
            r = p.add_run()
            r.text = text
            style_run(r, sz, bold=True, color=o.get("color", INK))
            continue
        if o.get("bullet", True):
            lvl = o.get("level", 0)
            set_bullet(p, "–" if lvl else "•", 285750 + lvl * 300000, 230000 if lvl else 285750)
            if lvl:
                sz = o.get("size", size - 2)
        else:
            no_bullet(p)
        if o.get("align") == "center":
            p.alignment = PP_ALIGN.CENTER
        for i, seg in enumerate(text.split("**")):
            if not seg:
                continue
            r = p.add_run()
            r.text = seg
            style_run(r, sz, bold=o.get("bold", False) or i % 2 == 1, color=o.get("color", INK))
    return tb


def set_title(slide, text, y=1.33, size=30):
    t = slide.shapes.title
    t.left, t.top, t.width, t.height = Inches(0.9), Inches(y), Inches(8.2), Inches(0.75)
    t.text_frame.text = ""
    p = t.text_frame.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    style_run(r, size)
    return t


def add_slide_number(slide, n, proto):
    el = copy.deepcopy(proto)
    slide.shapes._spTree.append(el)
    sh = slide.shapes[-1]
    sh.text_frame.paragraphs[0].runs[0].text = str(n)


def box(slide, x, y, w, h, title, lines=(), fill=BOX_FILL, line=FRAME_BLUE, title_size=13, size=10.5,
        title_color=INK, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    s.line.color.rgb = line
    s.line.width = Pt(1.25)
    s.shadow.inherit = False
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = 0.12
    tf = s.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    for m in ("margin_left", "margin_right", "margin_top", "margin_bottom"):
        setattr(tf, m, Inches(0.04))
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = title
    style_run(r, title_size, bold=True, color=title_color)
    for ln in lines:
        q = tf.add_paragraph()
        q.alignment = PP_ALIGN.CENTER
        r = q.add_run()
        r.text = ln
        style_run(r, size, color=MUTED if title_color == INK else title_color)
    return s


def arrow(slide, x1, y1, x2, y2, color=FRAME_BLUE, dashed=False):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    tail = ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"})
    ln.append(tail)
    if dashed:
        ln.append(ln.makeelement(qn("a:prstDash"), {"val": "dash"}))
    return c


def table(slide, x, y, w, rows, col_w, size=13, row_h=0.36):
    shp = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w),
                                 Inches(row_h * len(rows)))
    tbl = shp.table
    tblPr = tbl._tbl.tblPr
    for k in ("firstRow", "bandRow"):
        tblPr.set(k, "0")
    for j, cw in enumerate(col_w):
        tbl.columns[j].width = Inches(cw)
    for i, row in enumerate(rows):
        tbl.rows[i].height = Inches(row_h)
        for j, val in enumerate(row):
            cell = tbl.cell(i, j)
            cell.fill.solid()
            cell.fill.fore_color.rgb = HEADER_BLUE if i == 0 else (ROW_TINT if i % 2 else WHITE)
            cell.margin_left = cell.margin_right = Inches(0.06)
            cell.margin_top = cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            tf = cell.text_frame
            tf.text = ""
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if j == 0 else PP_ALIGN.CENTER
            bold = i == 0 or (j == 1 and i > 0)
            r = p.add_run()
            r.text = str(val)
            style_run(r, size, bold=bold, color=WHITE if i == 0 else INK)
    return tbl


def picture(slide, path, x, y, w=None, h=None):
    return slide.shapes.add_picture(str(path), Inches(x), Inches(y),
                                    Inches(w) if w else None, Inches(h) if h else None)


# ------------------------------------------------------------------- build
def build() -> Path:
    prs = Presentation(str(TEMPLATE))
    proto_slide = prs.slides[5]                          # "Justification" slide: Default layout
    layout = proto_slide.slide_layout
    num_proto = next(s for s in proto_slide.shapes if s.name == "Slide Number")._element

    # keep only the title slide
    sld_ids = prs.slides._sldIdLst
    for sld_id in list(sld_ids)[1:]:
        prs.part.drop_rel(sld_id.rId)
        sld_ids.remove(sld_id)

    # ---- 1. title slide (edit in place) --------------------------------
    s1 = prs.slides[0]
    for sh in s1.shapes:
        if sh.name == "TextBox 3":
            tf = sh.text_frame
            tf.text = ""
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER
            r = p.add_run()
            r.text = "PhishSim: Phishing Triage and Layered Defense Simulator"
            style_run(r, 24, bold=True)
            q = tf.add_paragraph()
            q.alignment = PP_ALIGN.CENTER
            r = q.add_run()
            r.text = "Cyber Forensics and Malware – Hackathon (Problem 1-18)"
            style_run(r, 16, bold=True)
        elif sh.name == "TextBox 4":
            sh.text_frame.paragraphs[0].runs[0].text = "Team ID: Team 1"
            for extra in sh.text_frame.paragraphs[0].runs[1:]:
                extra.text = ""
        elif sh.name == "TextBox 5":
            runs = sh.text_frame.paragraphs[0].runs
            runs[0].text = "Problem: 1-18"
            for extra in runs[1:]:
                extra.text = ""
        elif sh.name == "TextBox 2":
            tf = sh.text_frame
            for i, para in enumerate(tf.paragraphs):
                for j, run in enumerate(para.runs):
                    run.text = "Demo: python3 -m phishsim demo" if (i, j) == (0, 0) else ""

    def new_slide(title, n, title_size=30):
        s = prs.slides.add_slide(layout)
        for ph in list(s.placeholders):
            if ph.placeholder_format.type != 1:          # keep only the title placeholder
                ph._element.getparent().remove(ph._element)
        set_title(s, title, size=title_size)
        add_slide_number(s, n, num_proto)
        return s

    # ---- 2. problem definition ---------------------------------------
    s = new_slide("Problem Definition", 2)
    add_text(s, 0.85, 2.15, 8.3, 4.5, [
        "Phishing is the most common way attackers get in: **one email** can lead to stolen "
        "passwords, ransomware or payment fraud.",
        "Organisations defend in **layers**: mail filter → user → application control → "
        "antivirus → network segmentation. **No layer is perfect.**",
        "Existing tools see only one piece:",
        ("**SpamAssassin** scores an email but does not show how the layers combine.", {"level": 1}),
        ("**GoPhish** runs awareness campaigns but does not model the other layers.", {"level": 1}),
        "**Goal:** a tool that (1) triages each email with a risk score, evidence and user advice, "
        "and (2) estimates the chance an attack passes **all** layers, before and after user training.",
    ], size=17, space=9)

    # ---- 3. architecture -------------------------------------------------
    s = new_slide("Architecture of the Proposed System", 3, title_size=28)
    y0 = 2.35
    box(s, 0.75, y0, 1.6, 1.15, "Email files", [".eml text", "attachments by", "name + type"])
    box(s, 2.75, y0, 1.6, 1.15, "Parser", ["headers, SPF/DKIM/", "DMARC, links,", "attachments"])
    box(s, 4.75, y0, 1.95, 1.15, "Analyzer", ["40+ rules → risk score,", "evidence, advice,", "attack vector, visibility"])
    box(s, 7.1, y0, 1.95, 1.15, "Simulator", ["10,000 runs / email", "× 5 defense layers"])
    for xa, xb in ((2.35, 2.75), (4.35, 4.75), (6.7, 7.1)):
        arrow(s, xa, y0 + 0.575, xb, y0 + 0.575)
    # config into simulator
    box(s, 7.1, 4.05, 1.95, 0.7, "Layer config (JSON)", ["untrained / trained"], fill=WHITE, size=10)
    arrow(s, 8.075, 4.05, 8.075, y0 + 1.15)
    # layer chain
    lx, ly, lw, gap = 0.75, 4.12, 1.12, 0.1
    for i, name in enumerate(["Email filter", "User", "App control", "Antivirus", "Segment."]):
        b = box(s, lx + i * (lw + gap), ly, lw, 0.55, name, fill=HEADER_BLUE, line=HEADER_BLUE,
                title_size=11, title_color=WHITE, shape=MSO_SHAPE.RECTANGLE)
        if i:
            arrow(s, lx + i * (lw + gap) - gap, ly + 0.275, lx + i * (lw + gap), ly + 0.275, color=HEADER_BLUE)
    add_text(s, 0.75, 4.7, 6.0, 0.35, [("Layers applied in order; each gets one random chance to stop the attack",
                                         {"bullet": False, "size": 11, "color": MUTED, "space": 0})])
    # outputs + external tools
    box(s, 0.75, 5.25, 2.6, 1.05, "Outputs", ["CLI report · HTML dashboard", "charts · quiz · JSON"], fill=WHITE)
    box(s, 3.6, 5.25, 2.6, 1.05, "SpamAssassin 4.0.2", ["same emails scored", "for comparison"], fill=WHITE)
    box(s, 6.45, 5.25, 2.6, 1.05, "GoPhish (localhost)", ["campaign → SMTP sink → analyzer;",
                                                             "click rates → user layer"], fill=WHITE)
    arrow(s, 5.725, y0 + 1.15, 5.725, 4.05, color=MUTED, dashed=True)

    # ---- 4. functionalities --------------------------------------------
    s = new_slide("Functionalities of the Proposed System", 4, title_size=28)
    add_text(s, 0.75, 2.1, 4.25, 4.6, [
        ("1. Email triage", {"heading": True, "size": 16, "space": 0}),
        "**Header:** sender vs Reply-To / Return-Path, display-name spoofing, Gmail \"CEO\"",
        "**Authentication:** SPF, DKIM, DMARC results",
        "**Links:** look-alike domains, link text vs real address, IP links, punycode",
        "**Attachments** (name + type): .exe, macros, ISO, HTML, double extensions",
        "**Content:** urgency, threats, credential or payment requests",
        "**Output:** risk score 0–100 (≥ 40 = phishing), evidence list, user advice",
    ], size=13.5, space=5)
    add_text(s, 5.1, 2.1, 4.15, 4.6, [
        ("2. Layer simulation", {"heading": True, "size": 16, "space": 0}),
        "Attack type decides which layers apply (e.g. antivirus cannot stop a gift-card scam)",
        "User model: P(click) = base rate × (1 + (0.5 − visibility) × 2 × sensitivity)",
        "10,000 Monte Carlo runs per email, checked against the exact probability",
        "Compare configurations: untrained vs trained users",
        ("3. Stretch goals & extras", {"heading": True, "size": 16, "space": 10}),
        "Domain similarity score · quiz mode · HTML dashboard · GoPhish calibration",
    ], size=13.5, space=5)

    # ---- 5. results: detection --------------------------------------
    s = new_slide("Results: Detection (20 test emails)", 5, title_size=28)
    table(s, 0.9, 2.15, 8.2, [
        ["Metric", "PhishSim", "SpamAssassin 4.0.2"],
        ["Emails classified correctly", "20 / 20", "12 / 20"],
        ["Phishing emails missed (of 12)", "0", "8"],
        ["Genuine emails flagged (of 8)", "0", "0"],
    ], [3.8, 2.0, 2.4], size=14)
    add_text(s, 0.85, 3.75, 8.3, 2.9, [
        "SpamAssassin misses phishing that looks clean to a spam filter:",
        ("Gmail \"CEO\" gift-card scam: SA 1.0 vs PhishSim 45", {"level": 1}),
        ("Look-alike of our own domain that passes DMARC: SA 0.1 vs PhishSim 55", {"level": 1}),
        ("Netflix IDN homoglyph link: SA 3.5 vs PhishSim 100", {"level": 1}),
        "Domain similarity score (stretch goal):",
        ("**paypa1-security.com** 0.88 · **veridian-labs.com** 0.92 · **xn--ntflix-3of.com** 0.97 (Cyrillic 'е')",
         {"level": 1}),
        ("Caveat: the 20 test emails were written alongside the rules.",
         {"bullet": False, "size": 12, "color": MUTED, "space": 8}),
    ], size=15, space=6)

    # ---- 6. results: simulation ---------------------------------------
    s = new_slide("Results: Where Attacks Stop", 6, title_size=28)
    pic = CHARTS / "where_attacks_stop.png"
    if pic.exists():
        p = picture(s, pic, 0.75, 2.05, w=8.5)
        p.crop_bottom = 0.12
        p.height = int(p.height * 0.88)
    add_text(s, 0.85, 4.65, 8.3, 2.1, [
        "Chance an attack passes **all** layers: **5.81 %** untrained → **0.91 %** trained "
        "(**6.4× fewer**; 58 → 9 per 1,000 phishing emails). Same technical controls in both.",
        "Gift-card BEC: **28 % → 4 %**. No link or file, so only the filter and the user can stop it.",
        "GoPhish lab (localhost): 2 of 8 clicked → calibrated pass-through 5.43 %.",
    ], size=14.5, space=6)

    # ---- 7. conclusion ---------------------------------------------------
    s = new_slide("Conclusion", 7)
    add_text(s, 0.85, 2.1, 8.3, 4.6, [
        ("Demonstrated:", {"heading": True, "size": 16, "space": 0}),
        "Explainable triage: 20/20 correct, with evidence and advice for every email",
        "Layer simulation shows **awareness and technology cover each other's gaps**",
        "Comparison with SpamAssassin and a working GoPhish loop, all on localhost",
        ("Tools (open source):", {"heading": True, "size": 16, "space": 10}),
        "Python 3 standard library · matplotlib · SpamAssassin (Apache 2.0) · GoPhish (MIT)",
        ("Future work:", {"heading": True, "size": 16, "space": 10}),
        "Larger labelled dataset to tune weights · domain-age lookups · correlated layer failures",
        ("Thank you", {"bullet": False, "bold": True, "size": 22, "align": "center", "space": 14}),
    ], size=15, space=5)

    prs.save(str(OUT))
    return OUT


if __name__ == "__main__":
    print(f"Wrote {build()}")
