"""PDF report builder for MakeItSecure (v6).

Replaces the old Markdown download: the results page's "Download report"
button now serves a professionally laid-out PDF with exactly the same
facts as the old .md version — URL, score/grade, scan time, explanations
note, passive-checks-only disclaimer, and findings grouped by severity.

Uses reportlab (platypus) only: pure Python, no system dependencies, so
it works on the Render free tier. Built-in Helvetica fonts only.
"""

from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Purple theme, matching the site (#2A1E4D family).
PURPLE_DARK = colors.HexColor("#2A1E4D")
PURPLE = colors.HexColor("#5A3B8C")
PURPLE_LIGHT = colors.HexColor("#8B7CC7")
INK = colors.HexColor("#1A1D21")
MUTED = colors.HexColor("#5B5670")
LINE = colors.HexColor("#D9D4EC")
ROW_ALT = colors.HexColor("#F4F2FA")
GREEN = colors.HexColor("#0F766E")
AMBER = colors.HexColor("#B45309")
RED = colors.HexColor("#B91C1C")
ORANGE = colors.HexColor("#C2410C")
INDIGO = colors.HexColor("#4F46E5")
GREY = colors.HexColor("#64748B")

SEVERITY_COLORS = {
    "Critical": RED,
    "High": ORANGE,
    "Medium": AMBER,
    "Low": INDIGO,
    "Info": GREY,
}

# Characters the built-in Helvetica (WinAnsi) fonts cannot render.
# Map the common ones to plain-ASCII equivalents; anything else outside
# WinAnsi is dropped rather than rendered as a black box.
_CHAR_MAP = {
    "\u2192": "->",  # right arrow
    "\u2713": "OK",  # check mark
    "\u2022": "-",  # bullet
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2026": "...",
}


def _clean(text):
    """Make text safe for the built-in fonts (WinAnsi only)."""
    if not text:
        return ""
    text = "".join(_CHAR_MAP.get(ch, ch) for ch in str(text))
    return text.encode("cp1252", "ignore").decode("cp1252")


def _esc(text):
    """Escape XML markup for reportlab Paragraphs."""
    return (
        _clean(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _styles():
    s = {}
    s["title"] = ParagraphStyle(
        "title", fontName="Helvetica-Bold", fontSize=20, leading=25,
        textColor=PURPLE_DARK, alignment=TA_LEFT, spaceAfter=2,
    )
    s["subtitle"] = ParagraphStyle(
        "subtitle", fontName="Helvetica", fontSize=10, leading=14,
        textColor=MUTED, spaceAfter=0,
    )
    s["h2"] = ParagraphStyle(
        "h2", fontName="Helvetica-Bold", fontSize=13, leading=17,
        textColor=PURPLE_DARK, spaceBefore=14, spaceAfter=6,
    )
    s["body"] = ParagraphStyle(
        "body", fontName="Helvetica", fontSize=10, leading=14.5,
        textColor=INK, spaceAfter=6,
    )
    s["body_wrap"] = ParagraphStyle(
        "body_wrap", parent=s["body"], wordWrap="CJK",
    )
    s["mono"] = ParagraphStyle(
        "mono", fontName="Courier", fontSize=9, leading=13,
        textColor=INK, wordWrap="CJK", spaceAfter=6,
    )
    s["label"] = ParagraphStyle(
        "label", fontName="Helvetica-Bold", fontSize=8.5, leading=11,
        textColor=MUTED, spaceBefore=6, spaceAfter=2,
    )
    s["finding_title"] = ParagraphStyle(
        "finding_title", fontName="Helvetica-Bold", fontSize=11, leading=15,
        textColor=INK, spaceBefore=4, spaceAfter=4,
    )
    s["cell"] = ParagraphStyle(
        "cell", fontName="Helvetica", fontSize=10, leading=14,
        textColor=INK, wordWrap="CJK",
    )
    s["cell_bold"] = ParagraphStyle(
        "cell_bold", parent=s["cell"], fontName="Helvetica-Bold",
    )
    s["cell_muted"] = ParagraphStyle(
        "cell_muted", parent=s["cell"], textColor=MUTED,
    )
    s["disclaimer"] = ParagraphStyle(
        "disclaimer", fontName="Helvetica-Oblique", fontSize=9, leading=13,
        textColor=MUTED, spaceAfter=6,
    )
    return s


def _header_footer(canvas, doc):
    """Header + footer on every page, with page numbers."""
    canvas.saveState()
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.75)
    canvas.line(doc.leftMargin, A4[1] - 36, A4[0] - doc.rightMargin, A4[1] - 36)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.setFillColor(PURPLE_DARK)
    canvas.drawString(doc.leftMargin, A4[1] - 30, "MakeItSecure")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(MUTED)
    canvas.drawRightString(
        A4[0] - doc.rightMargin, A4[1] - 30, "Security Audit Report"
    )
    canvas.setFont("Helvetica", 8.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        doc.leftMargin, 30, "Passive checks only — scan only sites you own or have permission to test."
    )
    canvas.drawRightString(
        A4[0] - doc.rightMargin, 30, f"Page {doc.page}"
    )
    canvas.restoreState()


def _grade_color(grade):
    return {
        "A": colors.HexColor("#34D399"),
        "B": colors.HexColor("#2DD4BF"),
        "C": colors.HexColor("#FBBF24"),
        "D": colors.HexColor("#FB923C"),
        "F": colors.HexColor("#F87171"),
    }.get(grade, GREY)


def build_report_pdf(scan):
    """Build the PDF report for a Scan; returns the PDF as bytes.

    Same facts as the old Markdown report: URL (+ final URL if it
    differs), score/grade, scan time, explanations note, disclaimer,
    and findings grouped by severity.
    """
    from .views import SEVERITY_ORDER  # local import: avoids a cycle

    st = _styles()
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=22 * mm,
        bottomMargin=18 * mm,
        title=f"MakeItSecure — Security Audit Report — {scan.url}",
        author="MakeItSecure",
    )
    story = []

    # --- Title block ---
    story.append(Paragraph("MakeItSecure", st["title"]))
    story.append(Paragraph("Security Audit Report", st["subtitle"]))
    story.append(Spacer(1, 4 * mm))
    story.append(
        HRFlowable(width="100%", thickness=1.5, color=PURPLE, spaceAfter=5 * mm)
    )

    # --- Score block ---
    grade = scan.grade
    score_para = Paragraph(
        f'<font size="22"><b>{scan.score}/100</b></font>'
        f'&nbsp;&nbsp;<font size="14" color="{_grade_color(grade).hexval()}">'
        f"<b>Grade { _esc(grade) }</b></font>",
        st["body"],
    )
    verdict = {
        "A": "Excellent — no significant issues found.",
        "B": "Good — a few things worth fixing.",
        "C": "Fair — several issues need attention.",
        "D": "Weak — important protections are missing.",
        "F": "At risk — fix the highest-severity issues first.",
    }.get(grade, "See the findings below.")
    score_table = Table(
        [[score_para, Paragraph(f"<i>{_esc(verdict)}</i>", st["cell_muted"])]],
        colWidths=[62 * mm, 100 * mm],
    )
    score_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), ROW_ALT),
                ("BOX", (0, 0), (-1, -1), 0.75, LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(score_table)
    story.append(Spacer(1, 5 * mm))

    # --- Facts table ---
    rows = [
        [Paragraph("<b>URL</b>", st["cell_bold"]),
         Paragraph(_esc(scan.url), st["cell"])],
    ]
    if scan.final_url and scan.final_url != scan.url:
        rows.append(
            [Paragraph("<b>Final URL</b>", st["cell_bold"]),
             Paragraph(_esc(scan.final_url), st["cell"])]
        )
    scanned = scan.created_at.strftime("%d %b %Y, %H:%M %Z") if scan.created_at else "—"
    rows.append(
        [Paragraph("<b>Scanned</b>", st["cell_bold"]),
         Paragraph(_esc(scanned), st["cell"])]
    )
    rows.append(
        [Paragraph("<b>Explanations</b>", st["cell_bold"]),
         Paragraph(
             "AI explanations" if scan.ai_explanations else "Built-in guidance",
             st["cell"],
         )]
    )
    counts = {}
    for sev in SEVERITY_ORDER:
        counts[sev] = scan.findings.filter(severity=sev).count()
    counts_text = " &nbsp;·&nbsp; ".join(
        f"{sev}: {counts[sev]}" for sev in SEVERITY_ORDER
    )
    rows.append(
        [Paragraph("<b>Findings</b>", st["cell_bold"]),
         Paragraph(counts_text, st["cell"])]
    )
    facts = Table(rows, colWidths=[32 * mm, 130 * mm])
    facts.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(facts)
    story.append(Spacer(1, 3 * mm))
    story.append(
        Paragraph(
            "Passive checks only. MakeItSecure only reads public responses and "
            "public DNS records. It never probes, logs in, or attacks a site. "
            "Scan only sites you own or have permission to test.",
            st["disclaimer"],
        )
    )

    # --- Findings, grouped by severity ---
    for sev in SEVERITY_ORDER:
        findings = list(scan.findings.filter(severity=sev))
        if not findings:
            continue
        color = SEVERITY_COLORS[sev]
        story.append(
            Paragraph(
                f'<font color="{color.hexval()}">{_esc(sev)} '
                f"({len(findings)})</font>",
                st["h2"],
            )
        )
        for f in findings:
            story.append(
                Paragraph(
                    f'<font color="{color.hexval()}">'
                    f"[{_esc(sev)}]</font> &nbsp;{_esc(f.title)}",
                    st["finding_title"],
                )
            )
            story.append(Paragraph("EVIDENCE", st["label"]))
            story.append(Paragraph(_esc(f.evidence), st["mono"]))
            if f.explanation:
                story.append(Paragraph("WHAT THIS MEANS", st["label"]))
                story.append(Paragraph(_esc(f.explanation), st["body_wrap"]))
            story.append(Paragraph("HOW TO FIX", st["label"]))
            story.append(Paragraph(_esc(f.fix), st["body_wrap"]))
            story.append(Spacer(1, 2 * mm))
            story.append(
                HRFlowable(
                    width="100%", thickness=0.5, color=LINE, spaceAfter=3 * mm
                )
            )

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return buf.getvalue()
