"""PDF report using ReportLab (generated locally)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from core.config import REPORT_DIR
from core.models import kind_label

SEV = {"Critical": "#7f1d1d", "High": "#c2410c", "Medium": "#b45309",
       "Low": "#1d4ed8", "Informational": "#475569"}


def write_pdf_report(data: dict, path: str | Path | None = None) -> Path:
    path = Path(path) if path else REPORT_DIR / (
        "report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".pdf")
    path.parent.mkdir(parents=True, exist_ok=True)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    mono = ParagraphStyle("m", parent=ss["Code"], fontSize=7, leading=9)
    P = lambda t, st=body: Paragraph(escape(str(t)), st)  # noqa: E731
    s = data["summary"]
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm,
                            rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=15 * mm,
                            title="Security Assessment Report")
    el = [Paragraph("Security Assessment Report", ss["Title"]),
          P(data["project"]["title"]), Spacer(1, 6)]
    info = [["Subject", data["project"]["subject"]],
            ["Assessment date", data["assessment_date"]],
            ["Assessor", data.get("assessor") or "-"],
            ["Overall rating*", s["overall_rating"]],
            ["Confirmed vulnerabilities", str(s["confirmed_count"])],
            ["Indicators needing review", str(s["indicator_count"]) + (
                f" (highest: {s['highest_indicator_severity']})"
                if s.get("highest_indicator_severity") else "")],
            ["Observations", str(s["observation_count"])],
            ["Simulated results", str(s["simulated_count"])],
            ["Total checks", str(s["total_checks"])]]
    t = Table([[P(a), P(b)] for a, b in info], colWidths=[55 * mm, 115 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey)]))
    el += [t, P("*Based on confirmed vulnerabilities from real and file-based "
                "results only; indicators, observations, simulated and "
                "inconclusive results are excluded."), Spacer(1, 8),
           Paragraph("Overall summary", ss["Heading2"]), P(s["summary_text"]),
           Spacer(1, 6), Paragraph("Modules tested", ss["Heading2"])]
    mt = [[P("Module"), P("Target"), P("Checks")]] + [
        [P(m["module"]), P(m["target"]), P(m["checks_performed"])]
        for m in data["modules_tested"]]
    t = Table(mt, colWidths=[70 * mm, 80 * mm, 20 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
    el += [t, Spacer(1, 8),
           Paragraph(f"Findings ({s['total_findings']})", ss["Heading2"])]
    for f in data["findings"]:
        col = SEV.get(f["severity"], "#475569")
        head = (f'<font color="{col}"><b>[{escape(f["severity"])}]</b></font>'
                f' <b>{escape(f["title"])}</b>')
        el.append(Paragraph(head, ss["Heading4"]))
        el.append(P(f"{f['module']}  |  {f['origin']}  |  "
                    + kind_label(f.get("kind"), f.get("is_vulnerability")),
                    ParagraphStyle("s", parent=body, textColor=colors.grey)))
        el.append(P(f["description"]))
        if f["evidence"]:
            text = f["evidence"]
            if len(text) > 600:
                text = text[:600] + " ... [shortened; see the HTML/JSON report]"
            # Preformatted does not wrap by itself: long lines left the page.
            el.append(Preformatted(text, mono, maxLineLength=110,
                                   splitChars=" ,;="))
        if f["recommendation"]:
            el.append(Paragraph("<b>Recommendation:</b> "
                                + escape(f["recommendation"]), body))
        el.append(Spacer(1, 5))
    el.append(Paragraph("Recommended fixes", ss["Heading2"]))
    for i, r in enumerate(data["recommendations"] or
                          ["No corrective actions required."], 1):
        el.append(P(f"{i}. {r}"))
    el += [Spacer(1, 8), Paragraph("Notes and limitations", ss["Heading2"]),
           P(data["disclaimer"])]
    doc.build(el)
    return path
