"""Render Kerbo-S audit reports as PDFs."""

from xml.sax.saxutils import escape

from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def render_technical_pdf(destination, report, digest):
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(destination, bottomMargin=54)
    story = [Paragraph("Kerbo-S Technical Report", styles["Title"])]

    for name, value in report["header"].items():
        label = name.replace("_", " ").title()
        text = "Unavailable" if value is None else str(value)
        story.append(Paragraph(f"{label}: {escape(text)}", styles["BodyText"]))

    for finding in report["findings"]:
        story.append(Spacer(1, 12))
        title = f"{finding['rule_id']} — {finding['object_id']}"
        story.append(Paragraph(escape(title), styles["Heading2"]))

        for field in (
            "observed", "threshold", "impact", "exploitability", "exposure",
            "compliance", "score", "severity", "evidence_file", "evidence_sha256",
        ):
            label = field.replace("_", " ").capitalize()
            value = finding[field]
            text = "Unavailable" if value is None else str(value)
            story.append(Paragraph(f"{label}: {escape(text)}", styles["BodyText"]))

        advisory = finding["ai_advisory"]
        if advisory is not None:
            story.append(Paragraph(escape(advisory["label"]), styles["Heading3"]))
            story.append(Paragraph(escape(advisory["explanation"]), styles["BodyText"]))
            for number, step in enumerate(advisory["remediation"], start=1):
                story.append(Paragraph(f"{number}. {escape(step)}", styles["BodyText"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawString(doc.leftMargin, 30, f"Findings SHA-256: {digest}")
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)
