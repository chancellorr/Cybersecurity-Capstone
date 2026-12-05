"""Render Kerbo-S audit reports as PDFs."""

import os

from pathlib import Path
from tempfile import NamedTemporaryFile

from .builder import build_report, findings_digest

from xml.sax.saxutils import escape

from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


class ReportError(Exception):
    """Raised when a report cannot be exported."""

def export_pdf(conn, audit_id, kind, path):
    """Write an audit PDF, record its digest, and return the report ID."""
    destination = Path(path)
    report = build_report(conn, audit_id, kind)
    digest = findings_digest(conn, audit_id)
    temporary_path = None

    try:
        with NamedTemporaryFile(
            dir=destination.parent, suffix=".pdf", delete=False
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            render_pdf(temporary_file, report, digest)

        os.chmod(temporary_path, 0o600)

        with conn:
            cursor = conn.execute(
                """
                INSERT INTO reports (audit_id, kind, path, digest, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    kind,
                    str(destination),
                    digest,
                    report["header"]["generated_at"],
                ),
            )
            os.replace(temporary_path, destination)

        return cursor.lastrowid
    except OSError as exc:
        raise ReportError(f"Cannot write the report to {destination}: {exc}") from exc
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

def render_pdf(destination, report, digest):
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(destination, bottomMargin=54)
    title = f"Kerbo-S {report['kind'].title()} Report"
    story = [Paragraph(title, styles["Title"])]

    for name, value in report["header"].items():
        label = name.replace("_", " ").title()
        text = "Unavailable" if value is None else str(value)
        story.append(Paragraph(f"{label}: {escape(text)}", styles["BodyText"]))

    if report["kind"] == "technical":
        _append_technical_findings(story, report["findings"], styles)
    else:
        _append_executive_summary(story, report, styles)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawString(doc.leftMargin, 30, f"Findings SHA-256: {digest}")
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)


def _append_technical_findings(story, findings, styles):
    for finding in findings:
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

def _append_executive_summary(story, report, styles):
    story.append(Paragraph("Findings by severity", styles["Heading2"]))
    for severity, count in report["severity_counts"].items():
        story.append(Paragraph(f"{escape(severity)}: {count}", styles["BodyText"]))

    story.append(Paragraph("Top risks", styles["Heading2"]))
    for finding in report["top_risks"]:
        text = (
            f"{finding['rule_id']} — {finding['object_id']} "
            f"({finding['severity']}, score {finding['score']})"
        )
        story.append(Paragraph(escape(text), styles["BodyText"]))

    story.append(Paragraph("Remediation priorities", styles["Heading2"]))
    for priority in report["priorities"]:
        ai_rank = priority["ai_rank"]
        ai_order = "Unavailable" if ai_rank is None else str(ai_rank)
        text = (
            f"{priority['rule_id']} (finding {priority['finding_id']}) — "
            f"Score rank {priority['score_rank']}, AI rank {ai_order}"
        )
        story.append(Paragraph(escape(text), styles["BodyText"]))

    story.append(Paragraph("Compliance summary", styles["Heading2"]))
    story.append(Paragraph(escape(report["compliance_summary"]), styles["BodyText"]))
