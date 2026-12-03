"""Pure logic behind the findings table (FR-UI-02), kept out of Qt so it can be unit-tested."""
from __future__ import annotations

import json

CATEGORY = {
    "KC-01": "Credentials", "KC-02": "Credentials", "KC-03": "Credentials",
    "KC-04": "Principals", "KC-05": "Principals", "KC-06": "Principals",
    "KC-07": "Configuration", "KC-08": "Configuration", "KC-09": "Configuration",
    "KC-10": "Authentication", "KC-11": "Authentication",
}
SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_FILTER = ("All",) + SEVERITIES
CATEGORY_FILTER = ("All", "Credentials", "Principals", "Configuration", "Authentication")
HEADERS = ["Severity", "Score", "Rule", "Category", "Object", "Observed", "Threshold", "Status"]


def matches(finding, severity="All", category="All") -> bool:
    return ((severity == "All" or finding.severity == severity)
            and (category == "All" or CATEGORY.get(finding.rule_id) == category))


def filter_findings(findings, severity="All", category="All"):
    """Keep the engine's order (highest score first) and apply both filters."""
    return [f for f in findings if matches(f, severity, category)]


def filter_pairs(pairs, severity="All", category="All"):
    """Same filter over (finding id, finding) pairs, so each table row keeps its database id."""
    return [(fid, f) for fid, f in pairs if matches(f, severity, category)]


def severity_counts(findings) -> dict:
    return {s: sum(f.severity == s for f in findings) for s in SEVERITIES}


def counts_text(findings) -> str:
    return " · ".join(f"{s} {n}" for s, n in severity_counts(findings).items())


def row_values(finding, status="New") -> list:
    """Status is the finding's review status (FR-UI-04); "New" when the audit is not saved."""
    return [finding.severity, finding.score, finding.rule_id, CATEGORY.get(finding.rule_id, ""),
            finding.object_id, finding.observed, finding.threshold, status]


# S3-09 ---------------------------------------------------------------------------------------
AI_LABEL = "AI-generated, advisory"
FACTORS = ("impact", "exploitability", "exposure", "compliance")


def status_label(status) -> str:
    return (status or "open").capitalize()


def integrity_text(integrity):
    """(text, is_warning) for the label next to the counts; no label for a plain JSON file."""
    if not integrity or integrity == "not hashed":
        return "", False
    return f"Integrity: {integrity}", integrity == "mismatch"


def ai_text(ai) -> str:
    """The AI part of the detail dialog, always labelled as advisory (FR-AI-05)."""
    if ai is None:
        return "No AI analysis for this finding."
    if ai.get("status") != "ok" or not ai.get("output_json"):
        return "AI analysis unavailable."
    try:
        data = json.loads(ai["output_json"])
    except json.JSONDecodeError:
        return "AI analysis unavailable."
    steps = "\n".join(f"  {n}. {step}" for n, step in enumerate(data.get("remediation", []), start=1))
    return (f"{AI_LABEL} ({ai.get('model', '')})\n\n"
            f"Explanation: {data.get('explanation', '')}\n\n"
            f"Risk context: {data.get('risk_context', '')}\n\n"
            f"Remediation:\n{steps}")


def _number(value):
    return "n/a" if value is None else f"{value:g}"


def detail_lines(detail) -> list:
    """(label, value) rows for the detail dialog (TC-UI-03, FR-UI-03)."""
    f = detail["finding"]
    factors = ", ".join(f"{name} {_number(f.get(name))}" for name in FACTORS)
    artifact = detail.get("artifact")
    evidence = artifact["command_or_path"] if artifact else "none recorded"
    sha = artifact["sha256"] if artifact else ""
    return [
        ("Rule", f"{f['rule_id']} ({CATEGORY.get(f['rule_id'], '')})"),
        ("Object", f"{f['object_type']}: {f['object_id']}"),
        ("Observed", str(f["observed"])),
        ("Threshold", str(f["threshold"])),
        ("Score", f"{_number(f['score'])} ({factors})"),
        ("Severity", f["severity"]),
        ("Evidence file", evidence),
        ("SHA-256", sha),
    ]
