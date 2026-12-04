"""Build report data from saved audits."""
import json
import sqlite3

from datetime import datetime, timezone

from kerbo_s import RULESET_VERSION, __version__
from collections import Counter
from hashlib import sha256

def findings_digest(conn, audit_id):
    """Return the SHA-256 digest of an audit's saved finding rows."""
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    cursor.execute(
        """
        SELECT id, rule_id, object_type, object_id,
               observed, threshold, score, severity
        FROM findings
        WHERE audit_id = ?
        ORDER BY id
        """,
        (audit_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    canonical_json = json.dumps(rows, sort_keys=True, separators=(",", ":"))
    return sha256(canonical_json.encode("utf-8")).hexdigest()

def verify_report(conn, report_id):
    """Return whether the saved report digest matches the current findings."""
    row = conn.execute(
        "SELECT audit_id, digest FROM reports WHERE id = ?",
        (report_id,),
    ).fetchone()

    if row is None:
        raise ValueError(f"Report {report_id} does not exist")

    audit_id, stored_digest = row
    return findings_digest(conn, audit_id) == stored_digest

def build_report(conn, audit_id, kind):
    if kind not in ("technical", "executive"):
        raise ValueError(f"Unsupported report kind: {kind}")

    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row

    cursor.execute(
        """
        SELECT a.integrity,
               (
                   SELECT MAX(art.collected_at)
                   FROM artifacts AS art
                   WHERE art.audit_id = a.id
               ) AS collected_at
        FROM audits AS a
        WHERE a.id = ?
        """,
        (audit_id,),
    )

    audit = cursor.fetchone()
    if audit is None:
        raise ValueError(f"Audit {audit_id} does not exist")
    
    cursor.execute(
        """
         SELECT f.id, f.rule_id, f.object_type, f.object_id,
               f.observed, f.threshold, f.impact, f.exploitability,
               f.exposure, f.compliance, f.score, f.severity,
               a.command_or_path AS evidence_file,
               a.sha256 AS evidence_sha256,
               ai.label AS ai_label,
               ai.output_json AS ai_output_json
        FROM findings AS f
        LEFT JOIN artifacts AS a ON a.id = f.artifact_id
        LEFT JOIN ai_outputs AS ai
          ON ai.id = (
                SELECT id
                FROM ai_outputs
                WHERE audit_id = f.audit_id
                  AND finding_id = f.id
                  AND kind = 'finding'
                ORDER BY id DESC
                LIMIT 1
            )
            AND ai.status = 'ok'
        WHERE f.audit_id = ?
        ORDER BY f.score DESC, f.id ASC
        """,
        (audit_id,),
    )

    findings = []
    for row in cursor.fetchall():
        finding = dict(row)
        label = finding.pop("ai_label")
        output_json = finding.pop("ai_output_json")

        finding["ai_advisory"] = None
        if output_json is not None:
            output = json.loads(output_json)
            finding["ai_advisory"] = {
                "label": label,
                "explanation": output["explanation"],
                "remediation": output["remediation"],
            }

        findings.append(finding)

    report = {
        "audit_id": audit_id,
        "kind": kind,
        "header": {
            "audit_id": audit_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "collected_at": audit["collected_at"],
            "tool_version": __version__,
            "ruleset_version": RULESET_VERSION,
            "integrity": audit["integrity"],
        },
    }

    if kind == "technical":
        report["findings"] = findings
    else:
        report["severity_counts"] = dict(
            Counter(finding["severity"] for finding in findings)
        )
        report["top_risks"] = findings[:5]
        groups = _load_audit_ai_output(conn, audit_id, "groups")
        remediation_order = groups.get("remediation_order")
        if not isinstance(remediation_order, list):
            remediation_order = []
        
        ai_ranks = {
            finding_id: rank
            for rank, finding_id in enumerate(remediation_order, start=1)
            if type(finding_id) is int
        }
        report["priorities"] = [
            {
                "finding_id": finding["id"],
                "rule_id": finding["rule_id"],
                "score_rank": rank,
                "ai_rank": ai_ranks.get(finding["id"]),
            }
            for rank, finding in enumerate(findings, start=1)
        ]
        narrative = _load_audit_ai_output(conn, audit_id, "narrative")
        summary = narrative.get("compliance_summary")
        report["compliance_summary"] = (
            summary.strip()
            if isinstance(summary, str) and summary.strip()
            else "AI analysis unavailable"
        )

    return report

def _load_audit_ai_output(conn, audit_id, kind):
    """Read the latest successful audit-level AI output for a report."""
    row = conn.execute(
        """
        SELECT output_json
        FROM ai_outputs
        WHERE audit_id = ?
          AND kind = ?
          AND finding_id IS NULL
          AND status = 'ok'
        ORDER BY id DESC
        LIMIT 1
        """,
        (audit_id, kind),
    ).fetchone()

    if row is None or row[0] is None:
        return {}

    try:
        output = json.loads(row[0])
    except json.JSONDecodeError:
        return {}

    return output if isinstance(output, dict) else {}