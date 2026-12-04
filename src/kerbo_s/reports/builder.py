"""Build report data from saved audits."""

import sqlite3

def build_report(conn, audit_id, kind):
    if kind != "technical":
        raise ValueError(f"Unsupported report kind: {kind}")

    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    cursor.execute(
        """
         SELECT f.id, f.rule_id, f.object_type, f.object_id,
               f.observed, f.threshold, f.impact, f.exploitability,
               f.exposure, f.compliance, f.score, f.severity,
               a.command_or_path AS evidence_file,
               a.sha256 AS evidence_sha256
        FROM findings AS f
        LEFT JOIN artifacts AS a ON a.id = f.artifact_id
        WHERE f.audit_id = ?
        ORDER BY f.score DESC, f.id ASC
        """,
        (audit_id,),
    )
    return {
        "audit_id": audit_id,
        "kind": kind,
        "findings": [dict(row) for row in cursor.fetchall()],
    }
