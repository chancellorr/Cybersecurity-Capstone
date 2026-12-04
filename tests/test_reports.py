from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from kerbo_s.ai.gateway import analyze_audit
from kerbo_s.ai.provider import MockProvider
from kerbo_s.config import Config
from kerbo_s.engine import run_audit
from kerbo_s.reports.builder import build_report
from kerbo_s.rules.kc01 import KC01PasswordAge
from kerbo_s.snapshot.io import load_snapshot
from kerbo_s.store.repository import list_findings, open_db, save_audit


def test_tc_rpt_01_technical_has_findings_scores_evidence_ai():
    snapshot_path = Path("tests/fixtures/sample_snapshot.json")
    snapshot = load_snapshot(snapshot_path)
    config = Config.load("config/rules.yaml")
    (finding,) = run_audit(snapshot, config, rules=[KC01PasswordAge()])
    low = replace(finding, score=25, severity="Low")
    high = replace(finding, object_id="bob@LAB.LOCAL", score=75, severity="High")

    with closing(open_db(":memory:")) as conn:
        audit_id = save_audit(
            conn, [low, high], [snapshot_path], [], mode="snapshot"
        )
        saved = list_findings(conn, audit_id)
        analyze_audit(
            conn, audit_id, saved, MockProvider(),
            {"provider": "mock", "model": "mock"},
        )
        report = build_report(conn, audit_id, "technical")

    assert report["header"]["audit_id"] == audit_id
    assert [row["score"] for row in report["findings"]] == [75, 25]

    saved_by_id = {row["id"]: row for row in saved}
    evidence_hash = sha256(snapshot_path.read_bytes()).hexdigest()
    for row in report["findings"]:
        expected = saved_by_id[row["id"]]
        for field in (
            "rule_id", "object_id", "observed", "threshold",
            "impact", "exploitability", "exposure", "compliance", "severity",
        ):
            assert row[field] == expected[field]
        assert Path(row["evidence_file"]) == snapshot_path
        assert row["evidence_sha256"] == evidence_hash
        assert row["ai_advisory"] == {
            "label": "AI-generated, advisory",
            "explanation": "An audit rule flagged a policy deviation.",
            "remediation": [
                "Compare the observed value with the expected threshold.",
                "Review the finding with the Kerberos administrator.",
            ],
        }

def test_tc_rpt_02_executive_counts_top_risks_summary():
    snapshot_path = Path("tests/fixtures/sample_snapshot.json")
    snapshot = load_snapshot(snapshot_path)
    config = Config.load("config/rules.yaml")
    (finding,) = run_audit(snapshot, config, rules=[KC01PasswordAge()])

    findings = [
        replace(finding, object_id=f"user-{score}@LAB.LOCAL", score=score, severity=severity)
        for score, severity in [
            (20, "Low"),
            (90, "Critical"),
            (40, "Medium"),
            (70, "High"),
            (30, "Low"),
            (80, "High"),
        ]
    ]

    with closing(open_db(":memory:")) as conn:
        audit_id = save_audit(conn, findings, [snapshot_path], [], mode="snapshot")
        report = build_report(conn, audit_id, "executive")

    assert report["severity_counts"] == {
        "Critical": 1, "High": 2, "Medium": 1, "Low": 2,
    }
    assert [row["score"] for row in report["top_risks"]] == [90, 80, 70, 40, 30]
    assert [row["score_rank"] for row in report["priorities"]] == [1, 2, 3, 4, 5, 6]
    assert all(row["ai_rank"] is None for row in report["priorities"])
    assert report["compliance_summary"] == "AI analysis unavailable"

def test_tc_rpt_03_pdf_written_and_unwritable_folder_errors(tmp_path):
    import pytest

    from kerbo_s.reports.pdf import ReportError, export_pdf

    snapshot_path = Path("tests/fixtures/sample_snapshot.json")
    snapshot = load_snapshot(snapshot_path)
    config = Config.load("config/rules.yaml")
    findings = run_audit(snapshot, config, rules=[KC01PasswordAge()])

    with closing(open_db(":memory:")) as conn:
        audit_id = save_audit(conn, findings, [snapshot_path], [], mode="snapshot")

        pdf_path = tmp_path / "technical.pdf"
        export_pdf(conn, audit_id, "technical", pdf_path)
        assert pdf_path.read_bytes().startswith(b"%PDF")

        blocked_parent = tmp_path / "blocked"
        blocked_parent.write_text("existing file", encoding="utf-8")
        before = set(tmp_path.iterdir())

        with pytest.raises(ReportError, match="Cannot write the report to"):
            export_pdf(conn, audit_id, "technical", blocked_parent / "report.pdf")

        assert set(tmp_path.iterdir()) == before
        assert blocked_parent.read_text(encoding="utf-8") == "existing file"
        assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1

def test_tc_rpt_04_edited_copy_fails_verify_original_passes(tmp_path):
    from shutil import copy2

    from kerbo_s.reports.builder import verify_report
    from kerbo_s.reports.pdf import export_pdf

    snapshot_path = Path("tests/fixtures/sample_snapshot.json")
    snapshot = load_snapshot(snapshot_path)
    config = Config.load("config/rules.yaml")
    findings = run_audit(snapshot, config, rules=[KC01PasswordAge()])

    original_path = tmp_path / "original.db"
    edited_path = tmp_path / "edited.db"

    with closing(open_db(str(original_path))) as conn:
        audit_id = save_audit(conn, findings, [snapshot_path], [], mode="snapshot")
        (finding,) = list_findings(conn, audit_id)
        report_id = export_pdf(conn, audit_id, "technical", tmp_path / "technical.pdf")

    copy2(original_path, edited_path)

    with closing(open_db(str(edited_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER findings_no_update")
            conn.execute(
                "UPDATE findings SET score = ? WHERE id = ?",
                (finding["score"] + 1, finding["id"]),
            )
        assert verify_report(conn, report_id) is False

    with closing(open_db(str(original_path))) as conn:
        assert verify_report(conn, report_id) is True
