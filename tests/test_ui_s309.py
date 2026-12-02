"""S3-09: the window's logic, tested without Qt or a display.

TC-UI-01 shared service saves every audit · TC-UI-03 detail and review · TC-UI-04 live audit
errors · hash warnings · Export PDF (TC-RPT-03 cancel case).
"""
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from kerbo_s import service
from kerbo_s.collectors.live import CollectionError, Collector
from kerbo_s.parsers.kadmin import load_fixture_dir
from kerbo_s.snapshot.io import SnapshotError, export_snapshot
from kerbo_s.store.repository import (
    finding_detail, get_review, list_findings, open_db, review_statuses, save_review,
)
from kerbo_s.ui.findings_view import (
    AI_LABEL, ai_text, detail_lines, filter_pairs, integrity_text, row_values, status_label,
)

PLANTED = Path("tests/fixtures/real/planted")
SAMPLE = "tests/fixtures/sample_snapshot.json"
NOW = datetime.fromisoformat((PLANTED / "collected_at.txt").read_text().strip())


def audits(db):
    conn = open_db(db)
    try:
        return conn.execute("SELECT * FROM audits").fetchall()
    finally:
        conn.close()


# TC-UI-01: one load, run and save path for the window and the CLI ---------------------------
def test_tc_ui_01_run_and_save_saves_every_audit(tmp_path):
    db = tmp_path / "k.db"
    result = service.run_and_save(PLANTED, db_path=db)
    audit_id, findings, errors = result[:3]
    assert findings and errors == []
    conn = open_db(db)
    rows = list_findings(conn, audit_id)
    conn.close()
    assert result.finding_ids == [row["id"] for row in rows]
    assert [(r["rule_id"], r["object_id"]) for r in rows] == [(f.rule_id, f.object_id) for f in findings]
    assert len(audits(db)) == 1 and audits(db)[0]["mode"] == "folder"


def test_tc_ui_01_json_snapshot_and_cli_use_same_path(tmp_path):
    from kerbo_s.cli import main
    db = tmp_path / "k.db"
    result = service.run_and_save(SAMPLE, db_path=db)
    assert main(["audit", "--snapshot", SAMPLE, "--db", str(db)]) == 0
    saved = audits(db)
    assert [a["mode"] for a in saved] == ["snapshot", "snapshot"]
    conn = open_db(db)
    first, second = (list_findings(conn, a["id"]) for a in saved)
    conn.close()
    strip = lambda rows: [(r["rule_id"], r["object_id"], r["score"]) for r in rows]
    assert strip(first) == strip(second) == [(f.rule_id, f.object_id, f.score) for f in result.findings]


def test_tc_ui_01_bad_snapshot_saves_nothing(tmp_path):
    db = tmp_path / "k.db"
    with pytest.raises(SnapshotError):
        service.run_and_save(tmp_path / "missing.json", db_path=db)
    assert not db.exists() or audits(db) == []


def test_tc_ui_01_unwritable_database_is_a_save_error(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(service.SaveError, match="Could not save the audit"):
        service.run_and_save(SAMPLE, db_path=blocker / "k.db")


# TC-UI-03: finding detail and review --------------------------------------------------------
@pytest.fixture
def saved(tmp_path):
    db = tmp_path / "k.db"
    return db, service.run_and_save(PLANTED, db_path=db)


def test_tc_ui_03_review_status_and_note_are_saved(saved):
    db, result = saved
    fid = result.finding_ids[0]
    conn = open_db(db)
    before = dict(conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone())
    assert get_review(conn, fid)["status"] == "open"

    save_review(conn, fid, "reviewed", "Owner confirmed; rotating Friday.")
    save_review(conn, fid, "validated", "Rotated and checked.")
    review = get_review(conn, fid)
    assert (review["status"], review["note"]) == ("validated", "Rotated and checked.")
    assert review["reviewed_at"]
    assert review_statuses(conn, result.audit_id) == {fid: "validated"}
    assert dict(conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()) == before
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE findings SET score = 0 WHERE id = ?", (fid,))
    conn.close()


def test_tc_ui_03_bad_status_or_finding_is_refused(saved):
    db, result = saved
    conn = open_db(db)
    with pytest.raises(ValueError, match="open, reviewed, validated"):
        save_review(conn, result.finding_ids[0], "closed", "")
    with pytest.raises(ValueError, match="No finding"):
        save_review(conn, 99999, "open", "")
    conn.close()


def test_tc_ui_03_detail_shows_score_factors_evidence_and_hash(saved):
    db, result = saved
    conn = open_db(db)
    detail = finding_detail(conn, result.finding_ids[0])
    conn.close()
    lines = dict(detail_lines(detail))
    f = detail["finding"]
    assert lines["Rule"].startswith(f["rule_id"])
    assert "impact" in lines["Score"] and "compliance" in lines["Score"]
    assert lines["Severity"] == f["severity"]
    assert detail["artifact"] and lines["SHA-256"] == detail["artifact"]["sha256"]
    assert len(lines["SHA-256"]) == 64
    assert detail["ai"] is None and ai_text(None) == "No AI analysis for this finding."


def test_tc_ui_03_ai_output_is_labelled_advisory(saved):
    db, result = saved
    fid = result.finding_ids[0]
    reply = {"explanation": "Old password.", "risk_context": "Exposed longer.", "remediation": ["kpasswd", "verify"]}
    conn = open_db(db)
    with conn:
        conn.execute(
            "INSERT INTO ai_outputs (audit_id, finding_id, kind, provider, model, prompt_version, created_at,"
            " status, output_json) VALUES (?, ?, 'finding', 'mock', 'gpt-5.4-mini', '1', 'now', 'ok', ?)",
            (result.audit_id, fid, json.dumps(reply)))
    detail = finding_detail(conn, fid)
    conn.close()
    text = ai_text(detail["ai"])
    assert text.startswith(AI_LABEL)
    assert "Old password." in text and "1. kpasswd" in text and "2. verify" in text
    assert ai_text({"status": "unavailable", "output_json": None}) == "AI analysis unavailable."


def test_table_rows_keep_their_ids_and_show_review_status(saved):
    _, result = saved
    pairs = list(zip(result.finding_ids, result.findings))
    high = filter_pairs(pairs, severity="High")
    assert high and all(f.severity == "High" for _, f in high)
    assert all(fid in result.finding_ids for fid, _ in high)
    assert row_values(result.findings[0], status_label("reviewed"))[-1] == "Reviewed"
    assert status_label(None) == "Open"


# TC-UI-04: live audit errors ----------------------------------------------------------------
class FakeKDC:
    """Same answers as tests/test_collectors/test_live.py, from the planted fixture."""

    def __init__(self, fail_listprincs=False):
        self.fail_listprincs = fail_listprincs

    def __call__(self, argv, **kwargs):
        import subprocess
        if argv[0] == "journalctl":
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        query = argv[2]
        if self.fail_listprincs and query == "listprincs":
            return subprocess.CompletedProcess(argv, 1, b"", b"kadmin.local: Cannot contact any KDC")
        if query in ("listprincs", "getpols"):
            text = (PLANTED / f"{query}.txt").read_text()
        else:
            kind, name = query.split(" ")
            prefix = "getprinc_" if kind == "getprinc" else "getpol_"
            text = (PLANTED / f"{prefix}{name.replace('/', '_')}.txt").read_text()
        return subprocess.CompletedProcess(argv, 0, text.encode(), b"")


def factory(runner):
    return lambda folder: Collector(folder, runner=runner, now=NOW,
                                    config_files={str(PLANTED / "kdc.conf"): "kdc.conf"}, optional_files={})


def test_tc_ui_04_unreachable_kdc_is_a_message_and_saves_nothing(tmp_path):
    db, out = tmp_path / "k.db", tmp_path / "snapshots"
    with pytest.raises(CollectionError, match="Cannot reach the KDC"):
        service.run_live_and_save(db_path=db, out_root=out, collector_factory=factory(FakeKDC(fail_listprincs=True)))
    assert not db.exists() or audits(db) == []
    assert not out.exists() or list(out.iterdir()) == []


def test_tc_ui_04_live_audit_is_collected_hashed_and_saved(tmp_path):
    db, out = tmp_path / "k.db", tmp_path / "snapshots"
    result = service.run_live_and_save(db_path=db, out_root=out, collector_factory=factory(FakeKDC()), now=NOW)
    assert result.integrity == "verified" and result.findings
    (audit,) = audits(db)
    assert (audit["mode"], audit["integrity"]) == ("live", "verified")
    assert (out / f"live-{NOW:%Y%m%dT%H%M%SZ}" / "hashes.json").is_file()


# Hash warnings ------------------------------------------------------------------------------
def test_changed_snapshot_is_flagged_for_the_warning_box(tmp_path):
    folder = export_snapshot(load_fixture_dir(PLANTED), PLANTED, tmp_path / "snap")
    target = next(folder.glob("getprinc_*.txt"))
    target.write_text(target.read_text() + "\n# edited\n")
    result = service.run_and_save(folder, db_path=tmp_path / "k.db")
    problems = service.hash_problems(result.errors)
    assert result.integrity == "mismatch"
    assert (target.name, "hash mismatch: file changed after capture") in problems
    assert integrity_text(result.integrity) == ("Integrity: mismatch", True)
    assert integrity_text("verified") == ("Integrity: verified", False)
    assert integrity_text("not hashed") == ("", False)


# Export PDF ---------------------------------------------------------------------------------
def test_tc_rpt_03_cancel_writes_nothing(saved, tmp_path):
    db, result = saved
    calls = []
    assert service.export_report(result.audit_id, "technical", "", db_path=db,
                                 exporter=lambda *a: calls.append(a)) is None
    assert calls == [] and list(tmp_path.glob("*.pdf")) == []


def test_export_calls_the_report_writer_and_adds_pdf(saved, tmp_path):
    db, result = saved

    def fake_export(conn, audit_id, kind, path):
        assert list_findings(conn, audit_id)
        Path(path).write_bytes(b"%PDF-1.4 " + kind.encode())

    written = service.export_report(result.audit_id, "executive", tmp_path / "report", db_path=db,
                                    exporter=fake_export)
    assert written.endswith("report.pdf")
    assert Path(written).read_bytes().startswith(b"%PDF")


def test_export_errors_are_clear_messages(saved, tmp_path):
    db, result = saved

    def unwritable(conn, audit_id, kind, path):
        raise PermissionError(13, "Permission denied", path)

    with pytest.raises(service.ExportError, match="Cannot write the report to"):
        service.export_report(result.audit_id, "technical", tmp_path / "r.pdf", db_path=db, exporter=unwritable)
    with pytest.raises(service.ExportError, match="Unknown report kind"):
        service.export_report(result.audit_id, "summary", tmp_path / "r.pdf", db_path=db, exporter=unwritable)
