"""Shared audit service (S3-09): the one "load, run, save" path used by both the CLI and the window.

No Qt here, so everything in this module is tested without a display.

    run_and_save(source, mode, db_path) -> AuditResult(audit_id, findings, errors, integrity, finding_ids)

source is a JSON snapshot file, a snapshot folder (hashes checked) or a fixture folder.
AuditResult unpacks like a tuple; the first three fields are (audit_id, findings, errors).
"""
from __future__ import annotations

import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple, Optional

from kerbo_s.config import Config
from kerbo_s.engine import run_audit
from kerbo_s.snapshot.hashing import HASHES_FILE
from kerbo_s.snapshot.io import load_snapshot
from kerbo_s.store.repository import (
    database_path, fixture_inputs, list_findings, open_db, save_audit, sha256_file,
)

RULES_CONFIG = "config/rules.yaml"
LIVE_FOLDER = "audit_output/snapshots"


class SaveError(Exception):
    """The audit ran but could not be saved to the database."""


class AuditResult(NamedTuple):
    audit_id: int
    findings: list
    errors: list
    integrity: Optional[str]
    finding_ids: list  # database ids, in the same order as findings (highest score first)


def load(source):
    """Load a snapshot from a file or folder. Raises SnapshotError with a readable message."""
    return load_snapshot(str(source))


def audit(snapshot, config_path=RULES_CONFIG):
    return run_audit(snapshot, Config.load(config_path))


def save(source, snapshot, findings, db_path=None, mode=None, config_path=RULES_CONFIG):
    """Save one audit with its input hashes and errors. Returns (audit_id, finding_ids).
    Raises SaveError if the database cannot be written."""
    is_folder = Path(source).is_dir()
    inputs = fixture_inputs(source) if is_folder else [source]
    mode = mode or ("folder" if is_folder else "snapshot")
    db = db_path or database_path()
    try:
        conn = open_db(db)
        try:
            audit_id = save_audit(conn, findings, inputs, snapshot.errors, mode=mode,
                                  collected_at=snapshot.collected_at, config_hash=sha256_file(config_path),
                                  integrity=snapshot.integrity)
            finding_ids = [row["id"] for row in list_findings(conn, audit_id)]
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        raise SaveError(f"Could not save the audit to {db}: {exc}") from None
    return audit_id, finding_ids


def run_and_save(source, mode=None, db_path=None, config_path=RULES_CONFIG) -> AuditResult:
    """Load, run and save one audit. Raises SnapshotError or SaveError; nothing is saved on SnapshotError."""
    snapshot = load(source)
    findings = audit(snapshot, config_path)
    audit_id, finding_ids = save(source, snapshot, findings, db_path, mode, config_path)
    return AuditResult(audit_id, findings, snapshot.errors, snapshot.integrity, finding_ids)


def run_live_and_save(db_path=None, out_root=LIVE_FOLDER, collector_factory=None, now=None,
                      config_path=RULES_CONFIG) -> AuditResult:
    """Live audit (TC-UI-04): run the collector on this machine (the KDC) into a new snapshot
    folder, then audit and save it like any other snapshot folder.

    On CollectionError the partial folder is removed and the error is raised again, so no
    half-saved audit and no half-written snapshot are left behind."""
    from kerbo_s.collectors.live import Collector, CollectionError

    factory = collector_factory or Collector
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    folder = Path(out_root) / f"live-{stamp}"
    try:
        factory(folder).collect()
    except CollectionError:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return run_and_save(folder, mode="live", db_path=db_path, config_path=config_path)


def hash_problems(errors) -> list:
    """The hash-check problems among a snapshot's errors (changed, missing or added files)."""
    return [(source, message) for source, message in errors
            if message.startswith("hash mismatch") or source == HASHES_FILE]


# Export PDF (S3-09 button; David's S3-08 writes the PDF itself) ------------------------------
REPORT_KINDS = ("technical", "executive")


class ExportError(Exception):
    """The report could not be written; the message is shown to the user as is."""


def _default_exporter():
    try:
        from kerbo_s.reports.pdf import export_pdf
    except ImportError:
        raise ExportError("PDF export is not available yet: it arrives with the reports work (S3-08).") from None
    return export_pdf


def export_report(audit_id, kind, path, db_path=None, exporter=None):
    """Write one audit's report to path. An empty path means the user pressed Cancel:
    nothing is written and None is returned (TC-RPT-03 cancel case). Returns the path written."""
    if not path:
        return None
    if kind not in REPORT_KINDS:
        raise ExportError(f"Unknown report kind {kind!r}")
    path = str(path)
    if not path.lower().endswith(".pdf"):
        path += ".pdf"
    export = exporter or _default_exporter()
    db = db_path or database_path()
    try:
        conn = open_db(db)
        try:
            export(conn, audit_id, kind, path)
        finally:
            conn.close()
    except ExportError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise ExportError(f"Cannot write the report to {path}: {exc}") from None
    except Exception as exc:  # David's ReportError carries its own readable message
        if type(exc).__name__ == "ReportError":
            raise ExportError(str(exc)) from None
        raise
    return path
