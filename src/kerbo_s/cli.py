"""Headless mode (FR-UI-05): python -m kerbo_s.cli audit --snapshot FILE_OR_FOLDER [--config FILE] [--db FILE]

--snapshot takes a JSON snapshot file, a snapshot folder (hashes checked) or a fixture folder.

Exit codes:
    0: Audit saved, PDF exported, or report digest verified (OK).
    2: Snapshot missing or unreadable.
    3: Audit could not be saved or a report command failed.
    4: Snapshot hash check failed. The audit was saved and flagged as a mismatch.
    5: Report digest mismatch (MISMATCH).
"""
from __future__ import annotations

import argparse
import json
import sys
import sqlite3
from dataclasses import asdict
from contextlib import closing

from kerbo_s import service
from kerbo_s.snapshot.io import SnapshotError
from kerbo_s.snapshot.hashing import MISMATCH
from kerbo_s.reports.builder import verify_report
from kerbo_s.reports.pdf import ReportError, export_pdf
from kerbo_s.store.repository import database_path, open_db


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="kerbo-s")
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="run an audit on a snapshot and print JSON findings")
    audit.add_argument("--snapshot", required=True, help="JSON snapshot file, snapshot folder or fixture folder")
    audit.add_argument("--config", default="config/rules.yaml")
    audit.add_argument("--db", help="SQLite file to save the audit in (default: paths.database in config/app.yaml)")
    report = sub.add_parser("report", help="export a saved audit to PDF")
    report.add_argument("--audit-id", type=int, required=True)
    report.add_argument("--kind", choices=("technical", "executive"), required=True)
    report.add_argument("--out", required=True)
    report.add_argument("--db", help="SQLite file containing the saved audit")

    verify = sub.add_parser("verify", help="verify a saved report digest")
    verify.add_argument("--report-id", type=int, required=True)
    verify.add_argument("--db", help="SQLite file containing the saved report")
    args = parser.parse_args(argv)

    if args.command in ("report", "verify"):
        try:
            with closing(open_db(args.db or database_path())) as conn:
                if args.command == "report":
                    report_id = export_pdf(conn, args.audit_id, args.kind, args.out)
                    print(f"Saved report {report_id}")
                    return 0

                matches = verify_report(conn, args.report_id)
        except (ReportError, ValueError, OSError, sqlite3.Error) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 3

        print("OK" if matches else "MISMATCH")
        return 0 if matches else 5

    # S3-09: the same load, run and save steps as the window (kerbo_s.service).
    try:
        snapshot = service.load(args.snapshot)
    except SnapshotError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    findings = service.audit(snapshot, args.config)
    json.dump([asdict(f) for f in findings], sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")

    # S2-12: save every audit run with its findings, errors and input hashes (FR-DB-01).
    try:
        service.save(args.snapshot, snapshot, findings, args.db, config_path=args.config)
    except service.SaveError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3

    # S3-05: a changed, missing or added file is reported, and the saved audit is flagged (TC-COL-09).
    if snapshot.integrity == MISMATCH:
        print("Warning: the snapshot failed its hash check; the audit was saved and flagged 'mismatch':",
              file=sys.stderr)
        for source, message in service.hash_problems(snapshot.errors):
            print(f"  {source}: {message}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
