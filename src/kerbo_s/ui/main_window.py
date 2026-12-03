"""Findings window (FR-UI-01 to FR-UI-05, S3-09).

Run an audit on a snapshot file, a snapshot folder or a fixture folder, or a live audit on the
KDC. Every audit is saved (kerbo_s.service, the same path as the CLI) and runs off the UI thread
with a busy bar. Double-click a finding for its detail and review; Export PDF writes a report.

Run from the repository root:  python -m kerbo_s.ui.main_window
(Install requirements first. Needs a desktop session.)
"""
from __future__ import annotations

import sys
from functools import partial

from PyQt6.QtCore import QThread
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QFileDialog, QHBoxLayout, QLabel, QMainWindow,
    QMessageBox, QProgressBar, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from kerbo_s import service
from kerbo_s.store.repository import database_path, open_db, review_statuses
from kerbo_s.ui.detail_dialog import FindingDialog
from kerbo_s.ui.findings_view import (
    CATEGORY_FILTER, HEADERS, SEVERITY_FILTER, counts_text, filter_pairs, integrity_text, row_values,
    status_label,
)
from kerbo_s.ui.worker import AuditWorker


class MainWindow(QMainWindow):
    def __init__(self, db_path=None):
        super().__init__()
        self.setWindowTitle("Kerbo-S: Kerberos Security Auditor")
        self.resize(1150, 600)
        self.db_path = db_path or database_path()
        self.result = None          # the AuditResult on screen
        self.pairs = []             # (finding id, finding), highest score first
        self.statuses = {}          # finding id -> review status
        self.shown_ids = []         # finding id of each visible table row
        self.audit_thread = None
        self.worker = None

        self.button = QPushButton("Run Audit (choose snapshot)")
        self.button.clicked.connect(self.run_file_audit)
        self.folder_button = QPushButton("Run Audit (choose folder)")
        self.folder_button.clicked.connect(self.run_folder_audit)
        self.live_button = QPushButton("Run live audit (on the KDC)")
        self.live_button.clicked.connect(self.run_live_audit)
        self.run_buttons = (self.button, self.folder_button, self.live_button)

        self.report_kind = QComboBox()
        self.report_kind.addItems([kind.capitalize() for kind in service.REPORT_KINDS])
        self.export_button = QPushButton("Export PDF")
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export_pdf)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # busy indicator
        self.progress.setVisible(False)
        self.progress.setMaximumWidth(200)

        self.severity = QComboBox()
        self.severity.addItems(SEVERITY_FILTER)
        self.category = QComboBox()
        self.category.addItems(CATEGORY_FILTER)
        self.severity.currentTextChanged.connect(self.refresh)
        self.category.currentTextChanged.connect(self.refresh)
        self.counts = QLabel(counts_text([]))
        self.integrity = QLabel("")

        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.cellDoubleClicked.connect(self.open_detail)

        buttons = QHBoxLayout()
        for widget in self.run_buttons:
            buttons.addWidget(widget)
        buttons.addWidget(self.progress)
        buttons.addStretch(1)
        buttons.addWidget(QLabel("Report:"))
        buttons.addWidget(self.report_kind)
        buttons.addWidget(self.export_button)
        filters = QHBoxLayout()
        filters.addWidget(QLabel("Severity:"))
        filters.addWidget(self.severity)
        filters.addWidget(QLabel("Category:"))
        filters.addWidget(self.category)
        filters.addStretch(1)
        filters.addWidget(self.counts)
        filters.addWidget(self.integrity)

        layout = QVBoxLayout()
        layout.addLayout(buttons)
        layout.addLayout(filters)
        layout.addWidget(self.table)
        layout.addWidget(QLabel("Double-click a finding to see its detail and add a review."))
        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)
        self.statusBar().showMessage(f"Database: {self.db_path}")

    # Starting audits ---------------------------------------------------------------------
    def run_file_audit(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose snapshot", "tests/fixtures", "JSON (*.json)")
        if path:
            self.start(partial(service.run_and_save, path, db_path=self.db_path), f"Auditing {path}")

    def run_folder_audit(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose snapshot or fixture folder", "tests/fixtures")
        if folder:
            self.start(partial(service.run_and_save, folder, db_path=self.db_path), f"Auditing {folder}")

    def run_live_audit(self):
        self.start(partial(service.run_live_and_save, db_path=self.db_path), "Collecting from the KDC")

    def start(self, job, message):
        """Run the job in a worker thread; buttons stay disabled until it finishes or fails."""
        self.set_busy(True, message)
        self.audit_thread = QThread(self)
        self.worker = AuditWorker(job)
        self.worker.moveToThread(self.audit_thread)
        self.audit_thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.audit_finished)
        self.worker.failed.connect(self.audit_failed)
        self.worker.finished.connect(self.audit_thread.quit)
        self.worker.failed.connect(self.audit_thread.quit)
        self.audit_thread.finished.connect(self.worker.deleteLater)
        self.audit_thread.finished.connect(self.audit_thread.deleteLater)
        self.audit_thread.start()

    def set_busy(self, busy, message=""):
        for widget in self.run_buttons:
            widget.setEnabled(not busy)
        self.export_button.setEnabled(not busy and self.result is not None)
        self.progress.setVisible(busy)
        self.statusBar().showMessage(message if busy else f"Database: {self.db_path}")

    # Results -----------------------------------------------------------------------------
    def audit_finished(self, result):
        self.result = result
        self.pairs = list(zip(result.finding_ids, result.findings))
        self.load_statuses()
        self.set_busy(False)
        self.refresh()
        self.statusBar().showMessage(f"Audit {result.audit_id} saved to {self.db_path}")

        problems = service.hash_problems(result.errors)
        if problems:
            QMessageBox.warning(self, "Snapshot failed its hash check",
                                "The audit was saved and flagged 'mismatch'.\n\n"
                                + "\n".join(f"{source}: {message}" for source, message in problems[:15]))
        other = [e for e in result.errors if e not in problems]
        if other:
            QMessageBox.warning(self, "Some input could not be read",
                                "\n".join(f"{source}: {message}" for source, message in other[:10]))

    def audit_failed(self, title, message):
        self.set_busy(False)
        QMessageBox.critical(self, title, message)

    def load_statuses(self):
        try:
            conn = open_db(self.db_path)
            try:
                self.statuses = review_statuses(conn, self.result.audit_id)
            finally:
                conn.close()
        except Exception:
            self.statuses = {}

    def refresh(self, *_):
        rows = filter_pairs(self.pairs, self.severity.currentText(), self.category.currentText())
        self.shown_ids = [fid for fid, _ in rows]
        self.table.setRowCount(len(rows))
        for row, (fid, finding) in enumerate(rows):
            for col, value in enumerate(row_values(finding, status_label(self.statuses.get(fid)))):
                self.table.setItem(row, col, QTableWidgetItem(str(value)))
        self.counts.setText(counts_text([f for _, f in self.pairs]))
        text, warning = integrity_text(self.result.integrity if self.result else None)
        self.integrity.setText(text)
        self.integrity.setStyleSheet("color: red; font-weight: bold;" if warning else "")

    def open_detail(self, row, _column=0):
        if row >= len(self.shown_ids):
            return
        try:
            dialog = FindingDialog(self.db_path, self.shown_ids[row], self)
        except Exception as exc:
            QMessageBox.critical(self, "Cannot open finding", str(exc))
            return
        if dialog.exec():
            self.load_statuses()
            self.refresh()

    def closeEvent(self, event):
        """Let a running audit finish before the window closes, so its thread is not destroyed mid-save."""
        try:
            if self.audit_thread is not None and self.audit_thread.isRunning():
                self.audit_thread.wait()
        except RuntimeError:  # the thread object was already deleted after it finished
            pass
        super().closeEvent(event)

    # Export ------------------------------------------------------------------------------
    def export_pdf(self):
        if self.result is None:
            return
        kind = self.report_kind.currentText().lower()
        default = f"audit_output/kerbo-s-audit-{self.result.audit_id}-{kind}.pdf"
        path, _ = QFileDialog.getSaveFileName(self, "Export PDF report", default, "PDF (*.pdf)")
        try:
            written = service.export_report(self.result.audit_id, kind, path, db_path=self.db_path)
        except service.ExportError as exc:
            QMessageBox.critical(self, "Cannot export report", str(exc))
            return
        if written:  # None means Cancel: nothing was written
            self.statusBar().showMessage(f"Report saved to {written}")


def main() -> int:
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
