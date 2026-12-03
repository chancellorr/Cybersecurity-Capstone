"""Finding detail and review dialog (TC-UI-03, FR-UI-03, FR-UI-04).

Shows the stored finding, its evidence file and hash, and the AI analysis (labelled advisory).
Only the review (status and note) can be changed; the finding row itself is immutable.
"""
from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QGroupBox, QLabel, QMessageBox,
    QPlainTextEdit, QVBoxLayout,
)

from kerbo_s.store.repository import REVIEW_STATUSES, finding_detail, open_db, save_review
from kerbo_s.ui.findings_view import ai_text, detail_lines


class FindingDialog(QDialog):
    def __init__(self, db_path, finding_id, parent=None):
        super().__init__(parent)
        self.db_path = db_path
        self.finding_id = finding_id
        conn = open_db(db_path)
        try:
            detail = finding_detail(conn, finding_id)
        finally:
            conn.close()
        f = detail["finding"]
        self.setWindowTitle(f"{f['rule_id']}: {f['object_id']}")
        self.resize(720, 620)

        facts = QFormLayout()
        for label, value in detail_lines(detail):
            text = QLabel(value)
            text.setWordWrap(True)
            text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            facts.addRow(f"{label}:", text)

        ai_box = QGroupBox("AI analysis (AI-generated, advisory)")
        ai_view = QPlainTextEdit(ai_text(detail["ai"]))
        ai_view.setReadOnly(True)
        ai_layout = QVBoxLayout()
        ai_layout.addWidget(ai_view)
        ai_box.setLayout(ai_layout)

        review = detail["review"]
        self.status = QComboBox()
        self.status.addItems(REVIEW_STATUSES)
        self.status.setCurrentText(review["status"])
        self.note = QPlainTextEdit(review["note"] or "")
        self.note.setPlaceholderText("Reviewer note")
        saved = review["reviewed_at"] or "not reviewed yet"
        review_form = QFormLayout()
        review_form.addRow("Status:", self.status)
        review_form.addRow("Note:", self.note)
        review_form.addRow("Last saved:", QLabel(saved))
        review_box = QGroupBox("Review")
        review_box.setLayout(review_form)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Close)
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout()
        layout.addLayout(facts)
        layout.addWidget(ai_box)
        layout.addWidget(review_box)
        layout.addWidget(buttons)
        self.setLayout(layout)

    def save(self):
        try:
            conn = open_db(self.db_path)
            try:
                save_review(conn, self.finding_id, self.status.currentText(), self.note.toPlainText())
            finally:
                conn.close()
        except Exception as exc:
            QMessageBox.critical(self, "Cannot save review", str(exc))
            return
        self.accept()
