"""Runs an audit off the UI thread (TC-UI-01), so the window stays responsive.

The job is any function returning an AuditResult (service.run_and_save or service.run_live_and_save).
Expected problems become failed(message); the window shows the message, never a traceback.
"""
from __future__ import annotations

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from kerbo_s.collectors.live import CollectionError
from kerbo_s.service import SaveError
from kerbo_s.snapshot.io import SnapshotError

EXPECTED = (SnapshotError, SaveError, CollectionError, OSError, ValueError)


class AuditWorker(QObject):
    finished = pyqtSignal(object)   # AuditResult
    failed = pyqtSignal(str, str)   # (title, message)

    def __init__(self, job, title="Audit failed"):
        super().__init__()
        self.job = job
        self.title = title

    @pyqtSlot()
    def run(self):
        try:
            result = self.job()
        except CollectionError as exc:
            self.failed.emit("Cannot run live audit", str(exc))
        except EXPECTED as exc:
            self.failed.emit(self.title, str(exc))
        except Exception as exc:  # anything unexpected still returns the window to idle
            self.failed.emit(self.title, f"Unexpected error: {type(exc).__name__}: {exc}")
        else:
            self.finished.emit(result)
