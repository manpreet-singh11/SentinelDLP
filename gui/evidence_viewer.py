"""
Evidence Vault & Forensic Timeline Viewer for SentinelDLP GUI.
Visualizes tamper-evident evidence packages, cryptographic manifests, and chain of custody logs.
"""
import os
import subprocess
import sys
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QComboBox, QTextEdit, QSplitter, QMessageBox
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from database.database import Database
from database.repositories import IncidentRepository, EventRepository, EvidenceRepository
from evidence.timeline import ForensicTimeline
from .theme import get_severity_badge_color

class EvidenceView(QWidget):
    """Forensic evidence package and chronological timeline explorer."""

    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db
        self.incident_repo = IncidentRepository(db)
        self.event_repo = EventRepository(db)
        self.evidence_repo = EvidenceRepository(db)
        self._current_incident = None

        self._init_ui()
        self.load_incident_choices()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Selector Header
        header = QHBoxLayout()
        header.addWidget(QLabel("Select Incident Evidence Package:"))
        self.inc_combo = QComboBox()
        self.inc_combo.currentIndexChanged.connect(self.on_incident_changed)
        header.addWidget(self.inc_combo, stretch=1)

        self.btn_open_folder = QPushButton("Open Vault Folder")
        self.btn_open_folder.clicked.connect(self.open_vault_folder)
        header.addWidget(self.btn_open_folder)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.load_incident_choices)
        header.addWidget(refresh_btn)

        layout.addLayout(header)

        splitter = QSplitter(Qt.Vertical)

        # Timeline Section
        t_container = QWidget()
        t_layout = QVBoxLayout(t_container)
        t_layout.setContentsMargins(0, 0, 0, 0)
        t_title = QLabel("Reconstructed Forensic Timeline")
        t_title.setObjectName("title")
        t_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #94a3b8;")
        t_layout.addWidget(t_title)

        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(6)
        self.timeline_table.setHorizontalHeaderLabels([
            "Time", "Severity", "Event Type", "Actor", "Resource", "Action Summary"
        ])
        self.timeline_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.timeline_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.timeline_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.timeline_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        t_layout.addWidget(self.timeline_table)
        splitter.addWidget(t_container)

        # Evidence Manifest & Chain of Custody
        m_container = QWidget()
        m_layout = QVBoxLayout(m_container)
        m_layout.setContentsMargins(0, 8, 0, 0)
        m_title = QLabel("Cryptographic Evidence Manifest & Chain-of-Custody Ledger")
        m_title.setObjectName("title")
        m_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #94a3b8;")
        m_layout.addWidget(m_title)

        self.manifest_text = QTextEdit()
        self.manifest_text.setReadOnly(True)
        m_layout.addWidget(self.manifest_text)
        splitter.addWidget(m_container)

        splitter.setSizes([320, 220])
        layout.addWidget(splitter)

    def load_incident_choices(self):
        self.inc_combo.clear()
        incidents = self.incident_repo.get_all()
        for inc in incidents:
            label = f"{inc['id']} - [{inc.get('severity')}] {inc.get('title')[:45]}"
            self.inc_combo.addItem(label, inc)

    def on_incident_changed(self):
        inc = self.inc_combo.currentData()
        self._current_incident = inc
        if not inc:
            self.timeline_table.setRowCount(0)
            self.manifest_text.clear()
            return

        # 1. Build and populate timeline
        events = self.event_repo.get_by_incident(inc["id"])
        timeline = ForensicTimeline()
        timeline.build_from_events(events, inc)
        entries = timeline.filter()

        self.timeline_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            self.timeline_table.setItem(row, 0, QTableWidgetItem(entry.get("formatted_time", "")))

            sev = entry.get("severity", "INFO")
            item_sev = QTableWidgetItem(sev)
            item_sev.setForeground(QColor(get_severity_badge_color(sev)))
            item_sev.setTextAlignment(Qt.AlignCenter)
            self.timeline_table.setItem(row, 1, item_sev)

            self.timeline_table.setItem(row, 2, QTableWidgetItem(entry.get("event_type", "")))
            self.timeline_table.setItem(row, 3, QTableWidgetItem(entry.get("actor", "")))
            self.timeline_table.setItem(row, 4, QTableWidgetItem(entry.get("resource", "")))
            self.timeline_table.setItem(row, 5, QTableWidgetItem(entry.get("action_summary", "")))

        # 2. Display evidence manifest & files
        ev_path = inc.get("evidence_path")
        manifest_content = ""
        if ev_path and os.path.exists(ev_path):
            manifest_file = os.path.join(ev_path, "manifest_sha256.txt")
            if os.path.exists(manifest_file):
                with open(manifest_file, "r", encoding="utf-8") as f:
                    manifest_content = f.read()

        if not manifest_content:
            manifest_content = f"""# Forensic Package Vault: {ev_path or 'No disk vault generated'}
# Incident: {inc['id']}
# Severity: {inc.get('severity')} | Risk: {inc.get('risk_score')}

Status: No manifest_sha256.txt found on disk for this incident.
(Run a test scenario to generate a sealed physical forensic package).
"""

        self.manifest_text.setPlainText(manifest_content)

    def open_vault_folder(self):
        if not self._current_incident or not self._current_incident.get("evidence_path"):
            QMessageBox.warning(self, "No Evidence Path", "Selected incident does not have a physical evidence directory.")
            return

        folder = self._current_incident["evidence_path"]
        if not os.path.exists(folder):
            QMessageBox.warning(self, "Directory Not Found", f"Evidence directory not found:\n{folder}")
            return

        try:
            if sys.platform.startswith("win"):
                os.startfile(folder)
            elif sys.platform.startswith("darwin"):
                subprocess.Popen(["open", folder])
            else:
                subprocess.Popen(["xdg-open", folder])
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to open file manager: {e}")
