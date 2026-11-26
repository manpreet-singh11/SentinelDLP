"""
Incident Management & Forensic Review View for SentinelDLP GUI.
Supports SOC analyst status workflows (CONFIRMED, FALSE_POSITIVE, RESOLVED),
evidence packaging inspection, and one-click PDF forensic report generation.
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QComboBox, QTextEdit, QInputDialog, QMessageBox, QSplitter
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from database.database import Database
from database.repositories import IncidentRepository, EventRepository
from reports.report_generator import ForensicReportGenerator
from .theme import get_severity_badge_color

class IncidentsView(QWidget):
    """Incident triage and analyst workflow tab."""

    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db
        self.incident_repo = IncidentRepository(db)
        self.event_repo = EventRepository(db)
        self.report_generator = ForensicReportGenerator()
        self._selected_incident = None

        self._init_ui()
        self.refresh_incidents()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Action bar
        action_bar = QHBoxLayout()
        self.status_filter = QComboBox()
        self.status_filter.addItems(["All Incidents", "NEW", "INVESTIGATING", "CONFIRMED", "FALSE_POSITIVE", "RESOLVED"])
        self.status_filter.currentTextChanged.connect(self.refresh_incidents)
        action_bar.addWidget(self.status_filter)

        action_bar.addStretch()

        self.btn_investigate = QPushButton("Investigate")
        self.btn_investigate.clicked.connect(lambda: self.change_status("INVESTIGATING"))
        action_bar.addWidget(self.btn_investigate)

        self.btn_confirm = QPushButton("Confirm Incident")
        self.btn_confirm.setObjectName("btn-danger")
        self.btn_confirm.clicked.connect(lambda: self.change_status("CONFIRMED"))
        action_bar.addWidget(self.btn_confirm)

        self.btn_false_positive = QPushButton("Mark False Positive")
        self.btn_false_positive.setObjectName("btn-success")
        self.btn_false_positive.clicked.connect(self.mark_false_positive)
        action_bar.addWidget(self.btn_false_positive)

        self.btn_resolve = QPushButton("Resolve")
        self.btn_resolve.clicked.connect(lambda: self.change_status("RESOLVED"))
        action_bar.addWidget(self.btn_resolve)

        self.btn_pdf_report = QPushButton("Generate PDF Report")
        self.btn_pdf_report.clicked.connect(self.generate_report)
        action_bar.addWidget(self.btn_pdf_report)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_incidents)
        action_bar.addWidget(refresh_btn)

        layout.addLayout(action_bar)

        # Splitter: Table above, Details below
        splitter = QSplitter(Qt.Vertical)

        # Incidents Table
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "Incident ID", "Severity", "Risk", "Title", "User", "Files", "Status"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.table.itemSelectionChanged.connect(self.on_incident_selected)
        splitter.addWidget(self.table)

        # Incident Inspector Pane
        detail_container = QWidget()
        det_layout = QVBoxLayout(detail_container)
        det_layout.setContentsMargins(0, 8, 0, 0)
        det_title = QLabel("Incident Investigation Dossier")
        det_title.setObjectName("title")
        det_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #94a3b8;")
        det_layout.addWidget(det_title)

        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setPlaceholderText("Select an incident to view detection rationale, analyst review notes, and affected telemetry.")
        det_layout.addWidget(self.details_text)

        splitter.addWidget(detail_container)
        splitter.setSizes([320, 220])
        layout.addWidget(splitter)

    def refresh_incidents(self):
        """Fetch and populate incidents table."""
        status_val = self.status_filter.currentText()
        filter_status = None if status_val == "All Incidents" else status_val
        incidents = self.incident_repo.get_all(status=filter_status)

        self.table.setRowCount(len(incidents))
        for row, inc in enumerate(incidents):
            # ID
            self.table.setItem(row, 0, QTableWidgetItem(inc.get("id", "")))

            # Severity
            sev = inc.get("severity", "LOW")
            item_sev = QTableWidgetItem(sev)
            item_sev.setForeground(QColor(get_severity_badge_color(sev)))
            item_sev.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, item_sev)

            # Risk
            item_risk = QTableWidgetItem(f"{inc.get('risk_score', 0)}/100")
            item_risk.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 2, item_risk)

            # Title
            self.table.setItem(row, 3, QTableWidgetItem(inc.get("title", "")))

            # User
            self.table.setItem(row, 4, QTableWidgetItem(inc.get("user", "")))

            # Files
            item_files = QTableWidgetItem(str(inc.get("affected_files_count", 1)))
            item_files.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 5, item_files)

            # Status
            item_status = QTableWidgetItem(inc.get("status", "NEW"))
            item_status.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 6, item_status)

            self.table.item(row, 0).setData(Qt.UserRole, inc)

    def on_incident_selected(self):
        selected_rows = self.table.selectedItems()
        if not selected_rows:
            self._selected_incident = None
            return
        row = selected_rows[0].row()
        item = self.table.item(row, 0)
        if not item:
            return
        inc = item.data(Qt.UserRole)
        self._selected_incident = inc
        if not inc:
            return

        reasons = inc.get("detection_reasons", [])
        reasons_fmt = "\n".join([f"  • {r}" for r in reasons]) if reasons else "  • Standard policy trigger"

        notes = inc.get("notes") or "No analyst notes attached."

        txt = f"""========================================================================================
SECURITY INCIDENT DOSSIER: {inc.get('id')}
========================================================================================
Title:            {inc.get('title')}
Status:           {inc.get('status')}
Severity:         {inc.get('severity')} | Risk Score: {inc.get('risk_score')}/100
Attributed User:  {inc.get('user')}
Source Path:      {inc.get('source')}
Destination:      {inc.get('destination')}
Evidence Vault:   {inc.get('evidence_path') or 'Archived in local database'}

DETECTION REASONS & ATTACK VECTORS:
{reasons_fmt}

ANALYST INVESTIGATION NOTES:
{notes}
"""
        self.details_text.setPlainText(txt)

    def change_status(self, new_status: str):
        if not self._selected_incident:
            QMessageBox.warning(self, "No Selection", "Please select an incident first.")
            return
        inc_id = self._selected_incident["id"]
        self.incident_repo.update_status(inc_id, new_status)
        self.refresh_incidents()

    def mark_false_positive(self):
        if not self._selected_incident:
            QMessageBox.warning(self, "No Selection", "Please select an incident first.")
            return
        inc_id = self._selected_incident["id"]
        reason, ok = QInputDialog.getText(
            self,
            "False Positive Justification",
            "Enter operational rationale for marking this incident as False Positive:\n(e.g. Authorized off-site engineering backup)"
        )
        if ok and reason.strip():
            self.incident_repo.update_status(inc_id, "FALSE_POSITIVE", notes=f"Analyst Justification: {reason.strip()}")
            self.refresh_incidents()

    def generate_report(self):
        if not self._selected_incident:
            QMessageBox.warning(self, "No Selection", "Please select an incident to generate a report.")
            return

        inc = self._selected_incident
        events = self.event_repo.get_by_incident(inc["id"])
        if not events:
            # create synthetic representation from incident if no child events linked
            events = [{
                "filename": inc.get("title", "event"),
                "source_path": inc.get("source", ""),
                "destination_path": inc.get("destination", ""),
                "destination_type": "USB" if "USB" in inc.get("destination", "") else "LOCAL",
                "sensitivity": "CONFIDENTIAL",
                "user": inc.get("user", "UNKNOWN"),
                "severity": inc.get("severity", "HIGH"),
                "risk_score": inc.get("risk_score", 50),
                "timestamp": inc.get("created_at", 0),
                "integrity_status": "MATCH"
            }]

        try:
            pdf_path = self.report_generator.generate_incident_report(inc, events)
            QMessageBox.information(
                self,
                "Report Generated",
                f"Forensic PDF report generated successfully!\n\nSaved to:\n{pdf_path}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Report Error", f"Failed to generate PDF report: {e}")
