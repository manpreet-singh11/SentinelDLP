"""
Live Event Monitoring & Telemetry Feed for SentinelDLP GUI.
Displays real-time file operations, risk scores, integrity digests, and deep event inspector.
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QLineEdit, QComboBox, QTextEdit, QSplitter, QPushButton
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from database.database import Database
from database.repositories import EventRepository
from .theme import get_severity_badge_color

class EventsView(QWidget):
    """Live file event monitor and event inspector."""

    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db
        self.event_repo = EventRepository(db)
        self._all_events = []

        self._init_ui()
        self.refresh_events()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Controls & Search Bar
        controls_layout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter by filename, user, process, or destination...")
        self.search_input.textChanged.connect(self.filter_table)
        controls_layout.addWidget(self.search_input, stretch=2)

        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All Severities", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self.sev_filter.currentTextChanged.connect(self.filter_table)
        controls_layout.addWidget(self.sev_filter)

        refresh_btn = QPushButton("Refresh Events")
        refresh_btn.clicked.connect(self.refresh_events)
        controls_layout.addWidget(refresh_btn)

        layout.addLayout(controls_layout)

        # Splitter: Table on top, Details below
        splitter = QSplitter(Qt.Vertical)

        # Events Table
        self.table = QTableWidget()
        self.table.setColumnCount(9)
        self.table.setHorizontalHeaderLabels([
            "Timestamp", "Event", "Filename", "Sensitivity", "Destination", "User", "Process", "Risk", "Integrity"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(8, QHeaderView.ResizeToContents)
        self.table.itemSelectionChanged.connect(self.on_row_selected)
        splitter.addWidget(self.table)

        # Inspector Panel
        inspector_widget = QWidget()
        insp_layout = QVBoxLayout(inspector_widget)
        insp_layout.setContentsMargins(0, 8, 0, 0)
        insp_title = QLabel("Forensic Event Inspector")
        insp_title.setObjectName("title")
        insp_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #94a3b8;")
        insp_layout.addWidget(insp_title)

        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setPlaceholderText("Select an event from the table above to inspect full forensic metadata, SHA-256 hashes, and detection explanations.")
        insp_layout.addWidget(self.details_text)
        splitter.addWidget(inspector_widget)

        splitter.setSizes([350, 200])
        layout.addWidget(splitter)

    def refresh_events(self):
        """Load recent events from database."""
        self._all_events = self.event_repo.get_recent(limit=300)
        self.filter_table()

    def filter_table(self):
        """Apply search keyword and severity filters."""
        query = self.search_input.text().lower()
        selected_sev = self.sev_filter.currentText()

        filtered = []
        for e in self._all_events:
            if selected_sev != "All Severities" and e.get("severity") != selected_sev:
                continue
            searchable = f"{e.get('filename','')} {e.get('user','')} {e.get('destination_type','')} {e.get('process_name','')} {e.get('source_path','')}".lower()
            if query and query not in searchable:
                continue
            filtered.append(e)

        self.table.setRowCount(len(filtered))
        for row, e in enumerate(filtered):
            # Time
            import datetime
            ts_str = datetime.datetime.fromtimestamp(e.get("timestamp", 0)).strftime("%H:%M:%S")
            self.table.setItem(row, 0, QTableWidgetItem(ts_str))

            # Event type
            self.table.setItem(row, 1, QTableWidgetItem(e.get("event_type", "")))

            # Filename
            self.table.setItem(row, 2, QTableWidgetItem(e.get("filename", "")))

            # Sensitivity
            sens_item = QTableWidgetItem(e.get("sensitivity", ""))
            self.table.setItem(row, 3, sens_item)

            # Destination
            self.table.setItem(row, 4, QTableWidgetItem(e.get("destination_type", "")))

            # User
            self.table.setItem(row, 5, QTableWidgetItem(e.get("user", "")))

            # Process
            self.table.setItem(row, 6, QTableWidgetItem(e.get("process_name", "")))

            # Risk
            risk_item = QTableWidgetItem(f"{e.get('risk_score', 0)} ({e.get('severity', '')})")
            risk_item.setForeground(QColor(get_severity_badge_color(e.get("severity", "LOW"))))
            risk_item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 7, risk_item)

            # Integrity
            integ_item = QTableWidgetItem(e.get("integrity_status", ""))
            integ_color = "#10b981" if e.get("integrity_status") == "MATCH" else "#ef4444" if e.get("integrity_status") == "MISMATCH" else "#94a3b8"
            integ_item.setForeground(QColor(integ_color))
            integ_item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 8, integ_item)

            # Store reference to raw dict on the row
            self.table.item(row, 0).setData(Qt.UserRole, e)

    def on_row_selected(self):
        selected_rows = self.table.selectedItems()
        if not selected_rows:
            return
        row = selected_rows[0].row()
        item = self.table.item(row, 0)
        if not item:
            return
        e = item.data(Qt.UserRole)
        if not e:
            return

        reasons = e.get("detection_reasons", [])
        reasons_fmt = "\n".join([f"  • {r}" for r in reasons]) if reasons else "  • Routine baseline operation"

        content_patterns = e.get("content_patterns", {})
        patterns_fmt = ", ".join([f"{k}: {v}" for k, v in content_patterns.items()]) if content_patterns else "None"

        details = f"""========================================================================================
EVENT FORENSIC TELEMETRY RECORD: {e.get('id')}
========================================================================================
Timestamp:           {e.get('timestamp')} (ISO: {e.get('formatted_time', 'N/A')})
Event Type:          {e.get('event_type')}
Filename:            {e.get('filename')} ({e.get('size_bytes', 0):,} Bytes)
Source Location:     {e.get('source_path')}
Destination Path:    {e.get('destination_path') or 'N/A'} [{e.get('destination_type')}]

ATTRIBUTION & PROCESS TELEMETRY:
User Account:        {e.get('user')}
Process Name:        {e.get('process_name')} (PID: {e.get('pid')})
Process Executable:  {e.get('process_path') or 'N/A'}
Confidence Level:    {e.get('confidence')}

CRYPTOGRAPHIC INTEGRITY & VERIFICATION:
Pre-Transfer SHA256:  {e.get('hash_before') or 'N/A'}
Post-Transfer SHA256: {e.get('hash_after') or 'N/A'}
Integrity Verdict:    {e.get('integrity_status')}

DLP SENSITIVITY & CONTENT PATTERNS:
Sensitivity Level:   {e.get('sensitivity')}
Content Patterns:    {patterns_fmt}
Authorization:       {e.get('authorization')}

RISK & POLICY EVALUATION:
Calculated Risk:     {e.get('risk_score')}/100 [SEVERITY: {e.get('severity')}]
Detection Reasons:
{reasons_fmt}
"""
        self.details_text.setPlainText(details)
