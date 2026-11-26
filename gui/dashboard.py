"""
Dashboard View for SentinelDLP GUI.
Displays operational SOC KPI metrics cards, active alerts, and prioritized incidents list.
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from database.database import Database
from database.repositories import EventRepository, IncidentRepository, USBRepository
from .theme import get_severity_badge_color

class DashboardView(QWidget):
    """Primary operational dashboard tab."""

    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db
        self.event_repo = EventRepository(db)
        self.incident_repo = IncidentRepository(db)
        self.usb_repo = USBRepository(db)

        self._init_ui()
        self.refresh_data()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        # Header bar
        header_layout = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Security Operations Center (SOC) Overview")
        title.setObjectName("title")
        subtitle = QLabel("Real-time telemetry, threat severity scores, and active endpoint incidents.")
        subtitle.setObjectName("subtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_layout.addLayout(title_box)

        header_layout.addStretch()
        refresh_btn = QPushButton("Refresh Telemetry")
        refresh_btn.clicked.connect(self.refresh_data)
        header_layout.addWidget(refresh_btn)
        layout.addLayout(header_layout)

        # Metrics KPI Grid
        metrics_layout = QHBoxLayout()
        metrics_layout.setSpacing(12)

        self.cards = {
            "total_events": self._create_card("Total Events Monitored", "0", "#3b82f6"),
            "critical_events": self._create_card("Critical Threat Events", "0", "#ef4444"),
            "high_events": self._create_card("High Risk Transfers", "0", "#f97316"),
            "usb_transfers": self._create_card("Removable USB Movements", "0", "#a855f7"),
            "sensitive_transfers": self._create_card("Sensitive Data Alerts", "0", "#ec4899"),
            "integrity_mismatches": self._create_card("Tamper / Integrity Errors", "0", "#eab308")
        }

        for card in self.cards.values():
            metrics_layout.addWidget(card)
        layout.addLayout(metrics_layout)

        # Active Incidents Section
        inc_title = QLabel("Active Security Incidents Requiring Analyst Review")
        inc_title.setObjectName("title")
        inc_title.setStyleSheet("font-size: 15px; margin-top: 10px;")
        layout.addWidget(inc_title)

        self.incidents_table = QTableWidget()
        self.incidents_table.setColumnCount(7)
        self.incidents_table.setHorizontalHeaderLabels([
            "Incident ID", "Severity", "Risk Score", "Title", "User", "Destination", "Status"
        ])
        self.incidents_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.incidents_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.incidents_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.incidents_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.incidents_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        layout.addWidget(self.incidents_table)

    def _create_card(self, title: str, default_val: str, accent_color: str) -> QFrame:
        card = QFrame()
        card.setProperty("class", "card")
        card.setStyleSheet(f"border-top: 3px solid {accent_color};")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(10, 10, 10, 10)

        t_lbl = QLabel(title)
        t_lbl.setProperty("class", "card-title")
        v_lbl = QLabel(default_val)
        v_lbl.setProperty("class", "card-value")

        c_layout.addWidget(t_lbl)
        c_layout.addWidget(v_lbl)
        card.val_label = v_lbl
        return card

    def refresh_data(self):
        """Fetch updated statistics and incident rows from SQLite database."""
        stats = self.event_repo.get_stats()
        self.cards["total_events"].val_label.setText(f"{stats.get('total_events', 0):,}")
        self.cards["critical_events"].val_label.setText(f"{stats.get('critical_events', 0):,}")
        self.cards["high_events"].val_label.setText(f"{stats.get('high_events', 0):,}")
        self.cards["usb_transfers"].val_label.setText(f"{stats.get('usb_transfers', 0):,}")
        self.cards["sensitive_transfers"].val_label.setText(f"{stats.get('sensitive_transfers', 0):,}")
        self.cards["integrity_mismatches"].val_label.setText(f"{stats.get('integrity_mismatches', 0):,}")

        # Incidents
        incidents = self.incident_repo.get_all()
        self.incidents_table.setRowCount(len(incidents))

        for row, inc in enumerate(incidents):
            # ID
            item_id = QTableWidgetItem(inc.get("id", ""))
            self.incidents_table.setItem(row, 0, item_id)

            # Severity
            sev = inc.get("severity", "LOW")
            item_sev = QTableWidgetItem(sev)
            item_sev.setForeground(QColor(get_severity_badge_color(sev)))
            item_sev.setTextAlignment(Qt.AlignCenter)
            self.incidents_table.setItem(row, 1, item_sev)

            # Risk Score
            risk = inc.get("risk_score", 0)
            item_risk = QTableWidgetItem(f"{risk}/100")
            item_risk.setTextAlignment(Qt.AlignCenter)
            self.incidents_table.setItem(row, 2, item_risk)

            # Title
            self.incidents_table.setItem(row, 3, QTableWidgetItem(inc.get("title", "")))

            # User
            self.incidents_table.setItem(row, 4, QTableWidgetItem(inc.get("user", "")))

            # Destination
            self.incidents_table.setItem(row, 5, QTableWidgetItem(inc.get("destination", "")))

            # Status
            status_item = QTableWidgetItem(inc.get("status", "NEW"))
            status_item.setTextAlignment(Qt.AlignCenter)
            self.incidents_table.setItem(row, 6, status_item)
