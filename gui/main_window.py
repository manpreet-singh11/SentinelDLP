"""
Main SOC Management Console Window for SentinelDLP.
Integrates operational tabs: Dashboard, Live Monitor, Incidents, Evidence Vault, Simulation Center, and Settings.
"""
import sys
from PySide6.QtWidgets import (
    QMainWindow, QTabWidget, QStatusBar, QLabel, QWidget, QVBoxLayout
)
from PySide6.QtCore import QTimer

from database.database import Database
from monitoring.usb_monitor import USBMonitor
from monitoring.event_collector import EventCollector
from evidence.incident_manager import IncidentManager
from alerts.alert_manager import AlertManager
from simulation.simulator import SimulationEngine

from .theme import DARK_STYLE
from .dashboard import DashboardView
from .events import EventsView
from .incidents import IncidentsView
from .evidence_viewer import EvidenceView
from .simulation_view import SimulationView
from .settings_view import SettingsView

class MainWindow(QMainWindow):
    """SentinelDLP Primary SOC Operations Console."""

    def __init__(
        self,
        db: Database,
        collector: EventCollector,
        usb_monitor: USBMonitor,
        incident_manager: IncidentManager,
        alert_manager: AlertManager,
        simulator: SimulationEngine
    ):
        super().__init__()
        self.db = db
        self.collector = collector
        self.usb_monitor = usb_monitor
        self.incident_manager = incident_manager
        self.alert_manager = alert_manager
        self.simulator = simulator

        self.setWindowTitle("SentinelDLP — Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform")
        self.resize(1200, 780)
        self.setStyleSheet(DARK_STYLE)

        self._init_tabs()
        self._init_status_bar()

        # Background refresh timer
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.on_periodic_refresh)
        self.refresh_timer.start(5000)  # Auto-refresh telemetry every 5 seconds

    def _init_tabs(self):
        self.tabs = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.North)

        self.dashboard_tab = DashboardView(self.db)
        self.events_tab = EventsView(self.db)
        self.incidents_tab = IncidentsView(self.db)
        self.evidence_tab = EvidenceView(self.db)
        self.simulation_tab = SimulationView(self.simulator)
        self.settings_tab = SettingsView()

        self.tabs.addTab(self.dashboard_tab, "Dashboard Overview")
        self.tabs.addTab(self.events_tab, "Live Event Monitor")
        self.tabs.addTab(self.incidents_tab, "Incident Management")
        self.tabs.addTab(self.evidence_tab, "Forensic Evidence & Vault")
        self.tabs.addTab(self.simulation_tab, "Simulation Center")
        self.tabs.addTab(self.settings_tab, "Policies & Settings")

        self.setCentralWidget(self.tabs)

    def _init_status_bar(self):
        self.status = QStatusBar()
        self.setStatusBar(self.status)

        self.lbl_platform = QLabel(f"Platform: {sys.platform.upper()} Adapter Active")
        self.lbl_platform.setStyleSheet("color: #38bdf8; font-weight: bold; margin-right: 15px;")
        self.status.addPermanentWidget(self.lbl_platform)

        self.lbl_db = QLabel("Database: SQLite WAL Mode Online")
        self.lbl_db.setStyleSheet("color: #10b981; font-weight: bold; margin-right: 15px;")
        self.status.addPermanentWidget(self.lbl_db)

        self.lbl_mode = QLabel("Status: Defensive Monitoring Active")
        self.lbl_mode.setStyleSheet("color: #a855f7; font-weight: bold; margin-right: 15px;")
        self.status.addPermanentWidget(self.lbl_mode)

        self.status.showMessage("SentinelDLP System Operational. Continuous endpoint monitoring engaged.")

    def on_periodic_refresh(self):
        """Periodic background refresh of dashboard and active views."""
        current_idx = self.tabs.currentIndex()
        if current_idx == 0:
            self.dashboard_tab.refresh_data()
        elif current_idx == 1:
            self.events_tab.refresh_events()
