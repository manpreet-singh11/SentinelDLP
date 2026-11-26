"""
GUI Package for SentinelDLP.
Contains PySide6 SOC monitoring console, dashboard, and investigation views.
"""
from .main_window import MainWindow as ClassicMainWindow
try:
    from .neo import NeoMainWindow
    MainWindow = NeoMainWindow
except ImportError:
    MainWindow = ClassicMainWindow
from .dashboard import DashboardView
from .events import EventsView
from .incidents import IncidentsView
from .evidence_viewer import EvidenceView
from .simulation_view import SimulationView
from .settings_view import SettingsView

__all__ = [
    "MainWindow",
    "DashboardView",
    "EventsView",
    "IncidentsView",
    "EvidenceView",
    "SimulationView",
    "SettingsView"
]
