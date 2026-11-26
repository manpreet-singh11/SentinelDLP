"""
Modern Cybersecurity / SOC Theme for SentinelDLP PySide6 GUI.
Provides dark-mode palettes, metric card styles, and high-contrast alert indicators.
"""

DARK_STYLE = """
QMainWindow, QWidget {
    background-color: #0f172a;
    color: #e2e8f0;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}

QTabWidget::pane {
    border: 1px solid #334155;
    background-color: #0f172a;
    border-radius: 4px;
}

QTabBar::tab {
    background-color: #1e293b;
    color: #94a3b8;
    padding: 10px 20px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: bold;
}

QTabBar::tab:selected {
    background-color: #2563eb;
    color: #ffffff;
}

QTabBar::tab:hover:!selected {
    background-color: #334155;
    color: #f1f5f9;
}

QTableWidget {
    background-color: #1e293b;
    border: 1px solid #334155;
    gridline-color: #334155;
    border-radius: 6px;
    color: #f8fafc;
    selection-background-color: #3b82f6;
    selection-color: #ffffff;
}

QTableWidget::item {
    padding: 6px;
}

QHeaderView::section {
    background-color: #0f172a;
    color: #94a3b8;
    padding: 8px;
    border: none;
    border-bottom: 2px solid #334155;
    font-weight: bold;
    text-transform: uppercase;
    font-size: 11px;
}

QPushButton {
    background-color: #2563eb;
    color: #ffffff;
    border: none;
    padding: 8px 16px;
    border-radius: 4px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #1d4ed8;
}

QPushButton:pressed {
    background-color: #1e40af;
}

QPushButton#btn-danger {
    background-color: #dc2626;
}

QPushButton#btn-danger:hover {
    background-color: #b91c1c;
}

QPushButton#btn-success {
    background-color: #16a34a;
}

QPushButton#btn-success:hover {
    background-color: #15803d;
}

QLineEdit, QComboBox, QTextEdit {
    background-color: #1e293b;
    border: 1px solid #475569;
    border-radius: 4px;
    padding: 6px 10px;
    color: #f8fafc;
}

QLineEdit:focus, QComboBox:focus, QTextEdit:focus {
    border: 1px solid #3b82f6;
}

QLabel#title {
    font-size: 18px;
    font-weight: bold;
    color: #f8fafc;
}

QLabel#subtitle {
    font-size: 12px;
    color: #94a3b8;
}

QFrame.card {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 12px;
}

QLabel.card-title {
    color: #94a3b8;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}

QLabel.card-value {
    color: #f8fafc;
    font-size: 24px;
    font-weight: bold;
}
"""

def get_severity_badge_color(severity: str) -> str:
    s = str(severity).upper()
    if s == "CRITICAL":
        return "#ef4444"
    elif s == "HIGH":
        return "#f97316"
    elif s == "MEDIUM":
        return "#eab308"
    return "#10b981"
