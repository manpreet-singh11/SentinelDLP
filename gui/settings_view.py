"""
System Settings, Policy Configuration & SMTP Management View for SentinelDLP GUI.
Provides intuitive form controls for SMTP / Threat 100 email alerting and an advanced JSON editor.
"""
import json
import os
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTextEdit, QMessageBox, QGroupBox, QLineEdit,
    QCheckBox, QSpinBox, QFormLayout, QTabWidget, QScrollArea, QFrame
)
from PySide6.QtCore import Qt
from alerts.email_alert import EmailAlertService

class SettingsView(QWidget):
    """Configuration inspector, SMTP manager, and settings tab."""

    def __init__(self, config_path: str = "./config/settings.json", parent=None):
        super().__init__(parent)
        if not os.path.exists(config_path):
            proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            candidate = os.path.join(proj_root, "config", "settings.json")
            if os.path.exists(candidate):
                config_path = candidate
        self.config_path = os.path.abspath(config_path)
        self._init_ui()
        self.load_config()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(10)

        # Header
        title = QLabel("SentinelDLP System Settings & Alerting Management")
        title.setStyleSheet("font-size: 18px; font-weight: bold; color: #38bdf8;")
        subtitle = QLabel("Configure real-time monitoring rules, SMTP security alerts, Threat 100 triggers, and detection parameters.")
        subtitle.setStyleSheet("color: #94a3b8; font-size: 12px;")
        main_layout.addWidget(title)
        main_layout.addWidget(subtitle)

        # Tabs: 1. SMTP & Email Alerts | 2. Advanced JSON Config
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabBar::tab { font-size: 12px; padding: 8px 18px; }
            QTabWidget::pane { border: 1px solid #334155; }
        """)

        # ----------------- TAB 1: SMTP & Email Alerts -----------------
        smtp_tab = QWidget()
        smtp_scroll = QScrollArea()
        smtp_scroll.setWidgetResizable(True)
        smtp_scroll.setFrameShape(QFrame.NoFrame)
        smtp_container = QWidget()
        smtp_layout = QVBoxLayout(smtp_container)
        smtp_layout.setSpacing(14)
        smtp_layout.setContentsMargins(12, 12, 12, 12)

        # Group 1: Threat Trigger Policy
        trigger_box = QGroupBox("Security Alert Trigger Rules")
        trigger_box.setStyleSheet("QGroupBox { font-weight: bold; color: #38bdf8; border: 1px solid #334155; border-radius: 6px; margin-top: 10px; padding-top: 15px; } QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }")
        t_lay = QVBoxLayout(trigger_box)
        t_lay.setSpacing(8)

        self.chk_email_enabled = QCheckBox("Enable Automated Email Alerts (SMTP TLS)")
        self.chk_email_enabled.setStyleSheet("font-weight: 600; color: #f8fafc;")
        t_lay.addWidget(self.chk_email_enabled)

        self.chk_threat_100_bypass = QCheckBox("Urgent Trigger: Always Send Email Immediately on Threat 100 (Bypass Cooldown)")
        self.chk_threat_100_bypass.setChecked(True)
        self.chk_threat_100_bypass.setStyleSheet("color: #fca5a5;")
        t_lay.addWidget(self.chk_threat_100_bypass)

        self.chk_threat_100_only = QCheckBox("Strict Filter: Only Send Email for Threat 100 (Silence Low/Medium/High Events)")
        self.chk_threat_100_only.setStyleSheet("color: #cbd5e1;")
        t_lay.addWidget(self.chk_threat_100_only)

        smtp_layout.addWidget(trigger_box)

        # Group 2: SMTP Server & Credentials
        server_box = QGroupBox("SMTP Server & SOC Mailbox Configuration")
        server_box.setStyleSheet("QGroupBox { font-weight: bold; color: #38bdf8; border: 1px solid #334155; border-radius: 6px; margin-top: 10px; padding-top: 15px; } QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }")
        f_lay = QFormLayout(server_box)
        f_lay.setSpacing(10)
        f_lay.setLabelAlignment(Qt.AlignRight)

        self.txt_smtp_host = QLineEdit("smtp.gmail.com")
        f_lay.addRow("SMTP Server Host:", self.txt_smtp_host)

        port_layout = QHBoxLayout()
        self.spn_smtp_port = QSpinBox()
        self.spn_smtp_port.setRange(1, 65535)
        self.spn_smtp_port.setValue(587)
        port_layout.addWidget(self.spn_smtp_port)

        self.chk_smtp_tls = QCheckBox("Use TLS Encryption")
        self.chk_smtp_tls.setChecked(True)
        port_layout.addWidget(self.chk_smtp_tls)
        port_layout.addStretch()
        f_lay.addRow("Port & Security:", port_layout)

        self.txt_alert_from = QLineEdit("sentineldlp-alerts@corp.local")
        f_lay.addRow("Sender Address (From):", self.txt_alert_from)

        self.txt_alert_to = QLineEdit("soc-team@corp.local")
        self.txt_alert_to.setPlaceholderText("comma-separated recipient emails (e.g., analyst@corp.local, lead@corp.local)")
        f_lay.addRow("Recipient Address(es) (To):", self.txt_alert_to)

        self.txt_smtp_user = QLineEdit()
        self.txt_smtp_user.setPlaceholderText("your-email@gmail.com")
        f_lay.addRow("SMTP Username / Email:", self.txt_smtp_user)

        pass_row = QHBoxLayout()
        self.txt_smtp_pass = QLineEdit()
        self.txt_smtp_pass.setEchoMode(QLineEdit.Password)
        self.txt_smtp_pass.setPlaceholderText("16-character App Password")
        pass_row.addWidget(self.txt_smtp_pass)

        self.btn_toggle_pass = QPushButton("Show")
        self.btn_toggle_pass.setFixedWidth(60)
        self.btn_toggle_pass.clicked.connect(self._toggle_password_visibility)
        pass_row.addWidget(self.btn_toggle_pass)
        f_lay.addRow("SMTP Password / App Key:", pass_row)

        smtp_layout.addWidget(server_box)

        # Helper Callout
        help_card = QFrame()
        help_card.setStyleSheet("background-color: #1e293b; border-left: 4px solid #38bdf8; border-radius: 4px; padding: 10px;")
        help_lay = QVBoxLayout(help_card)
        help_lay.setContentsMargins(6, 6, 6, 6)
        help_txt = QLabel("<b>Tip for Gmail Users:</b> Do NOT use your regular Google account password. Navigate to your Google Account &rarr; Security &rarr; 2-Step Verification &rarr; <b>App Passwords</b>, generate a 16-character App Password, and paste it here.")
        help_txt.setStyleSheet("color: #cbd5e1; font-size: 11px;")
        help_txt.setWordWrap(True)
        help_lay.addWidget(help_txt)
        smtp_layout.addWidget(help_card)

        # Status Label
        self.lbl_smtp_status = QLabel("")
        self.lbl_smtp_status.setStyleSheet("font-size: 12px; font-weight: bold;")
        self.lbl_smtp_status.setWordWrap(True)
        smtp_layout.addWidget(self.lbl_smtp_status)

        # Buttons
        smtp_btn_bar = QHBoxLayout()
        self.btn_test_smtp = QPushButton("Test SMTP Connection")
        self.btn_test_smtp.setStyleSheet("background-color: #0284c7; color: white; padding: 8px 16px; border-radius: 4px; font-weight: bold;")
        self.btn_test_smtp.clicked.connect(self.test_smtp_connection)
        smtp_btn_bar.addWidget(self.btn_test_smtp)

        self.btn_save_smtp = QPushButton("Save Email Alert Settings")
        self.btn_save_smtp.setObjectName("btn-success")
        self.btn_save_smtp.setStyleSheet("background-color: #16a34a; color: white; padding: 8px 16px; border-radius: 4px; font-weight: bold;")
        self.btn_save_smtp.clicked.connect(self.save_smtp_settings)
        smtp_btn_bar.addWidget(self.btn_save_smtp)
        smtp_btn_bar.addStretch()

        smtp_layout.addLayout(smtp_btn_bar)
        smtp_layout.addStretch()

        smtp_scroll.setWidget(smtp_container)
        tab1_layout = QVBoxLayout(smtp_tab)
        tab1_layout.setContentsMargins(0, 0, 0, 0)
        tab1_layout.addWidget(smtp_scroll)
        self.tabs.addTab(smtp_tab, "Email Alerts & SMTP Configuration")

        # ----------------- TAB 2: Advanced JSON Config -----------------
        raw_tab = QWidget()
        raw_layout = QVBoxLayout(raw_tab)
        raw_layout.setContentsMargins(12, 12, 12, 12)
        raw_layout.setSpacing(10)

        raw_hint = QLabel("Direct JSON editor for detection policies, behavioral windows, risk scoring weights, and path mappings.")
        raw_hint.setStyleSheet("color: #94a3b8; font-size: 11px;")
        raw_layout.addWidget(raw_hint)

        self.editor = QTextEdit()
        self.editor.setStyleSheet("font-family: 'Consolas', 'Courier New', monospace; font-size: 11px; background-color: #1e293b; color: #f8fafc;")
        raw_layout.addWidget(self.editor)

        raw_btn_bar = QHBoxLayout()
        reload_btn = QPushButton("Reload From Disk")
        reload_btn.clicked.connect(self.load_config)
        raw_btn_bar.addWidget(reload_btn)

        save_raw_btn = QPushButton("Save Full Configuration")
        save_raw_btn.setObjectName("btn-success")
        save_raw_btn.setStyleSheet("background-color: #16a34a; color: white; padding: 6px 14px; border-radius: 4px; font-weight: bold;")
        save_raw_btn.clicked.connect(self.save_raw_config)
        raw_btn_bar.addWidget(save_raw_btn)
        raw_btn_bar.addStretch()

        raw_layout.addLayout(raw_btn_bar)
        self.tabs.addTab(raw_tab, "Advanced JSON Config")

        main_layout.addWidget(self.tabs)

    def _toggle_password_visibility(self):
        if self.txt_smtp_pass.echoMode() == QLineEdit.Password:
            self.txt_smtp_pass.setEchoMode(QLineEdit.Normal)
            self.btn_toggle_pass.setText("Hide")
        else:
            self.txt_smtp_pass.setEchoMode(QLineEdit.Password)
            self.btn_toggle_pass.setText("Show")

    def load_config(self):
        """Load settings from settings.json and populate both GUI forms and raw JSON editor."""
        if not os.path.exists(self.config_path):
            self.editor.setPlainText("{\n  \"error\": \"settings.json not found\"\n}")
            return

        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                content = f.read()
            self.editor.setPlainText(content)

            cfg = json.loads(content)
            alerts = cfg.get("alerts", {})

            # Populate SMTP fields
            self.chk_email_enabled.setChecked(alerts.get("email_enabled", False))
            self.chk_threat_100_bypass.setChecked(alerts.get("threat_100_bypass_cooldown", True))
            self.chk_threat_100_only.setChecked(alerts.get("email_on_threat_100_only", False))
            self.txt_smtp_host.setText(str(alerts.get("smtp_host", "smtp.gmail.com")))
            self.spn_smtp_port.setValue(int(alerts.get("smtp_port", 587)))
            self.chk_smtp_tls.setChecked(alerts.get("smtp_use_tls", True))
            self.txt_alert_from.setText(str(alerts.get("alert_from", "sentineldlp-alerts@corp.local")))

            recips = alerts.get("alert_to", ["soc-team@corp.local"])
            self.txt_alert_to.setText(", ".join(recips) if isinstance(recips, list) else str(recips))

            self.txt_smtp_user.setText(str(alerts.get("smtp_user", "")))
            self.txt_smtp_pass.setText(str(alerts.get("smtp_pass", "")))

            self.lbl_smtp_status.setText("")
        except Exception as e:
            QMessageBox.critical(self, "Load Error", f"Failed to load configuration: {e}")

    def save_smtp_settings(self):
        """Update alerts section in settings.json from the form fields."""
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)

            if "alerts" not in cfg:
                cfg["alerts"] = {}

            recipients_raw = self.txt_alert_to.text().strip()
            recipients = [r.strip() for r in recipients_raw.split(",") if r.strip()]

            cfg["alerts"]["email_enabled"] = self.chk_email_enabled.isChecked()
            cfg["alerts"]["threat_100_bypass_cooldown"] = self.chk_threat_100_bypass.isChecked()
            cfg["alerts"]["email_on_threat_100_only"] = self.chk_threat_100_only.isChecked()
            cfg["alerts"]["smtp_host"] = self.txt_smtp_host.text().strip()
            cfg["alerts"]["smtp_port"] = self.spn_smtp_port.value()
            cfg["alerts"]["smtp_use_tls"] = self.chk_smtp_tls.isChecked()
            cfg["alerts"]["alert_from"] = self.txt_alert_from.text().strip()
            cfg["alerts"]["alert_to"] = recipients
            cfg["alerts"]["smtp_user"] = self.txt_smtp_user.text().strip()
            cfg["alerts"]["smtp_pass"] = self.txt_smtp_pass.text().strip()

            formatted = json.dumps(cfg, indent=2)
            with open(self.config_path, "w", encoding="utf-8") as f:
                f.write(formatted)

            self.editor.setPlainText(formatted)
            self.lbl_smtp_status.setStyleSheet("color: #4ade80;")
            self.lbl_smtp_status.setText("✓ Email alert and SMTP configuration saved successfully!")
            QMessageBox.information(self, "Settings Saved", "SMTP settings have been updated and saved to disk.")
        except Exception as e:
            self.lbl_smtp_status.setStyleSheet("color: #f87171;")
            self.lbl_smtp_status.setText(f"Error saving settings: {e}")
            QMessageBox.critical(self, "Save Error", f"Failed to save settings: {e}")

    def test_smtp_connection(self):
        """Perform a live test of the SMTP parameters entered in the form."""
        user = self.txt_smtp_user.text().strip()
        pwd = self.txt_smtp_pass.text().strip()
        host = self.txt_smtp_host.text().strip()
        port = self.spn_smtp_port.value()
        tls = self.chk_smtp_tls.isChecked()
        alert_from = self.txt_alert_from.text().strip()
        recipients_raw = self.txt_alert_to.text().strip()
        recipients = [r.strip() for r in recipients_raw.split(",") if r.strip()]

        if not user or not pwd:
            self.lbl_smtp_status.setStyleSheet("color: #fca5a5;")
            self.lbl_smtp_status.setText("⚠ Please enter both SMTP Username and Password before testing.")
            QMessageBox.warning(self, "Missing Credentials", "Please enter your SMTP Username and Password/App Key.")
            return

        mock_config = {
            "alerts": {
                "email_enabled": True,
                "smtp_host": host,
                "smtp_port": port,
                "smtp_use_tls": tls,
                "smtp_user": user,
                "smtp_pass": pwd,
                "alert_from": alert_from,
                "alert_to": recipients
            }
        }

        self.lbl_smtp_status.setStyleSheet("color: #38bdf8;")
        self.lbl_smtp_status.setText("Testing SMTP connection... Please wait.")
        self.repaint()

        service = EmailAlertService(mock_config)
        success, message = service.test_connection()

        if success:
            self.lbl_smtp_status.setStyleSheet("color: #4ade80;")
            self.lbl_smtp_status.setText(f"✓ {message}")
            QMessageBox.information(self, "Connection Verified", message)
        else:
            self.lbl_smtp_status.setStyleSheet("color: #f87171;")
            self.lbl_smtp_status.setText(f"✗ {message}")
            QMessageBox.critical(self, "Connection Failed", message)

    def save_raw_config(self):
        """Save the raw JSON editor content to disk."""
        text = self.editor.toPlainText()
        try:
            parsed = json.loads(text)
            formatted = json.dumps(parsed, indent=2)
            with open(self.config_path, "w", encoding="utf-8") as f:
                f.write(formatted)
            self.editor.setPlainText(formatted)
            self.load_config()  # Refresh form
            QMessageBox.information(self, "Saved", "Full JSON configuration updated and saved successfully.")
        except json.JSONDecodeError as e:
            QMessageBox.critical(self, "Invalid JSON", f"Syntax error in JSON configuration:\n{e}")
        except Exception as e:
            QMessageBox.critical(self, "Save Error", f"Failed to write configuration: {e}")
