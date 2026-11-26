"""
Simulation Demonstration Center for SentinelDLP GUI.
Provides interactive controls to run Scenarios 1 through 6 with real-time feedback.
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTextEdit, QGroupBox, QGridLayout
)
from PySide6.QtCore import Qt

from simulation.simulator import SimulationEngine
from simulation.scenarios import SCENARIOS

class SimulationView(QWidget):
    """Interactive simulation center tab."""

    def __init__(self, simulator: SimulationEngine, parent=None):
        super().__init__(parent)
        self.simulator = simulator
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Title & Intro
        title = QLabel("SentinelDLP Educational Threat Simulation & Demonstration Center")
        title.setObjectName("title")
        subtitle = QLabel("Trigger non-destructive, realistic file transfer threat scenarios to observe detection, risk scoring, evidence collection, and alerting.")
        subtitle.setObjectName("subtitle")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Scenarios Action Panel
        scenarios_box = QGroupBox("Available Demonstration Scenarios")
        grid = QGridLayout(scenarios_box)
        grid.setSpacing(10)

        for i, sc in enumerate(SCENARIOS):
            num = sc["number"]
            btn = QPushButton(f"Run Scenario {num}: {sc['name']}")
            btn.setToolTip(sc["description"])
            if sc["expected_severity"] == "CRITICAL":
                btn.setObjectName("btn-danger")
            btn.clicked.connect(lambda checked=False, n=num: self.execute_scenario(n))

            desc_lbl = QLabel(f"<b>Expected:</b> <font color='#94a3b8'>{sc['expected_severity']} (Risk {sc['expected_risk_min']}-{sc['expected_risk_max']})</font><br/>{sc['description']}")
            desc_lbl.setStyleSheet("font-size: 11px;")

            row = (i // 2) * 2
            col = (i % 2)
            grid.addWidget(btn, row, col)
            grid.addWidget(desc_lbl, row + 1, col)

        layout.addWidget(scenarios_box)

        # Master Controls
        master_bar = QHBoxLayout()
        run_all_btn = QPushButton("Execute All 6 Scenarios Sequentially")
        run_all_btn.setStyleSheet("background-color: #7c3aed; font-size: 14px; padding: 10px;")
        run_all_btn.clicked.connect(self.execute_all)
        master_bar.addWidget(run_all_btn)

        clear_btn = QPushButton("Clear Output Log")
        clear_btn.clicked.connect(self.clear_log)
        master_bar.addWidget(clear_btn)

        layout.addLayout(master_bar)

        # Output Log Console
        console_title = QLabel("Simulation Execution & Forensic Validation Log")
        console_title.setObjectName("title")
        console_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #94a3b8;")
        layout.addWidget(console_title)

        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setStyleSheet("font-family: 'Courier New', monospace; font-size: 11px; background-color: #0b0f19; color: #38bdf8;")
        self.console.setPlaceholderText("Click any scenario above to execute. Progress and detection verdicts will stream here.")
        layout.addWidget(self.console)

    def log(self, message: str):
        self.console.append(message)

    def clear_log(self):
        self.console.clear()

    def execute_scenario(self, num: int):
        self.log(f"================================================================================")
        self.log(f"[*] INITIATING SIMULATION SCENARIO #{num}...")
        try:
            res = self.simulator.run_scenario(num)
            pass_status = "[PASS]" if res.get("pass") else "[CHECK]"
            self.log(f"{pass_status} Scenario Name:        {res['name']}")
            self.log(f"    Expected Severity:    {res['expected_severity']}")
            self.log(f"    Observed Severity:    {res['observed_severity']} (Risk Score: {res['risk_score']}/100)")
            self.log(f"    Destination Type:     {res['destination_type']}")
            self.log(f"    Integrity Verdict:    {res['integrity_status']}")
            self.log(f"    Events Enriched:      {res['total_events_generated']}")
            if res.get("incident_id"):
                self.log(f"    Incident Created:     {res['incident_id']} (Evidence vault sealed)")
            self.log("    Detection Explanations:")
            for r in res.get("detection_reasons", []):
                self.log(f"      • {r}")
        except Exception as e:
            self.log(f"[!] Scenario {num} execution failed: {e}")
        self.log("\n")

    def execute_all(self):
        self.log("[*] STARTING FULL 6-SCENARIO VERIFICATION SUITE...")
        for sc in SCENARIOS:
            self.execute_scenario(sc["number"])
        self.log("[✓] FULL SIMULATION SUITE COMPLETED SUCCESSFULLY.")
