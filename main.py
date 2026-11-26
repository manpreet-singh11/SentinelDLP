#!/usr/bin/env python3
"""
SentinelDLP — Intelligent Secure File Transfer Monitoring, Data Loss Prevention & Digital Forensics Platform.
Master CLI Application Entry Point and Defensive Security Service Orchestrator.
"""
import os
import sys
import json
import time
import signal
import logging
import argparse
from typing import Optional

# Ensure project root is in python path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.event_bus import EventBus
from database.database import Database
from database.repositories import (
    EventRepository,
    IncidentRepository,
    AlertRepository,
    USBRepository,
    EvidenceRepository,
    SettingsRepository
)
from monitoring.usb_monitor import USBMonitor
from monitoring.process_tracker import ProcessTracker
from monitoring.filesystem_monitor import FileSystemMonitor
from monitoring.event_collector import EventCollector
from evidence.evidence_collector import EvidenceCollector
from evidence.incident_manager import IncidentManager
from alerts.alert_manager import AlertManager
from reports.report_generator import ForensicReportGenerator
from ml.model_manager import ModelManager
from simulation.simulator import SimulationEngine

# Configure robust logging via logging_config.json
def initialize_system_logging():
    """Initialize rotating log files for application, security, and error logs."""
    log_dir = os.path.join(PROJECT_ROOT, "logs")
    os.makedirs(log_dir, exist_ok=True)
    cfg_path = os.path.join(PROJECT_ROOT, "config", "logging_config.json")
    if os.path.exists(cfg_path):
        import logging.config
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                log_cfg = json.load(f)
            # Ensure handler file paths are absolute inside PROJECT_ROOT
            for handler in log_cfg.get("handlers", {}).values():
                if "filename" in handler:
                    raw_fn = handler["filename"].lstrip("./")
                    handler["filename"] = os.path.join(PROJECT_ROOT, raw_fn)
            logging.config.dictConfig(log_cfg)
            return logging.getLogger("SentinelDLP.Main")
        except Exception:
            pass

    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(logging.FileHandler(os.path.join(log_dir, "application.log"), encoding="utf-8"))
    except Exception:
        pass

    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers
    )
    return logging.getLogger("SentinelDLP.Main")

logger = initialize_system_logging()

def load_configuration(config_file: str = "config/settings.json") -> dict:
    """Load settings.json with graceful fallback."""
    cfg_path = os.path.join(PROJECT_ROOT, config_file)
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

            def _resolve_val(val):
                if isinstance(val, str) and (val.startswith("./") or val.startswith("../")):
                    return os.path.normpath(os.path.join(PROJECT_ROOT, val))
                if isinstance(val, list):
                    return [_resolve_val(item) for item in val]
                if isinstance(val, dict):
                    return {k: _resolve_val(v) for k, v in val.items()}
                return val

            return _resolve_val(cfg)
    logger.warning(f"Settings file {cfg_path} not found. Using default parameters.")
    return {}

def build_system_context(config: dict):
    """Instantiate and wire up all modular subsystem components."""
    db_path = os.path.join(PROJECT_ROOT, config.get("system", {}).get("db_path", "./data/sentineldlp.db"))
    db = Database(db_path)

    event_repo = EventRepository(db)
    incident_repo = IncidentRepository(db)
    alert_repo = AlertRepository(db)
    usb_repo = USBRepository(db)
    evidence_repo = EvidenceRepository(db)
    settings_repo = SettingsRepository(db)

    event_bus = EventBus()
    event_bus.start(num_workers=2)

    # ML Subsystem
    ml_manager = ModelManager(config)
    ml_manager.ensure_model_exists()

    # Evidence & Reports
    ev_collector = EvidenceCollector(config, evidence_repo)
    inc_manager = IncidentManager(incident_repo, event_repo, ev_collector)
    report_gen = ForensicReportGenerator(
        output_dir=os.path.join(PROJECT_ROOT, config.get("system", {}).get("reports_dir", "./reports_archive"))
    )

    # Alerts Subsystem
    alert_manager = AlertManager(config, alert_repo, event_bus, incident_repo=incident_repo)

    # Monitoring Subsystem
    usb_mon = USBMonitor(config, event_bus)
    proc_tracker = ProcessTracker()
    collector = EventCollector(
        config=config,
        event_bus=event_bus,
        event_repo=event_repo,
        process_tracker=proc_tracker,
        usb_monitor=usb_mon,
        ml_evaluator=ml_manager
    )

    fs_mon = FileSystemMonitor(config, event_bus)

    # Simulation Subsystem
    sim_base = os.path.join(PROJECT_ROOT, config.get("simulation", {}).get("base_dir", "./simulation_data"))
    simulator = SimulationEngine(
        event_collector=collector,
        usb_monitor=usb_mon,
        incident_manager=inc_manager,
        alert_manager=alert_manager,
        base_dir=sim_base
    )

    return {
        "db": db,
        "event_bus": event_bus,
        "event_repo": event_repo,
        "incident_repo": incident_repo,
        "alert_repo": alert_repo,
        "usb_repo": usb_repo,
        "evidence_repo": evidence_repo,
        "settings_repo": settings_repo,
        "ml_manager": ml_manager,
        "evidence_collector": ev_collector,
        "incident_manager": inc_manager,
        "report_generator": report_gen,
        "alert_manager": alert_manager,
        "usb_monitor": usb_mon,
        "process_tracker": proc_tracker,
        "event_collector": collector,
        "fs_monitor": fs_mon,
        "simulator": simulator
    }

def print_banner():
    banner = r"""
 ====================================================================================
   ___            _   _            _ ___  _     ___ 
  / __| ___ _ _  | |_(_)_ _  ___  | |   \| |   | _ \
  \__ \/ -_) ' \ |  _| | ' \/ -_) | | |) | |__ |  _/
  |___/\___|_||_| \__|_|_||_\___| |_|___/|____||_|  
  Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform
  Defensive Endpoint Security Subsystem • Version 1.0.0
 ====================================================================================
"""
    print(banner)

def run_cli_daemon(ctx):
    """Run persistent background monitoring daemon with live console streaming."""
    print_banner()
    logger.info("Starting SentinelDLP continuous defensive monitoring...")

    # Subscribe to processed security events for real-time console streaming
    def on_live_security_event(event):
        ts = time.strftime('%H:%M:%S', time.localtime(event.timestamp))
        reasons_str = ", ".join(event.detection_reasons[:2]) if event.detection_reasons else "Normal file activity"

        if event.risk_score >= 100:
            badge = "[CRITICAL THREAT 100]"
        elif event.severity.value == "CRITICAL":
            badge = "[CRITICAL]"
        elif event.severity.value == "HIGH":
            badge = "[HIGH RISK]"
        elif event.severity.value == "MEDIUM":
            badge = "[SUSPICIOUS]"
        else:
            badge = "[NORMAL]"

        print(f"[{ts}] {badge:<21} {event.filename:<28} | {event.event_type.value} -> {event.destination_type.value:<10} | Risk: {event.risk_score:>3}/100 | {reasons_str}")
        if event.risk_score >= 100:
            print(f"       >>> [!] CRITICAL THREAT 100 DETECTED: Forensic Evidence Sealed & Urgent Alert Handled!")

    ctx["event_bus"].subscribe("event:processed", on_live_security_event)

    # Start monitors
    ctx["usb_monitor"].start()
    ctx["fs_monitor"].start()

    print("[+] FileSystem Monitor active on configured directories.")
    print("[+] USB Device Monitor active on system drives.")
    print("[+] Asynchronous Event Correlation & Risk Pipeline online.")
    print("[+] SQLite Database (WAL mode) connection initialized.")
    print("[*] LIVE TELEMETRY STREAM ENGAGED — Any file modifications or copies will appear below.")
    print("[*] Press Ctrl+C to return to main menu or stop.\n")

    running = True
    def shutdown_handler(sig, frame):
        nonlocal running
        print("\n[!] Shutdown requested. Draining queues and stopping monitors...")
        running = False

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    try:
        while running:
            time.sleep(1)
    finally:
        ctx["fs_monitor"].stop()
        ctx["usb_monitor"].stop()
        ctx["event_bus"].stop()
        logger.info("SentinelDLP daemon shutdown completed cleanly.")

def run_simulation_cli(ctx, scenario_num: Optional[int] = None):
    """Run simulation scenarios via CLI."""
    print_banner()
    simulator = ctx["simulator"]

    if scenario_num:
        print(f"[*] Executing Single Scenario #{scenario_num}...")
        res = simulator.run_scenario(scenario_num)
        print(json.dumps(res, indent=2))
    else:
        print("[*] Executing Full 6-Scenario Automated Simulation Suite...")
        results = simulator.run_all_scenarios()
        print("\n======================= SIMULATION RESULTS SUMMARY =======================")
        for r in results:
            status = "✓ PASS" if r.get("pass") else "! REVIEW"
            print(f"[{status}] Scenario {r['scenario_number']}: {r['name']}")
            print(f"        Severity: {r['observed_severity']} | Risk Score: {r['risk_score']}/100 | Integrity: {r['integrity_status']}")
            if r.get("incident_id"):
                print(f"        Incident Created: {r['incident_id']}")
        print("==========================================================================")

def run_gui(ctx):
    """Launch the PySide6 graphical SOC operations console."""
    try:
        from PySide6.QtWidgets import QApplication
        try:
            from gui.neo import NeoMainWindow as MainWindow
        except Exception as _neo_err:
            logger.warning(f"Neo GUI could not be loaded ({_neo_err}), using classic GUI.")
            from gui.main_window import MainWindow

        app = QApplication(sys.argv)
        app.setApplicationName("SentinelDLP")

        window = MainWindow(
            db=ctx["db"],
            collector=ctx["event_collector"],
            usb_monitor=ctx["usb_monitor"],
            incident_manager=ctx["incident_manager"],
            alert_manager=ctx["alert_manager"],
            simulator=ctx["simulator"]
        )
        window.show()

        # Start monitors in background for live UI
        ctx["usb_monitor"].start()
        ctx["fs_monitor"].start()

        exit_code = app.exec()

        ctx["fs_monitor"].stop()
        ctx["usb_monitor"].stop()
        ctx["event_bus"].stop()
        sys.exit(exit_code)
    except Exception as e:
        logger.error(f"Failed to launch PySide6 GUI: {e}")
        print(f"\n[!] GUI failed to launch: {e}")
        print("[*] Falling back to CLI daemon mode...\n")
        run_cli_daemon(ctx)

def print_status(ctx):
    """Print system telemetry KPIs."""
    print_banner()
    stats = ctx["event_repo"].get_stats()
    incidents = ctx["incident_repo"].get_all()
    usb_sessions = ctx["usb_monitor"].get_all_active_sessions()

    print("--- SYSTEM TELEMETRY & INCIDENT STATUS ---")
    print(f"Total Monitored Events:       {stats.get('total_events', 0):,}")
    print(f"Critical Events:              {stats.get('critical_events', 0):,}")
    print(f"High-Risk Events:             {stats.get('high_events', 0):,}")
    print(f"Removable Storage Transfers:  {stats.get('usb_transfers', 0):,}")
    print(f"Sensitive Transfers Flagged:  {stats.get('sensitive_transfers', 0):,}")
    print(f"Cryptographic Tamper Errors:  {stats.get('integrity_mismatches', 0):,}")
    print(f"Active Incidents Count:       {len(incidents)}")
    print(f"Active USB Storage Sessions:  {len(usb_sessions)}")
    print("------------------------------------------")

def generate_report_cli(ctx, incident_id: str):
    """Generate forensic PDF report from CLI."""
    inc = ctx["incident_repo"].get_by_id(incident_id)
    if not inc:
        print(f"[!] Incident '{incident_id}' not found in database.")
        return

    events = ctx["event_repo"].get_by_incident(incident_id)
    path = ctx["report_generator"].generate_incident_report(inc, events)
    print(f"[✓] Forensic PDF report generated successfully: {path}")

def display_incidents_cli(ctx, incident_id: Optional[str] = None):
    """List or inspect incidents via CLI."""
    print_banner()
    if not incident_id:
        incidents = ctx["incident_repo"].get_all()
        if not incidents:
            print("[*] No security incidents recorded in database.")
            return

        print(f"=== RECORDED SECURITY INCIDENTS ({len(incidents)} TOTAL) ===")
        print(f"{'INCIDENT ID':<16} {'SEVERITY':<10} {'RISK':<8} {'STATUS':<15} {'USER':<10} {'FILES':<6} {'TITLE'}")
        print("-" * 95)
        for inc in incidents:
            inc_id = inc.get("id", "")
            sev = inc.get("severity", "")
            risk = f"{inc.get('risk_score', 0)}/100"
            status = inc.get("status", "")
            user = inc.get("user", "N/A")
            files = inc.get("affected_files_count", 1)
            title = inc.get("title", "")
            if len(title) > 42:
                title = title[:39] + "..."
            print(f"{inc_id:<16} {sev:<10} {risk:<8} {status:<15} {user:<10} {files:<6} {title}")
        print("-" * 95)
        print("Tip: Run 'sentineldlp incidents <INCIDENT_ID>' to inspect full forensic timeline & evidence.")
        print("     Run 'sentineldlp report <INCIDENT_ID>' to generate official forensic PDF report.\n")
    else:
        inc = ctx["incident_repo"].get_by_id(incident_id)
        if not inc:
            print(f"[!] Incident '{incident_id}' not found in database.")
            return

        events = ctx["event_repo"].get_by_incident(incident_id)
        print("================================ FORENSIC INCIDENT DOSSIER ================================")
        print(f" Incident ID:     {inc['id']}")
        print(f" Title:           {inc['title']}")
        print(f" Severity:        {inc['severity']}  (Risk Score: {inc['risk_score']}/100)")
        print(f" Status:          {inc['status']}")
        created_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(inc['created_at'])) if inc.get('created_at') else "N/A"
        print(f" Created At:      {created_str}")
        print(f" Attributed User: {inc.get('user', 'N/A')}")
        print(f" Source Path:     {inc.get('source', 'N/A')}")
        print(f" Destination:     {inc.get('destination', 'N/A')}")
        print(f" Affected Files:  {inc.get('affected_files_count', len(events))}")
        print(f" Vault Directory: {inc.get('evidence_path', 'N/A')}")

        reasons = inc.get("detection_reasons", [])
        if isinstance(reasons, str):
            try:
                reasons = json.loads(reasons)
            except Exception:
                reasons = [reasons]
        print("\n Detection Reasons & Risk Triggers:")
        for r in reasons:
            print(f"   • {r}")

        print(f"\n Associated Monitored Security Events ({len(events)}):")
        print(f"   {'TIMESTAMP':<20} {'EVENT':<10} {'FILENAME':<26} {'INTEGRITY':<12} {'DESTINATION'}")
        print("   " + "-" * 80)
        for ev in events:
            ts_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ev['timestamp']))
            fname = ev.get('filename', 'unknown')
            if len(fname) > 25:
                fname = fname[:22] + "..."
            etype = ev.get('event_type', 'EVENT')
            integ = ev.get('integrity_status', 'UNKNOWN')
            dtype = ev.get('destination_type', 'LOCAL')
            print(f"   {ts_str:<20} {etype:<10} {fname:<26} {integ:<12} {dtype}")

        vault_dir = inc.get('evidence_path')
        if vault_dir and os.path.exists(vault_dir):
            vfiles = sorted(os.listdir(vault_dir))
            print(f"\n Evidence Vault Sealed Contents ({len(vfiles)} items):")
            for vf in vfiles:
                vpath = os.path.join(vault_dir, vf)
                size = os.path.getsize(vpath) if os.path.isfile(vpath) else 0
                print(f"   [SEALED] {vf:<32} ({size:,} bytes)")
        print("===========================================================================================\n")

def configure_smtp_terminal(ctx):
    """Terminal interactive wizard to configure SMTP and test connection."""
    print("\n================ EMAIL ALERTS & SMTP CONFIGURATION WIZARD ================")
    cfg_path = os.path.join(PROJECT_ROOT, "config", "settings.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        cfg = {}

    alerts = cfg.get("alerts", {})

    print(f"Current Status: Email Alerts {'ENABLED' if alerts.get('email_enabled') else 'DISABLED'}")
    print(f"Current Host:   {alerts.get('smtp_host', 'smtp.gmail.com')}:{alerts.get('smtp_port', 587)}")
    print(f"Current User:   {alerts.get('smtp_user') or '(Not configured)'}")
    print(f"Threat 100:     Always Alert = {alerts.get('threat_100_bypass_cooldown', True)} | Only Alert 100 = {alerts.get('email_on_threat_100_only', False)}\n")

    enable_inp = input("Enable email alerts? (y/n, Enter to keep current): ").strip().lower()
    if enable_inp in ["y", "yes"]:
        alerts["email_enabled"] = True
    elif enable_inp in ["n", "no"]:
        alerts["email_enabled"] = False

    t100_inp = input("Send immediate email when Threat Risk = 100? (y/n, Enter to keep current): ").strip().lower()
    if t100_inp in ["y", "yes"]:
        alerts["threat_100_bypass_cooldown"] = True
    elif t100_inp in ["n", "no"]:
        alerts["threat_100_bypass_cooldown"] = False

    only100_inp = input("Only send emails on Threat 100 (silence lower alerts)? (y/n, Enter to keep current): ").strip().lower()
    if only100_inp in ["y", "yes"]:
        alerts["email_on_threat_100_only"] = True
    elif only100_inp in ["n", "no"]:
        alerts["email_on_threat_100_only"] = False

    host_inp = input(f"SMTP Host [{alerts.get('smtp_host', 'smtp.gmail.com')}]: ").strip()
    if host_inp:
        alerts["smtp_host"] = host_inp

    port_inp = input(f"SMTP Port [{alerts.get('smtp_port', 587)}]: ").strip()
    if port_inp.isdigit():
        alerts["smtp_port"] = int(port_inp)

    user_inp = input(f"SMTP Username / Email [{alerts.get('smtp_user', '')}]: ").strip()
    if user_inp:
        alerts["smtp_user"] = user_inp

    pass_inp = input("SMTP Password / App Password (Enter to keep current): ").strip()
    if pass_inp:
        alerts["smtp_pass"] = pass_inp

    from_inp = input(f"Sender Address [{alerts.get('alert_from', 'sentineldlp-alerts@corp.local')}]: ").strip()
    if from_inp:
        alerts["alert_from"] = from_inp

    to_inp = input(f"Recipient Email(s) [{', '.join(alerts.get('alert_to', ['soc-team@corp.local']))}]: ").strip()
    if to_inp:
        alerts["alert_to"] = [r.strip() for r in to_inp.split(",") if r.strip()]

    cfg["alerts"] = alerts
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    print("\n[✓] Settings saved to config/settings.json successfully.")

    test_now = input("\nWould you like to test the SMTP connection right now? (y/n): ").strip().lower()
    if test_now in ["y", "yes"]:
        from alerts.email_alert import EmailAlertService
        svc = EmailAlertService(cfg)
        print("[*] Testing SMTP connection and sending verification email...")
        ok, msg = svc.test_connection()
        if ok:
            print(f"[✓] SUCCESS: {msg}")
        else:
            print(f"[✗] FAILED: {msg}")

def run_interactive_terminal_menu(ctx):
    """User-friendly interactive terminal command center."""
    while True:
        print_banner()
        print(" [?] WHAT WOULD YOU LIKE TO DO? (Interactive Command Center)")
        print(" ------------------------------------------------------------------------------------")
        print("  [1] Start Live Monitoring (Live Stream of filesystem & USB changes in terminal)")
        print("  [2] Start Live Monitoring + Launch GUI Showcase (Full Defense & Showcase Mode)")
        print("  [3] Run Threat Attack Simulation (Scenarios 1-6: USB Exfiltration, Tampering, etc.)")
        print("  [4] Launch SOC Operations Dashboard GUI (Showcase live findings & evidence)")
        print("  [5] View System Telemetry & Incidents Status")
        print("  [6] Generate Forensic PDF Investigation Report")
        print("  [7] Configure Email Alerts & Test SMTP (Threat 100 Dispatch)")
        print("  [8] Run Automated Test Suite (pytest across 11 layers)")
        print("  [0] Exit")
        print(" ------------------------------------------------------------------------------------")

        try:
            choice = input("Select an option [0-8]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting SentinelDLP.")
            break

        if choice == "1":
            print("\n[*] Starting Live Monitoring in Terminal...")
            run_cli_daemon(ctx)
        elif choice == "2":
            print("\n[*] Engaging Live Monitoring and Launching PySide6 SOC Console...")
            ctx["usb_monitor"].start()
            ctx["fs_monitor"].start()
            try:
                run_gui(ctx)
            finally:
                ctx["fs_monitor"].stop()
                ctx["usb_monitor"].stop()
        elif choice == "3":
            print("\n--- THREAT ATTACK SIMULATOR ---")
            print("  [1] Normal File Activity (Low Risk)")
            print("  [2] Restricted Document Moved to Unapproved Folder (Medium Risk)")
            print("  [3] Confidential Exfiltration to USB Storage (High Risk)")
            print("  [4] Mass File Velocity Burst Anomaly (High Risk)")
            print("  [5] Cryptographic Tampering / SHA-256 Hash Mismatch (Critical Risk)")
            print("  [6] Multi-Vector Critical Exfiltration Incident (Threat 100)")
            print("  [A] Run All 6 Scenarios Sequentially")
            print("  [B] Back to Main Menu")
            scen_choice = input("Select scenario [1-6, A, B]: ").strip().upper()
            if scen_choice in ["1", "2", "3", "4", "5", "6"]:
                run_simulation_cli(ctx, int(scen_choice))
            elif scen_choice == "A":
                run_simulation_cli(ctx)
            input("\nPress Enter to return to menu...")
        elif choice == "4":
            print("\n[*] Launching PySide6 SOC Operations Dashboard...")
            run_gui(ctx)
        elif choice == "5":
            print_status(ctx)
            display_incidents_cli(ctx)
            input("\nPress Enter to return to menu...")
        elif choice == "6":
            display_incidents_cli(ctx)
            inc_id = input("\nEnter Incident ID to generate forensic PDF report (e.g., INC-2026-XXXX): ").strip()
            if inc_id:
                generate_report_cli(ctx, inc_id)
            input("\nPress Enter to return to menu...")
        elif choice == "7":
            configure_smtp_terminal(ctx)
            input("\nPress Enter to return to menu...")
        elif choice == "8":
            print("\n[*] Running Automated Pytest Suite across all 11 architectural layers...")
            import pytest
            pytest.main(["tests/", "-v"])
            input("\nPress Enter to return to menu...")
        elif choice == "0":
            print("\nExiting SentinelDLP. Defensive engine offline.")
            break
        else:
            print("\n[!] Invalid selection. Please enter a choice between 0 and 8.")
            time.sleep(1)

def main():
    parser = argparse.ArgumentParser(
        prog="sentineldlp",
        description="SentinelDLP — Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform"
    )
    # Global / Backward-compatible options
    parser.add_argument("--dashboard", action="store_true", help="Launch the PySide6 SOC graphical user interface")
    parser.add_argument("--simulation", nargs="?", const="all", help="Run simulation test scenarios (1-6, or 'all')")
    parser.add_argument("--train-model", action="store_true", help="Train baseline Machine Learning Isolation Forest model")
    parser.add_argument("--report", type=str, help="Generate PDF forensic investigation report for specified Incident ID")
    parser.add_argument("--status", action="store_true", help="Display current system telemetry and incident counts")
    parser.add_argument("--test", action="store_true", help="Run the automated test suite using pytest")

    # Command-based subparser interface: sentineldlp <command>
    subparsers = parser.add_subparsers(dest="subcommand", help="Operational Subcommands")

    # start
    p_start = subparsers.add_parser("start", help="Start continuous defensive monitoring engine")
    p_start.add_argument("-d", "--dashboard", action="store_true", help="Launch SOC UI alongside monitoring daemon")

    # simulate
    p_sim = subparsers.add_parser("simulate", help="Run simulated threat attack scenarios")
    p_sim.add_argument("scenario", nargs="?", default="all", help="Scenario number (1-6) or 'all'")

    # incidents
    p_inc = subparsers.add_parser("incidents", help="List or inspect security incidents and forensic vaults")
    p_inc.add_argument("incident_id", nargs="?", default=None, help="Optional Incident ID to inspect in detail")

    # report
    p_rep = subparsers.add_parser("report", help="Generate forensic PDF report for an incident")
    p_rep.add_argument("incident_id", type=str, help="Incident ID to compile into report")

    # train
    subparsers.add_parser("train", help="Train baseline Isolation Forest anomaly detection model")

    # status
    subparsers.add_parser("status", help="Print system telemetry and incident counts")

    # dashboard
    subparsers.add_parser("dashboard", help="Launch PySide6 SOC dashboard GUI")

    # test
    subparsers.add_parser("test", help="Run automated test suite (pytest)")

    args = parser.parse_args()

    # Direct test flag or subcommand
    if args.test or args.subcommand == "test":
        import pytest
        sys.exit(pytest.main(["tests/", "-v"]))

    config = load_configuration()
    ctx = build_system_context(config)

    # Route Subcommands
    if args.subcommand == "train" or args.train_model:
        print("[*] Training Isolation Forest behavioral model...")
        ctx["ml_manager"].ensure_model_exists()
        print("[✓] Model training completed successfully.")
        return

    if args.subcommand == "report":
        generate_report_cli(ctx, args.incident_id)
        return
    elif args.report:
        generate_report_cli(ctx, args.report)
        return

    if args.subcommand == "status" or args.status:
        print_status(ctx)
        return

    if args.subcommand == "incidents":
        display_incidents_cli(ctx, args.incident_id)
        return

    if args.subcommand == "simulate":
        scen = args.scenario
        if scen.isdigit():
            run_simulation_cli(ctx, int(scen))
        else:
            run_simulation_cli(ctx)
        return
    elif args.simulation:
        if args.simulation.isdigit():
            run_simulation_cli(ctx, int(args.simulation))
        else:
            run_simulation_cli(ctx)
        return

    if args.subcommand == "dashboard" or args.dashboard:
        run_gui(ctx)
        return

    if args.subcommand == "start":
        if getattr(args, "dashboard", False):
            run_gui(ctx)
        else:
            run_cli_daemon(ctx)
        return

    # Default if no arguments: Interactive terminal command center
    run_interactive_terminal_menu(ctx)

if __name__ == "__main__":
    main()
