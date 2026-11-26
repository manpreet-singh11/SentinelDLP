# SentinelDLP — Complete Project Testing & Verification Guide

This guide provides exhaustive, step-by-step instructions to test **SentinelDLP** and all its features, including automated unit and integration tests, threat simulations, real-time filesystem and USB monitoring, digital forensics evidence vaults, PDF report generation, machine learning anomaly detection, email alerts, and the PySide6 SOC operations dashboard.

---

## Table of Contents

1. [Environment & Prerequisites](#1-environment--prerequisites)
2. [Quick Health Check & Automated Test Suite (19 Tests)](#2-quick-health-check--automated-test-suite-19-tests)
3. [Testing Built-in Threat Simulation Scenarios (Scenarios 1–6)](#3-testing-built-in-threat-simulation-scenarios-scenarios-16)
4. [Testing Real-Time Host Monitoring & Live Telemetry](#4-testing-real-time-host-monitoring--live-telemetry)
5. [Testing Sensitive Data Discovery & Content Masking (DLP Rules)](#5-testing-sensitive-data-discovery--content-masking-dlp-rules)
6. [Testing Cryptographic Integrity & Tamper Detection (SHA-256)](#6-testing-cryptographic-integrity--tamper-detection-sha-256)
7. [Testing Machine Learning Anomaly Detection (Isolation Forest)](#7-testing-machine-learning-anomaly-detection-isolation-forest)
8. [Testing Incident Management & Forensic Dossier Inspection](#8-testing-incident-management--forensic-dossier-inspection)
9. [Testing Forensic Evidence Vaults & Manifest Verification](#9-testing-forensic-evidence-vaults--manifest-verification)
10. [Testing Forensic PDF Investigation Report Generation](#10-testing-forensic-pdf-investigation-report-generation)
11. [Testing Email Alerting (Simulated & Live SMTP TLS)](#11-testing-email-alerting-simulated--live-smtp-tls)
12. [Testing Security Operations Center (SOC) Graphical Dashboard (PySide6)](#12-testing-security-operations-center-soc-graphical-dashboard-pyside6)
13. [Testing Telemetry & Status Reporting](#13-testing-telemetry--status-reporting)
14. [Troubleshooting & Resetting Test Environments](#14-troubleshooting--resetting-test-environments)

---

## 1. Environment & Prerequisites

### Working Directory
Open a terminal and navigate to the SentinelDLP project directory:
```bash
cd /home/mp/Desktop/SentinelDLP
```

### Python Runtime & Dependencies
Ensure Python 3.11+ is active and all required libraries are installed:
```bash
python3 --version
# Test required package imports
python3 -c "import watchdog, psutil, reportlab, sklearn, pandas, numpy, PySide6, pytest; print('✓ All required modules are available.')"
```

### CLI Command Formats
You can run commands using either the root wrapper script or standard python:
- `./sentineldlp <command>`
- `python3 main.py <command>`
- `python3 main.py --<flag>`

---

## 2. Quick Health Check & Automated Test Suite (19 Tests)

SentinelDLP contains 19 automated tests verifying all 11 architectural layers:

### Run the full test suite
```bash
pytest -v
# or
./sentineldlp test
# or
python3 main.py --test
```

### Expected Output
All 19 tests across 11 test modules must pass:
```text
tests/test_alerts.py::test_alert_templates PASSED                        [  5%]
tests/test_alerts.py::test_alert_manager_deduplication_and_cooldown PASSED [ 10%]
tests/test_classifier.py::test_file_classifier_patterns PASSED           [ 15%]
tests/test_database.py::test_database_crud_operations PASSED             [ 21%]
tests/test_evidence.py::test_forensic_timeline PASSED                    [ 26%]
tests/test_evidence.py::test_evidence_collector_package_generation PASSED [ 31%]
tests/test_evidence.py::test_pdf_report_generator PASSED                 [ 36%]
tests/test_hashing.py::test_calculate_bytes_hash PASSED                  [ 42%]
tests/test_hashing.py::test_file_hashing_and_dual PASSED                 [ 47%]
tests/test_hashing.py::test_integrity_checker_match_and_mismatch PASSED  [ 52%]
tests/test_ml.py::test_feature_extractor PASSED                          [ 57%]
tests/test_ml.py::test_ml_train_predict_and_manager PASSED               [ 63%]
tests/test_monitoring.py::test_process_tracker PASSED                    [ 68%]
tests/test_monitoring.py::test_usb_monitor_and_session PASSED            [ 73%]
tests/test_monitoring.py::test_event_collector_pipeline PASSED           [ 78%]
tests/test_policy.py::test_policy_and_rules_evaluation PASSED            [ 84%]
tests/test_risk_engine.py::test_risk_scoring_engine PASSED               [ 89%]
tests/test_sensitive_detector.py::test_sensitive_data_detector PASSED    [ 94%]
tests/test_simulation.py::test_simulation_scenarios PASSED               [100%]

============================== 19 passed in ~4s ==============================
```

---

## 3. Testing Built-in Threat Simulation Scenarios (Scenarios 1–6)

SentinelDLP includes 6 non-destructive simulation scenarios that test the entire detection, risk scoring, evidence collection, and alerting pipeline against synthetic data.

### Step 3.1: Run All 6 Scenarios Simultaneously
```bash
./sentineldlp simulate
```

**Expected Summary**:
```text
======================= SIMULATION RESULTS SUMMARY =======================
[✓ PASS] Scenario 1: Normal File Activity
        Severity: LOW | Risk Score: 15/100 | Integrity: MATCH
[✓ PASS] Scenario 2: Restricted Document Access & Movement
        Severity: HIGH | Risk Score: 60/100 | Integrity: MATCH
[✓ PASS] Scenario 3: Confidential Exfiltration to USB
        Severity: CRITICAL | Risk Score: 100/100 | Integrity: MATCH
        Incident Created: INC-2026-XXXX
[✓ PASS] Scenario 4: Mass File Velocity Anomaly
        Severity: HIGH | Risk Score: 60/100 | Integrity: MATCH
[✓ PASS] Scenario 5: Cryptographic Integrity Failure / Tampering
        Severity: CRITICAL | Risk Score: 100/100 | Integrity: MISMATCH
        Incident Created: INC-2026-YYYY
[✓ PASS] Scenario 6: Multi-Vector Critical Exfiltration Incident
        Severity: CRITICAL | Risk Score: 100/100 | Integrity: MATCH
        Incident Created: INC-2026-ZZZZ
==========================================================================
```

### Step 3.2: Test Individual Scenarios
You can run any scenario individually to inspect its detailed JSON response:

- **Scenario 1 (Normal Activity)**:
  ```bash
  ./sentineldlp simulate 1
  ```
  *Feature Tested*: Verifies benign operations (`public_announcement.txt`) stay at LOW severity with no unnecessary alert or incident creation.

- **Scenario 2 (Restricted Document Access)**:
  ```bash
  ./sentineldlp simulate 2
  ```
  *Feature Tested*: Verifies high-sensitivity policy detection when a restricted merger document is copied to an unapproved directory.

- **Scenario 3 (USB Exfiltration)**:
  ```bash
  ./sentineldlp simulate 3
  ```
  *Feature Tested*: Verifies simulated USB mount detection, removable storage destination classification, CRITICAL severity, and automated incident creation.

- **Scenario 4 (Mass Velocity Anomaly)**:
  ```bash
  ./sentineldlp simulate 4
  ```
  *Feature Tested*: Verifies sliding-window behavioral velocity tracking (18 files rapidly copied in a burst), triggering mass transfer detection reasons.

- **Scenario 5 (Integrity Failure / Tamper Detection)**:
  ```bash
  ./sentineldlp simulate 5
  ```
  *Feature Tested*: Verifies dual SHA-256 pre- and post-transfer verification. The engine detects altered payload content and flags `INTEGRITY VIOLATION / TAMPERING DETECTED!`.

- **Scenario 6 (Multi-Vector Exfiltration Incident)**:
  ```bash
  ./sentineldlp simulate 6
  ```
  *Feature Tested*: Combines multiple attack vectors: private cloud keys (`.pem`), database master credentials (`.txt`), removable storage (USB), burst velocity, and after-hours operation. Generates a sealed forensic vault.

---

## 4. Testing Real-Time Host Monitoring & Live Telemetry

SentinelDLP features continuous asynchronous filesystem monitoring via `watchdog` and removable device monitoring via `psutil`.

### Step 4.1: Start the Monitoring Daemon
Open Terminal 1:
```bash
cd /home/mp/Desktop/SentinelDLP
./sentineldlp start
```
You should see:
```text
[+] FileSystem Monitor active on configured directories.
[+] USB Device Monitor active on system drives.
[+] Asynchronous Event Correlation & Risk Pipeline online.
[+] SQLite Database (WAL mode) connection initialized.
[*] Press Ctrl+C to stop.
```

### Step 4.2: Trigger Live File Events
Open Terminal 2 and perform file operations in the watched directory:
```bash
# 1. Benign file creation
echo "Quarterly team sync notes" > /home/mp/Desktop/SentinelDLP/simulation_data/watched_folder/test_note.txt
```
*Observe in Terminal 1*: A real-time log will record the file creation event with `PUBLIC` or `INTERNAL` classification and `LOW` risk.

```bash
# 2. Sensitive file exfiltration test
cat << 'EOF' > /home/mp/Desktop/SentinelDLP/simulation_data/watched_folder/confidential_payroll.csv
employee_id,name,salary,ssn
101,John Doe,$145000,000-12-3456
102,Jane Smith,$182000,000-65-4321
EOF
```
*Observe in Terminal 1*: The classifier detects the sensitive keywords and flags the event with elevated risk.

### Step 4.3: Clean Up Daemon
In Terminal 1, press `Ctrl+C` to test the graceful shutdown handler, ensuring worker queues drain and database connections close cleanly.

---

## 5. Testing Sensitive Data Discovery & Content Masking (DLP Rules)

SentinelDLP inspects text files up to 2 MB for regex matches (emails, credit cards, API keys, private keys, passwords) and masks them to protect privacy.

### Step 5.1: Run the Sensitive Data Detector Unit Test
```bash
pytest tests/test_sensitive_detector.py -v
```

### Step 5.2: Test Content Inspection Manually via Python CLI
Run this one-liner to see the regex detector and Luhn validator in action:
```bash
python3 -c '
from detection.sensitive_data_detector import SensitiveDataDetector
detector = SensitiveDataDetector()

test_text = """
Contact: admin@corporation.com
Stripe API Key: sk_live_EXAMPLE_REDACTED_KEY_000
Fake Card (Luhn Valid): 4532015112830366
Private Key: -----BEGIN RSA PRIVATE KEY-----
"""

results = detector.scan_text(test_text)
print("Found patterns:", results["patterns_found"])
print("Masked snippet:\n", detector.mask_sensitive_text(test_text))
'
```
*Expected Result*: Identifies the email, API key, valid card number, and private key, while masking values (`a***@corporation.com`, `sk_live_***`, `****-****-****-0366`).

---

## 6. Testing Cryptographic Integrity & Tamper Detection (SHA-256)

SentinelDLP verifies file integrity by streaming files in 64 KB chunks and calculating pre- and post-transfer digests.

### Step 6.1: Run the Cryptographic Hashing Unit Test
```bash
pytest tests/test_hashing.py -v
```

### Step 6.2: Manual Tamper Verification Test
Run a script that demonstrates tamper detection:
```bash
python3 -c '
import tempfile, os
from integrity.hashing import calculate_dual_hashes
from integrity.integrity_checker import IntegrityChecker

with tempfile.TemporaryDirectory() as tmp:
    src = os.path.join(tmp, "source.bin")
    dst = os.path.join(tmp, "dest.bin")
    
    with open(src, "wb") as f:
        f.write(b"Original confidential document payload 12345")
    with open(dst, "wb") as f:
        f.write(b"Original confidential document payload 12345 - MODIFIED!")
        
    src_h = calculate_dual_hashes(src)
    dst_h = calculate_dual_hashes(dst)
    
    status, reason = IntegrityChecker.verify_transfer(src_h["sha256"], dst_h["sha256"])
    print(f"Status: {status.value}")
    print(f"Reason: {reason}")
    assert status.value == "MISMATCH"
    print("✓ Tamper detection verified!")
'
```

---

## 7. Testing Machine Learning Anomaly Detection (Isolation Forest)

SentinelDLP includes an unsupervised `IsolationForest` model that vectorizes 8 numerical features (`size_bytes`, `dest_code`, `sens_code`, `hour`, `is_after_hours`, `fpm`, `is_mass_transfer`, `pattern_count`).

### Step 7.1: Run the Machine Learning Unit Tests
```bash
pytest tests/test_ml.py -v
```

### Step 7.2: Train / Retrain the Model
Execute the CLI training command:
```bash
./sentineldlp train
# or
python3 main.py --train-model
```
*Expected Output*:
```text
[*] Training Isolation Forest behavioral model...
[✓] Model training completed successfully.
```
*Verify generated model files*:
```bash
ls -la models/
# Should display isolation_forest.joblib and scaler.joblib
```

---

## 8. Testing Incident Management & Forensic Dossier Inspection

### Step 8.1: List All Security Incidents
```bash
./sentineldlp incidents
```
Displays an overview table of all recorded incidents with ID, severity, risk score, status, user, and affected file count.

### Step 8.2: Inspect a Detailed Forensic Incident Dossier
Pick any incident ID listed from the command above (e.g., `INC-2026-EF61` or `INC-2026-DC23`):
```bash
./sentineldlp incidents INC-2026-EF61
```
*Expected Output*:
- Full incident metadata (ID, title, severity, risk score, status, attributed user)
- Source and destination paths
- Itemized detection reasons and policy rule triggers
- Chronological list of associated security events with timestamps and file names
- Sealed evidence vault directory inventory

---

## 9. Testing Forensic Evidence Vaults & Manifest Verification

Whenever a HIGH or CRITICAL incident occurs, SentinelDLP isolates forensic evidence into an immutable vault directory.

### Step 9.1: Inspect an Evidence Vault Directory
List the evidence vault directory for a critical incident:
```bash
ls -la evidence_vault/INC-2026-EF61/
```
Verify that all 9 forensic artifacts are present:
1. `incident.json` — Structured incident metadata and risk scoring breakdown
2. `events.json` — Full telemetry envelopes for all linked events
3. `timeline.csv` — Chronological narrative of actions and evaluations
4. `affected_files.csv` — Inventory of files, paths, sizes, and integrity results
5. `hashes.txt` — Pre- and post-transfer cryptographic digests
6. `process_info.json` — Attributed process names, PIDs, and binaries
7. `usb_info.json` — Attached device serials, mount paths, and volume stats
8. `chain_of_custody.json` — Tamper-evident record of evidence handling
9. `manifest_sha256.txt` — Cryptographic seal of all package files

### Step 9.2: Cryptographically Verify the Manifest Hashes
Navigate to the vault and run Linux `sha256sum`:
```bash
cd /home/mp/Desktop/SentinelDLP/evidence_vault/INC-2026-EF61
sha256sum -c manifest_sha256.txt
cd /home/mp/Desktop/SentinelDLP
```
*Expected Result*: Every file in the package outputs `OK`, verifying that the forensic vault has not been tampered with.

---

## 10. Testing Forensic PDF Report Generation

SentinelDLP compiles professional, multi-page forensic investigation reports using ReportLab.

### Step 10.1: Run the Report Generator Unit Test
```bash
pytest tests/test_evidence.py -k "test_pdf_report_generator" -v
```

### Step 10.2: Generate an Official PDF Report via CLI
Generate a PDF report for any recorded incident:
```bash
./sentineldlp report INC-2026-EF61
```
*Expected Output*:
```text
[✓] Forensic PDF report generated successfully: /home/mp/Desktop/SentinelDLP/reports_archive/SentinelDLP_Forensic_Report_INC-2026-EF61.pdf
```

### Step 10.3: Verify Generated PDF Reports
Check the reports archive:
```bash
ls -lh reports_archive/
```
You can view the generated PDF in any document viewer (e.g. `evince`, `okular`, or Chrome):
```bash
xdg-open reports_archive/SentinelDLP_Forensic_Report_INC-2026-EF61.pdf
```

---

## 11. Testing Email Alerting (Simulated & Live SMTP TLS)

Email configuration is located in `config/settings.json` under `"alerts"`.

### Step 11.1: Test Safe Simulation Mode (Default)
By default, `"email_enabled": false` to prevent unwanted emails during local lab tests.
When a CRITICAL incident is triggered (e.g. via `./sentineldlp simulate 3`), check `logs/application.log`:
```bash
tail -n 25 logs/application.log | grep -i "EMAIL"
```
*Verify*: Logs show `[SIMULATED EMAIL ALERT]` with full recipient list, subject, and reason.

### Step 11.2: Test Anti-Flooding Controls (Cooldown & Aggregation)
Run the unit test that verifies alert throttling:
```bash
pytest tests/test_alerts.py -k "deduplication" -v
```
*Verify*: Multiple rapid events from the same user/destination are suppressed by the 30-second cooldown window.

### Step 11.3: (Optional) Test Real SMTP TLS Delivery
To test with a live mailbox (e.g. Gmail App Password):
1. Export credentials:
   ```bash
   export SENTINELDLP_SMTP_USER="your-email@gmail.com"
   export SENTINELDLP_SMTP_PASSWORD="your-16-char-app-password"
   ```
2. In `config/settings.json`, set:
   ```json
   "alerts": {
     "email_enabled": true,
     "smtp_host": "smtp.gmail.com",
     "smtp_port": 587,
     "smtp_use_tls": true,
     "alert_from": "your-email@gmail.com",
     "alert_to": ["recipient@domain.com"]
   }
   ```
3. Trigger a simulation: `./sentineldlp simulate 3`. Check your recipient inbox for the dual-format (Plaintext + Styled HTML) alert.
*(Remember to revert `"email_enabled": false` when done testing).*

---

## 12. Testing Security Operations Center (SOC) Graphical Dashboard (PySide6)

SentinelDLP features a full-featured Dark-Mode desktop dashboard built on PySide6 (Qt6).

### Step 12.1: Launch the Graphical Dashboard
```bash
./sentineldlp dashboard
# or
python3 main.py --dashboard
```

### Step 12.2: Verify Dashboard Features by Tab
1. **Overview Tab**:
   - Verify the 6 real-time KPI metric cards (Total Events, Critical, High Risk, USB Transfers, Sensitive Files, Tamper Errors).
   - Inspect the active incidents table.
   - Click the "Refresh Data" button.
2. **Live Event Monitor Tab**:
   - Use the search bar to filter events by filename or user.
   - Change the severity dropdown (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
   - Click on any event row to inspect the deep metadata pane on the right.
3. **Incident Management Tab**:
   - Select an incident from the table.
   - Test changing the triage status dropdown (`INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`).
   - Enter an analyst justification note and save. Verify the update persists in SQLite.
4. **Forensic Evidence & Vault Tab**:
   - Select an incident to render its chronological forensic timeline.
   - View the `manifest_sha256.txt` seal.
   - Click "Open Vault Folder" to open the system file manager.
   - Click "Generate PDF Report" to compile a fresh PDF directly from the UI.
5. **Simulation Center Tab**:
   - Click the buttons for Scenarios 1 through 6 or "Run Full Suite".
   - Watch real-time execution logs stream into the embedded console widget.
6. **Policies & Settings Tab**:
   - View system configuration and detection thresholds.

---

## 13. Testing Telemetry & Status Reporting

Run the status telemetry query:
```bash
./sentineldlp status
```
*Expected Output*:
```text
--- SYSTEM TELEMETRY & INCIDENT STATUS ---
Total Monitored Events:       100+
Critical Events:              50+
High-Risk Events:             15+
Removable Storage Transfers:  50+
Sensitive Transfers Flagged:  55+
Cryptographic Tamper Errors:  3+
Active Incidents Count:       10+
Active USB Storage Sessions:  0
------------------------------------------
```

---

## 14. Troubleshooting & Resetting Test Environments

### Reset the Database
If you want to start testing with a fresh, empty database:
```bash
rm -f /home/mp/Desktop/SentinelDLP/data/sentineldlp.db*
./sentineldlp status
# Database will automatically re-initialize with a clean schema.
```

### Reset Synthetic Simulation Data
To re-generate all test documents, public files, and confidential datasets:
```bash
python3 -c "from simulation.test_data_generator import TestDataGenerator; TestDataGenerator('./simulation_data').generate_all()"
```

### View Application and Security Logs
```bash
# General application log
tail -f logs/application.log

# Security alerts log
tail -f logs/security.log

# Errors log
cat logs/error.log
```

---

## Testing Summary Checklist

| # | Feature | Test Command | Expected Result |
|---|---|---|---|
| 1 | **Unit & Integration Suite** | `pytest -v` | 19 passed |
| 2 | **All 6 Threat Simulations** | `./sentineldlp simulate` | 6/6 PASS |
| 3 | **Individual Simulations** | `./sentineldlp simulate 1` to `6` | Correct severity & risk |
| 4 | **Continuous Daemon** | `./sentineldlp start` | Live telemetry logged |
| 5 | **Content Discovery / DLP** | `pytest tests/test_sensitive_detector.py` | Regex & Luhn match, data masked |
| 6 | **Cryptographic Tampering** | `pytest tests/test_hashing.py` | Pre/Post SHA-256 mismatch detected |
| 7 | **ML Anomaly Detection** | `./sentineldlp train` | Model & scaler joblib generated |
| 8 | **Incident Management** | `./sentineldlp incidents` | Incidents table rendered |
| 9 | **Forensic Dossier** | `./sentineldlp incidents <ID>` | Full timeline & vault details |
| 10 | **Evidence Vault Manifest**| `sha256sum -c manifest_sha256.txt` | All evidence files verified `OK` |
| 11 | **Forensic PDF Reports** | `./sentineldlp report <ID>` | Multi-page PDF compiled |
| 12 | **PySide6 SOC Dashboard** | `./sentineldlp dashboard` | 6 Dark-Mode UI tabs functional |
| 13 | **System Telemetry** | `./sentineldlp status` | Accurate live KPI counters |
