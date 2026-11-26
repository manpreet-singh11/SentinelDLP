# SentinelDLP — Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Cross-Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-brightgreen.svg)]()
[![Code Architecture: Modular Clean Architecture](https://img.shields.io/badge/architecture-11--Layer%20Modular-blueviolet.svg)]()

> **SentinelDLP** is a defensive cybersecurity endpoint monitoring platform combining **Data Loss Prevention (DLP)**, **cryptographic file integrity verification**, **behavioral velocity analysis**, **machine-learning anomaly detection**, **automated forensic evidence preservation**, and **SOC incident management**.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Problem Statement](#2-problem-statement)
3. [Motivation](#3-motivation)
4. [Objectives](#4-objectives)
5. [Key Features](#5-key-features)
6. [System Architecture](#6-system-architecture)
7. [Technology Stack](#7-technology-stack)
8. [Installation & Setup](#8-installation--setup)
9. [Configuration Guide](#9-configuration-guide)
10. [Database Design](#10-database-design)
11. [Detection & Classification Logic](#11-detection--classification-logic)
12. [Transparent Risk Scoring Engine](#12-transparent-risk-scoring-engine)
13. [Machine Learning Component](#13-machine-learning-component)
14. [Email Security Alert System](#14-email-security-alert-system)
15. [Simulation Mode & Test Scenarios](#15-simulation-mode--test-scenarios)
16. [Security Operations Dashboard (PySide6)](#16-security-operations-dashboard-pyside6)
17. [Digital Forensics Investigation & Chain of Custody](#17-digital-forensics-investigation--chain-of-custody)
18. [Forensic PDF Report Generation](#18-forensic-pdf-report-generation)
19. [Testing & Verification](#19-testing--verification)
20. [System Limitations & Boundary Disclaimers](#20-system-limitations--boundary-disclaimers)
21. [Future Scope & Ethical Considerations](#21-future-scope--ethical-considerations)

---

## 1. Introduction

In modern corporate and enterprise environments, data exfiltration through removable USB storage, unauthorized network shares, and malicious internal processes remains a primary attack vector for insider threats and industrial espionage. **SentinelDLP** was engineered to provide real-time visibility, deterministic rule enforcement, and forensically sound evidence preservation on host endpoints.

SentinelDLP answers the 14 core operational questions required by digital forensic analysts:
* What file activity occurred?
* When did it occur?
* Which user performed it?
* Which process and PID were involved?
* Where did the file originate?
* Where did the file go?
* Was the file sensitive (Public, Internal, Confidential, Restricted, Critical)?
* Was the movement authorized?
* Was the file modified, corrupted, or tampered with in transit?
* Was the destination suspicious?
* How risky was the event (0–100 score)?
* Should an administrator be alerted via SMTP?
* What evidence should be preserved in the vault?
* Can an investigator reconstruct the incident timeline afterward?

---

## 2. Problem Statement

Conventional endpoint security tools often function as black-box appliances that offer opaque detection verdicts, suffer from false-positive notification fatigue, or fail to capture the tamper-evident chain of custody required for legal proceedings. Furthermore, traditional antivirus software focuses on malware binary signatures rather than unauthorized movements of sensitive intellectual property, PII, and credentials. SentinelDLP bridges this gap with an explainable, multi-layered defensive DLP platform.

---

## 3. Motivation

Developed as a major final-year Bachelor of Technology (B.Tech) capstone project in Computer Science & Cybersecurity, SentinelDLP demonstrates the practical intersection of:
* **Host-Based Telemetry & Filesystem Monitoring**
* **Cryptographic Hashing & In-Transit Tamper Detection**
* **DLP Content Pattern Discovery & Data Masking**
* **Explainable Deterministic Risk Modeling**
* **Unsupervised Machine Learning (Isolation Forest)**
* **Digital Forensics Evidence Sealing & Chain of Custody**
* **Security Operations Center (SOC) Investigation Dashboards**

---

## 4. Objectives

1. **Non-Blocking Telemetry:** Implement asynchronous filesystem and removable media monitoring that never impairs endpoint responsiveness.
2. **Multi-Vector Classification:** Classify files dynamically via path hierarchy, filename patterns, extensions, and content pattern inspection (emails, credit cards via Luhn checksum, API keys, private keys, passwords).
3. **Cryptographic Integrity Verification:** Calculate pre- and post-transfer SHA-256 digests in streaming 64 KB chunks to reliably detect file tampering or corruption.
4. **Transparent Risk Scoring:** Compute a deterministic 0–100 risk score where every single alert contains an itemized, human-readable justification.
5. **Intelligent Alerting:** Aggregate high-velocity transfers and enforce cooldown windows to prevent email notification flooding.
6. **Forensic Vault Preservation:** Automatically construct sealed evidence archives containing metadata, hashes, timelines, process attribution, and SHA-256 manifests.
7. **Comprehensive Reporting:** Synthesize official multi-page PDF investigation reports with executive summaries, timelines, tables, and forensic attestations.

---

## 5. Key Features

* **Asynchronous Multi-Threaded Event Bus:** Queue-driven processing worker threads prevent filesystem I/O locks.
* **Removable Storage Session Tracker:** Detects USB mount/unmount events, aggregates transferred bytes and sensitive file counts per session.
* **Event Correlation Engine:** Correlates disparate filesystem operations within a sliding temporal window (5 seconds) into probable `COPIED` operations with confidence ratings.
* **Content Discovery & Data Masking:** Identifies emails, phone numbers, credit cards, API keys, and RSA private keys; masks values to protect privacy (`j***@corp.example`).
* **Dual-Algorithm Cryptographic Hashing:** Computes primary SHA-256 and legacy MD5 without reading entire files into RAM.
* **False Positive Management:** Provides analysts with workflow status toggles (`NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`) and audit note recording.
* **Isolation Forest ML Anomaly Detector:** Unsupervised outlier detection factoring velocity, file size, destination risk, and temporal parameters.
* **Interactive Threat Simulator:** Built-in scenarios (Normal, Restricted movement, USB transfer, Mass velocity burst, Tampering/Integrity mismatch, Combined critical incident).

---

## 6. System Architecture

SentinelDLP follows an 11-layer modular architecture strictly adhering to the Single Responsibility Principle:

```
[ Filesystem (Watchdog) ]   [ USB / Removable Media ]
              \                   /
               \                 /
        +-------------------------------+
        |  Layer 1: Monitoring Layer    |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 2: Core Event Bus (WAL) |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 3: Correlation & Normal |
        +-------------------------------+
         /             |             \
        v              v              v
+---------------+ +---------------+ +---------------+
| Layer 4:      | | Layer 5:      | | Layer 6:      |
| Classification| | Integrity     | | Behavioral &  |
| & Content DLP | | (SHA-256)     | | Attribution   |
+---------------+ +---------------+ +---------------+
        \              |              /
         v             v             v
        +-------------------------------+
        | Layer 7: Policy & Risk Engine |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 8: ML Anomaly Detector  |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 9: Database & Vault     |
        | (SQLite WAL + Evidence Dir)   |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 10: Alert & Notification|
        | (SMTP TLS + Deduplication)    |
        +-------------------------------+
                       |
                       v
        +-------------------------------+
        | Layer 11: Interface Layer     |
        | (PySide6 GUI + PDF Reports)   |
        +-------------------------------+
```

---

## 7. Technology Stack

| Domain | Library / Technology | Version / Requirement | Function |
| :--- | :--- | :--- | :--- |
| **Language** | Python | 3.11+ (Tested on 3.14) | Core programming language |
| **Monitoring** | watchdog | >= 3.0.0 | Filesystem directory event observer |
| **Attribution** | psutil | >= 5.9.0 | Process tree, PID, handles, and user attribution |
| **Hashing** | hashlib | Standard Library | Streaming SHA-256 and MD5 cryptographic digests |
| **Database** | sqlite3 | Standard Library (WAL) | High-concurrency relational persistence |
| **Machine Learning**| scikit-learn | >= 1.3.0 | Unsupervised Isolation Forest anomaly scoring |
| **Data Processing** | pandas, numpy | >= 2.0.0, >= 1.24.0 | Feature vectorization and matrix math |
| **GUI Dashboard** | PySide6 (Qt6) | >= 6.5.0 | SOC Dark-Mode Operations Console |
| **PDF Reporting** | reportlab | >= 4.0.0 | Multi-page forensic investigation documents |
| **Notifications** | smtplib, email | Standard Library | Encrypted TLS email alerts |
| **Testing** | pytest | >= 7.0.0 | Automated unit and integration testing |

---

## 8. Installation & Setup

### Prerequisites
* Python 3.11 or higher installed on Windows or Linux.
* Standard C libraries for Qt (if running GUI on Linux: `libxcb`, `libgl1`).

### Step 1: Clone or Navigate to Directory
```bash
cd SentinelDLP
```

### Step 2: Create Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate   # On Linux / macOS
# or
venv\Scripts\activate      # On Windows
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
pip install -e .           # Installs sentineldlp system-wide command
```

### CLI Command Reference
SentinelDLP supports both `./sentineldlp <command>` and `python3 main.py <command>`:

| Command | Usage | Description |
| :--- | :--- | :--- |
| `start` | `./sentineldlp start [-d]` | Start continuous background monitoring daemon (optional `-d` launches GUI) |
| `dashboard` | `./sentineldlp dashboard` | Launch the PySide6 SOC operations console |
| `simulate` | `./sentineldlp simulate [1-6]` | Run 6 automated threat simulation scenarios |
| `incidents` | `./sentineldlp incidents [ID]` | List recorded incidents or view full forensic dossier for an incident |
| `report` | `./sentineldlp report <ID>` | Generate official forensic PDF report in `reports_archive/` |
| `status` | `./sentineldlp status` | Print real-time system telemetry and incident metrics |
| `train` | `./sentineldlp train` | Retrain baseline Isolation Forest unsupervised model |
| `test` | `./sentineldlp test` | Run complete unit and integration test suite via `pytest` |

---

## 9. Configuration Guide

All system parameters are centralized in `config/settings.json` and `config/policies.json`.

```json
{
  "system": {
    "db_path": "./data/sentineldlp.db",
    "evidence_vault": "./evidence_vault",
    "reports_dir": "./reports_archive"
  },
  "monitoring": {
    "enabled": true,
    "correlation_window_seconds": 5.0,
    "watch_paths": ["./simulation_data/watched_folder"],
    "approved_destinations": ["./simulation_data/destination"]
  },
  "risk_scoring": {
    "weights": {
      "sensitive_file_critical": 35,
      "usb_destination": 25,
      "integrity_mismatch": 35,
      "mass_transfer": 20,
      "content_secrets_found": 25
    },
    "thresholds": {
      "critical_min": 75,
      "high_max": 74,
      "medium_max": 49,
      "low_max": 24
    }
  }
}
```

---

## 10. Database Design

SentinelDLP utilizes SQLite with Write-Ahead Logging (WAL) enabled (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`).

### Relational Schema
* `file_events`: Normalized events containing timestamps, source/destination paths, attribution, hashes, sensitivity, risk scores, and detection explanations.
* `incidents`: Aggregated incidents tracking lifecycle status (`NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), analyst notes, and vault paths.
* `alerts`: Dispatch history tracking recipients, channel, status, and linked incidents.
* `usb_sessions`: Device sessions recording plug/unplug timestamps, mount points, transferred files, and cumulative risk.
* `evidence_records`: Sealed manifest records storing SHA-256 hashes and collector attribution.
* `chain_of_custody`: Tamper-evident ledger documenting all actions taken on preserved evidence.
* `system_settings`: Key-value storage for dynamic policy toggles.

---

## 11. Detection & Classification Logic

1. **Classification Tiering:**
   * `CRITICAL`: Private keys (`.pem`, `.key`), credential stores, database files.
   * `RESTRICTED`: PII exports, merger documents, customer records.
   * `CONFIDENTIAL`: Financial statements, salary audits, internal SQL dumps.
   * `INTERNAL`: Staff onboarding guides, internal weekly notes.
   * `PUBLIC`: General press releases, announcements.
2. **Content Pattern Discovery:**
   * Scans text files up to 2 MB for regex matches.
   * Credit cards are verified using the **Luhn Algorithm** (`mod 10` checksum).
   * Sensitive strings are masked in logs and reports (`****-****-****-1234`).

---

## 12. Transparent Risk Scoring Engine

Every event is evaluated deterministically against weighted dimensions:

$$\text{Final Risk Score} = \min\left(100, \sum \text{Weights} + \text{Policy Boost}\right)$$

| Dimension | Trigger Condition | Weight |
| :--- | :--- | :--- |
| **Sensitivity** | CRITICAL classification file | +35 |
| **Sensitivity** | RESTRICTED classification file | +25 |
| **Sensitivity** | CONFIDENTIAL classification file | +15 |
| **Destination** | Removable Storage / USB | +25 |
| **Destination** | Unknown / Unverified path | +20 |
| **Integrity** | SHA-256 Pre/Post Mismatch (Tampering) | +35 |
| **Velocity** | Mass transfer velocity threshold breached | +20 |
| **Temporal** | After-hours or weekend operation | +15 |
| **Attribution**| Transferred via CLI/script interpreter | +20 |
| **Content** | High-risk credentials or keys detected | +25 |
| **ML Score** | Isolation Forest score > 0.60 | +20 |

---

## 13. Machine Learning Component

* **Model:** Unsupervised `IsolationForest` (100 estimators, 5% contamination).
* **Feature Matrix:** 8-dimensional numerical feature vectors (`size_bytes`, `dest_code`, `sens_code`, `hour`, `is_after_hours`, `fpm`, `is_mass_transfer`, `pattern_count`).
* **Scaler:** `StandardScaler` fitted on baseline telemetry.
* **Explainability:** ML scores do not override rule logic. If no trained model exists, the platform seamlessly defaults to rule-based scoring (`ML = DISABLED`).

---

## 14. Email Security Alert System

* **Transport:** Python standard `smtplib` with `starttls()` on port 587.
* **Credentials:** Sourced securely from environment variables (`SENTINELDLP_SMTP_USER`, `SENTINELDLP_SMTP_PASSWORD`).
* **Deduplication:** Aggregates bursts of events into a single incident alert within an aggregation window (15s) and enforces a cooldown (30s).
* **Privacy:** Never embeds raw passwords or private keys in email payloads.

---

## 15. Simulation Mode & Test Scenarios

SentinelDLP features 6 built-in, non-destructive test scenarios:

```bash
python main.py --simulation [scenario_number]
```

* **Scenario 1 — Normal File Activity:** 2 public notes copied to local folder $\rightarrow$ LOW severity, log only.
* **Scenario 2 — Restricted Document Access:** Restricted merger PDF moved to unapproved destination $\rightarrow$ HIGH severity alert.
* **Scenario 3 — USB Exfiltration:** Confidential financial CSV copied to simulated USB $\rightarrow$ CRITICAL severity alert, USB session updated.
* **Scenario 4 — Mass File Velocity Anomaly:** Rapid burst of 18 files transferred in seconds $\rightarrow$ HIGH severity behavioral anomaly.
* **Scenario 5 — Cryptographic Integrity Failure:** File tampered with in transit (hash mismatch) $\rightarrow$ CRITICAL severity tamper incident.
* **Scenario 6 — Multi-Vector Critical Exfiltration:** Keys + USB + burst velocity + after-hours $\rightarrow$ CRITICAL priority incident sealed in evidence vault.

---

## 16. Security Operations Dashboard (PySide6)

Launch the interactive dark-mode desktop console:

```bash
python main.py --dashboard
```

### Dashboard Tabs
1. **Overview:** 6 Real-time KPI cards and active incidents table.
2. **Live Event Monitor:** Real-time event feed with search, severity filter, and deep inspector pane.
3. **Incident Management:** Analyst triage workflow (`INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`) with justification prompt.
4. **Forensic Evidence & Vault:** Visual chronological timeline, SHA-256 manifests, and direct file explorer launcher.
5. **Simulation Center:** One-click scenario triggers with streaming terminal validation logs.
6. **Policies & Settings:** Interactive JSON configuration editor.

---

## 17. Digital Forensics Investigation & Chain of Custody

When high or critical severity incidents occur, an isolated evidence directory is constructed under `evidence_vault/<incident_id>/`:
* `incident.json`: Structured incident metadata and risk scoring breakdown.
* `events.json`: Full telemetry envelopes for all linked events.
* `timeline.csv`: Chronological narrative of actions and evaluations.
* `affected_files.csv`: Inventory of files, paths, sizes, and integrity results.
* `hashes.txt`: Pre- and post-transfer cryptographic digests.
* `process_info.json`: Attributed process names, PIDs, and binaries.
* `usb_info.json`: Attached device serials, mount paths, and volume statistics.
* `chain_of_custody.json`: Tamper-evident record of evidence handling.
* `manifest_sha256.txt`: Cryptographic seal of all package files.

---

## 18. Forensic PDF Report Generation

Generate an official SOC investigation report:

```bash
python main.py --report <incident_id>
```

Reports are generated using ReportLab and stored in `reports_archive/`. Sections include:
1. Executive Summary
2. Incident Overview Metadata
3. Risk Analysis & Detection Explanations
4. File Activity & Integrity Verification Table
5. Chronological Forensic Timeline
6. Recommended Incident Response Actions
7. Technical Attestation & Sealing

---

## 19. Testing & Verification

SentinelDLP contains a comprehensive automated test suite covering all layers:

```bash
python main.py --test
# or
pytest tests/ -v
```

### Test Coverage
* `test_hashing.py`: SHA-256, MD5 streaming hashes, pre/post tamper detection.
* `test_classifier.py`: Directory, extension, and filename regex mappings.
* `test_sensitive_detector.py`: Regex extraction, Luhn checksum, data masking.
* `test_policy.py`: Declarative rules engine and authorization mapping.
* `test_risk_engine.py`: Weighted scoring, thresholds, and detection reasons.
* `test_database.py`: SQLite schema, indexing, and repository CRUD queries.
* `test_monitoring.py`: Process attribution, USB sessions, correlation pipeline.
* `test_alerts.py`: Template rendering, email dispatch, cooldown deduplication.
* `test_evidence.py`: Evidence vault structure, timeline CSV, PDF report builder.
* `test_ml.py`: Feature vector extraction, Isolation Forest training and inference.
* `test_simulation.py`: End-to-end execution of threat scenarios.

---

## 20. System Limitations & Boundary Disclaimers

In adherence to Rule 48 (**No Fake Features**):
* **Filesystem Scope:** SentinelDLP observes host filesystem operations. It does not inspect raw encrypted TLS network traffic or claim to intercept arbitrary browser uploads without browser-extension telemetry.
* **Process Attribution:** On standard non-kernel OS hooks, process identification relies on active open file handles and process snapshots. If a process terminates instantaneously, attribution is labeled as `UNKNOWN` with `LOW` confidence.
* **Non-Destructive Posture:** In educational default mode, policy violations trigger `ALERT` rather than destructive host blocking, preventing accidental disruption of user workstations.

---

## 21. Future Scope & Ethical Considerations

### Future Enhancements
* Kernel-level driver integration (Windows Minifilter Driver / Linux eBPF) for guaranteed pre-write blocking.
* Integration with enterprise SIEM solutions (Splunk, Elastic SIEM, Microsoft Sentinel) via Syslog / CEF.
* Optical Character Recognition (OCR) for sensitive document image inspection.

### Ethical & Privacy Considerations
SentinelDLP is designed strictly for defensive security monitoring, insider threat research, and authorized educational laboratory analysis. It enforces privacy by design: sensitive file contents are never copied into ordinary logs, secrets are redacted, and personal tracking is minimized.
