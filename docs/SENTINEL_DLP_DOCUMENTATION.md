# SentinelDLP — Comprehensive System & Technical Documentation
## Intelligent Secure File Transfer Monitoring, Data Loss Prevention & Digital Forensics Platform

---

## Executive Summary

**SentinelDLP** is a modular, host-based cybersecurity endpoint defense platform engineered to safeguard enterprise environments against insider threats, accidental data leakage, and unauthorized removable media exfiltration. Developed with clean-room architectural discipline, the platform integrates **continuous non-blocking filesystem observation**, **deep content inspection with pattern masking**, **streaming dual-algorithm cryptographic integrity checks**, **deterministic explainable risk scoring**, **unsupervised machine learning anomaly detection**, **automated forensic evidence preservation**, and a **Security Operations Center (SOC) graphical console**.

By combining real-time detection with digital forensics best practices, SentinelDLP bridges the gap between active threat defense and legally defensible forensic evidence collection.

---

## Table of Contents

1. [System Overview & Key Objectives](#1-system-overview--key-objectives)
2. [14 Core Forensic & Operational Questions Answered](#2-14-core-forensic--operational-questions-answered)
3. [System Architecture (11-Layer Clean Design)](#3-system-architecture-11-layer-clean-design)
4. [Directory & Codebase Structure](#4-directory--codebase-structure)
5. [Core Subsystems & Component Deep-Dives](#5-core-subsystems--component-deep-dives)
   - [5.1 Monitoring Subsystem (`monitoring/`, `platform_compat/`)](#51-monitoring-subsystem)
   - [5.2 Asynchronous Event Bus & Data Models (`core/`)](#52-asynchronous-event-bus--data-models)
   - [5.3 File Classification & Deep Content DLP (`detection/`)](#53-file-classification--deep-content-dlp)
   - [5.4 Cryptographic File Integrity Verification (`integrity/`)](#54-cryptographic-file-integrity-verification)
   - [5.5 Declarative Policy & Rules Engine (`policy/`, `config/`)](#55-declarative-policy--rules-engine)
   - [5.6 Transparent Risk Scoring Engine (`detection/risk_engine.py`)](#56-transparent-risk-scoring-engine)
   - [5.7 Machine Learning Anomaly Detection (`ml/`)](#57-machine-learning-anomaly-detection)
   - [5.8 Relational Storage & Database Management (`database/`)](#58-relational-storage--database-management)
   - [5.9 Forensic Evidence Vault & Chain of Custody (`evidence/`)](#59-forensic-evidence-vault--chain-of-custody)
   - [5.10 Email Alert & Notification Subsystem (`alerts/`)](#510-email-alert--notification-subsystem)
   - [5.11 Forensic Investigation PDF Report Generator (`reports/`)](#511-forensic-investigation-pdf-report-generator)
   - [5.12 SOC Analyst Desktop Console (`gui/`)](#512-soc-analyst-desktop-console)
   - [5.13 Threat Simulation Engine (`simulation/`)](#513-threat-simulation-engine)
6. [Core Algorithms & Mathematical Formulations](#6-core-algorithms--mathematical-formulations)
7. [Database Schema & Data Models](#7-database-schema--data-models)
8. [Configuration & Policy Rules Reference](#8-configuration--policy-rules-reference)
9. [CLI Command Reference & Operational Runbook](#9-cli-command-reference--operational-runbook)
10. [Threat Simulation Scenarios (Scenarios 1–6)](#10-threat-simulation-scenarios-scenarios-16)
11. [Testing & Quality Assurance](#11-testing--quality-assurance)
12. [Security, Privacy, and Boundary Constraints](#12-security-privacy-and-boundary-constraints)
13. [Future Technical Roadmap](#13-future-technical-roadmap)

---

## 1. System Overview & Key Objectives

### 1.1 Problem Statement
Modern corporate networks lose billions annually to data exfiltration via USB devices, unauthorized network shares, and rogue employee processes. Traditional antivirus (AV) software and Endpoint Detection and Response (EDR) solutions focus on malware signatures and execution heuristics; they often fail to recognize authorized enterprise users copying unencrypted confidential intellectual property, employee PII, or database credentials. Furthermore, legacy DLP appliances are notoriously opaque ("black-box" verdicts), spam analysts with false positives, and fail to generate a legally verifiable chain of custody.

### 1.2 The SentinelDLP Solution
SentinelDLP is an open, defensible, modular DLP and forensics platform built to:
1. **Maintain Constant Visibility:** Monitor endpoints in real-time across Windows and Linux without kernel overhead.
2. **Prevent Alert Fatigue:** Provide explainable, itemized risk calculations alongside alert aggregation and cooldown windows.
3. **Uphold Data Privacy:** Discover and flag sensitive data (emails, credentials, credit cards) while masking findings in logs, databases, and emails.
4. **Preserve Chain of Custody:** Automatically seal affected files, cryptographic manifests, process trees, and chronological timelines into tamper-evident forensic packages whenever high-risk activity occurs.

---

## 2. 14 Core Forensic & Operational Questions Answered

For every monitored event and incident, SentinelDLP gives analysts immediate answers to 14 fundamental questions:

| # | Forensic / Operational Question | SentinelDLP Mechanism |
|---|--------------------------------|------------------------|
| **1** | **What file activity occurred?** | Event types: `CREATED`, `MODIFIED`, `DELETED`, `MOVED`, `COPIED`, `ACCESSED`. |
| **2** | **When did it occur?** | High-precision microsecond Unix timestamps + formatted ISO-8601 strings. |
| **3** | **Which user performed it?** | Attributed via OS credentials, process owner, and active login sessions. |
| **4** | **Which process and PID were involved?** | Open handle inspection, parent process tree traversal, and executable path resolution. |
| **5** | **Where did the file originate?** | Normalized source path resolution and directory classification mapping. |
| **6** | **Where did the file go?** | Destination classification: `LOCAL`, `USB`, `NETWORK_SHARE`, `CLOUD_FOLDER`, `UNKNOWN`. |
| **7** | **Was the file sensitive?** | Multi-tier classification: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `CRITICAL`. |
| **8** | **Was the movement authorized?** | Evaluated against declarative rules: `AUTHORIZED`, `UNAUTHORIZED`, `SUSPICIOUS`, `EXCEPTION`. |
| **9** | **Was the file modified or corrupted in transit?** | Pre/Post transfer streaming SHA-256 integrity verification: `MATCH` vs `MISMATCH`. |
| **10** | **Was the destination suspicious?** | Evaluated against approved destination whitelist and known removable storage paths. |
| **11** | **How risky was the event (0–100 score)?** | Transparent additive risk score combining sensitivity, destination, integrity, velocity, and ML. |
| **12** | **Should an administrator be notified?** | Policy-driven SMTP TLS alert engine with 15s aggregation and 30s cooldown. |
| **13** | **What evidence should be preserved?** | Automated vault packaging: metadata, hashes, timelines, process trees, and sealed SHA-256 manifest. |
| **14** | **Can an investigator reconstruct the timeline afterward?** | Normalized chronological CSV and PDF timeline generated from Write-Ahead Log (WAL) records. |

---

## 3. System Architecture (11-Layer Clean Design)

SentinelDLP adopts an 11-layer architecture adhering strictly to the Single Responsibility Principle and loose coupling:

```mermaid
graph TD
    subgraph Layer 1: Ingestion & Monitoring
        FS[FileSystem Watchdog] --> Mon[Monitoring Engine]
        USB[USB Device Poller] --> Mon
        PROC[Process Tracker psutil] --> Mon
    end

    subgraph Layer 2: Core Event Bus
        Mon -->|Raw Telemetry| EB[(Thread-Safe Multi-Worker EventBus)]
    end

    subgraph Layer 3: Correlation & Normalization
        EB --> EC[Event Collector]
        EC --> CORR[Sliding-Window Correlation Engine 5.0s]
    end

    subgraph Layers 4, 5, 6: Detection, Integrity & Behavior
        CORR --> CLAS[Sensitivity Classifier]
        CORR --> DLP[Regex & Luhn Content Inspector]
        CORR --> HASH[Streaming SHA-256/MD5 Hasher]
        CORR --> BEH[Rolling Velocity Tracker]
        CORR --> DEST[Destination Analyzer]
    end

    subgraph Layers 7 & 8: Policy, ML & Risk Engine
        CLAS & DLP & HASH & BEH & DEST --> POL[Declarative Policy Engine]
        CLAS & DLP & HASH & BEH & DEST --> ML[Isolation Forest ML Engine]
        POL & ML --> RISK[Deterministic Risk Scoring Engine 0-100]
    end

    subgraph Layer 9: Persistence & Forensic Evidence
        RISK --> DB[(SQLite Database WAL Mode)]
        RISK -->|High / Critical Events| VAULT[Evidence Vault Packaging Engine]
        VAULT --> SEAL[SHA-256 Manifest Sealer]
    end

    subgraph Layer 10: Alerting & Dispatch
        RISK -->|Breaches Threshold| ALERT[Alert Manager & Deduplicator]
        ALERT --> SMTP[Encrypted SMTP TLS Dispatcher]
    end

    subgraph Layer 11: Presentation & SOC Interfaces
        DB --> GUI[PySide6 Dark-Mode SOC Console]
        DB & VAULT --> PDF[ReportLab Forensic PDF Generator]
        DB --> CLI[sentineldlp CLI Tool]
    end
```

---

## 4. Directory & Codebase Structure

```text
SentinelDLP/
├── alerts/                     # Notification & Email Alert Subsystem
│   ├── __init__.py
│   ├── alert_manager.py        # Cooldown, aggregation, and dispatch coordinator
│   ├── alert_templates.py      # Plaintext & responsive HTML alert templates
│   └── email_alert.py          # SMTP TLS client with safe credential sourcing
├── config/                     # Central Configuration & Declarative Policies
│   ├── logging_config.json     # Rotating file logging configuration
│   ├── policies.json           # 7 Declarative DLP policies
│   └── settings.json           # System, monitoring, ML, hashing, and alerting parameters
├── core/                       # Core Foundation Models & Event Infrastructure
│   ├── __init__.py
│   ├── constants.py            # Enums: Severity, Sensitivity, DestinationType, etc.
│   ├── event.py                # Normalized FileSecurityEvent dataclass
│   ├── event_bus.py            # Multi-threaded worker queue publish-subscribe bus
│   └── exceptions.py           # Domain-specific exception hierarchy
├── data/                       # Persistent Data Storage
│   └── sentineldlp.db          # SQLite 3 Database (WAL mode)
├── database/                   # Relational Persistence Layer
│   ├── __init__.py
│   ├── database.py             # Connection lifecycle and schema initialization
│   └── repositories.py         # Repositories for Events, Incidents, Alerts, USB, Evidence
├── detection/                  # Analysis, DLP Inspection & Scoring Engines
│   ├── __init__.py
│   ├── behavioral_analyzer.py  # Sliding-window mass velocity & after-hours analyzer
│   ├── classifier.py           # Path, extension, and filename sensitivity classifier
│   ├── destination_analyzer.py # Local, USB, network share, and cloud path categorization
│   ├── risk_engine.py          # Deterministic, explainable 0–100 risk scoring engine
│   ├── rules_engine.py         # Declarative policy condition evaluator
│   └── sensitive_data_detector.py # Content regex patterns, Luhn algorithm & data masking
├── docs/                       # Project Documentation & Specifications
│   ├── ACADEMIC_DOCUMENTATION.md # Academic B.Tech capstone thesis specification
│   ├── SENTINEL_DLP_DOCUMENTATION.md # Comprehensive system manual (this file)
│   └── SRS_DOCUMENT.md         # IEEE Std 830-1998 Software Requirements Specification
├── evidence/                   # Digital Forensics Vault & Incident Lifecycle
│   ├── __init__.py
│   ├── chain_of_custody.py     # Tamper-evident custody action recorder
│   ├── evidence_collector.py   # Vault package builder (JSON, CSV, hashes, manifest)
│   ├── evidence_hasher.py      # SHA-256 directory manifest generator and verifier
│   ├── incident_manager.py     # Incident state machine (NEW -> INVESTIGATING -> RESOLVED)
│   └── timeline.py             # Chronological timeline synthesizer
├── evidence_vault/             # Isolated incident evidence storage directories
│   └── INC-XXXX-XXXX/          # Sealed forensic packages (manifest_sha256.txt, etc.)
├── gui/                        # PySide6 (Qt6) SOC Desktop Console
│   ├── __init__.py
│   ├── dashboard.py            # KPI metric cards & quick incident table
│   ├── events.py               # Live telemetry feed with filters and detail viewer
│   ├── evidence_viewer.py      # Vault explorer, timeline renderer & package opener
│   ├── incidents.py            # Triage management & false positive workflow
│   ├── main_window.py          # Master window, status bar, and tab controller
│   ├── settings_view.py        # Interactive JSON policy and settings editor
│   ├── simulation_view.py      # Simulation runner with streaming live logs
│   └── theme.py                # Modern SOC Dark-Mode stylesheet (CSS/QSS)
├── integrity/                  # Cryptographic Integrity Subsystem
│   ├── __init__.py
│   ├── hashing.py              # 64 KB chunked SHA-256 and MD5 hashing
│   └── integrity_checker.py    # Pre/Post transfer comparison (MATCH/MISMATCH)
├── logs/                       # Rotating System & Security Audit Logs
│   ├── application.log         # General runtime diagnostic log
│   ├── error.log               # Traceback and exception log
│   └── security.log            # Audit log for high/critical security events
├── ml/                         # Machine Learning Behavioral Anomaly Detection
│   ├── __init__.py
│   ├── feature_engineering.py  # 8-dimensional numerical feature vectorizer
│   ├── model_manager.py        # Model lifecycle and automatic cold-start trainer
│   ├── predict.py              # Unsupervised Isolation Forest inference engine
│   └── train.py                # Model training and artifact persistence (joblib)
├── models/                     # Serialized ML Models
│   ├── isolation_forest.joblib # Trained Isolation Forest model
│   └── scaler.joblib           # Fitted StandardScaler
├── monitoring/                 # Endpoint Telemetry Ingestion
│   ├── __init__.py
│   ├── event_collector.py      # Central intake, temporal correlation & enrichment pipeline
│   ├── filesystem_monitor.py   # Watchdog filesystem observer
│   ├── process_tracker.py      # Process name, PID, user, and handle attribution (psutil)
│   └── usb_monitor.py          # Removable media session monitor & bandwidth tracker
├── platform_compat/            # Cross-Platform Hardware & OS Abstraction
│   ├── __init__.py
│   ├── base.py                 # Abstract PlatformInterface
│   ├── detector.py             # Dynamic OS detector and factory
│   ├── linux.py                # Linux procfs, udev, and mount parser
│   └── windows.py              # Windows drive letters, WMI, and registry parser
├── reports/                    # Forensic PDF Document Generation
│   ├── __init__.py
│   ├── report_generator.py     # Multi-page ReportLab PDF generation engine
│   └── templates/              # Visual reporting assets
├── reports_archive/            # Storage directory for generated forensic PDF reports
├── simulation/                 # Threat Scenario Testing Engine
│   ├── __init__.py
│   ├── scenarios.py            # Declarations for scenarios 1–6
│   ├── simulator.py            # Execution coordinator for simulation scenarios
│   └── test_data_generator.py  # Synthetic generator for credit cards, keys, PII
├── tests/                      # Automated Unit & Integration Test Suite (19 Tests)
│   ├── test_alerts.py
│   ├── test_classifier.py
│   ├── test_database.py
│   ├── test_evidence.py
│   ├── test_hashing.py
│   ├── test_ml.py
│   ├── test_monitoring.py
│   ├── test_policy.py
│   ├── test_risk_engine.py
│   ├── test_sensitive_detector.py
│   └── test_simulation.py
├── main.py                     # Master CLI application orchestrator
├── pytest.ini                  # Pytest configuration
├── requirements.txt            # Python dependencies
├── sentineldlp                 # Executable CLI wrapper script
└── setup.py                    # Setuptools installation script
```

---

## 5. Core Subsystems & Component Deep-Dives

### 5.1 Monitoring Subsystem
- **Filesystem Monitoring (`monitoring/filesystem_monitor.py`):**
  Uses the `watchdog` library to observe filesystem modifications recursively. Generates asynchronous notifications for file creation, modification, deletion, and movement without blocking OS disk I/O.
- **USB Device Monitoring (`monitoring/usb_monitor.py`):**
  Monitors physical and simulated removable media. Tracks device insertion and ejection, mounts, volume paths, total transferred bytes, sensitive files copied, and cumulative device risk within `USBSession` objects.
- **Process & User Attribution (`monitoring/process_tracker.py`):**
  Uses `psutil` to inspect system process tables and open file descriptors. Attributes file events to process names (e.g., `bash`, `python3`, `explorer.exe`), Process IDs (PID), binary paths, and user accounts.
- **Cross-Platform Compatibility (`platform_compat/`):**
  Abstracts differences between Windows (drive letters, UNC network shares, WMI storage query) and Linux (`/proc`, `/sys/class/block`, mount tables in `/proc/mounts`).

### 5.2 Asynchronous Event Bus & Data Models
- **Event Bus (`core/event_bus.py`):**
  A high-throughput, thread-safe publish-subscribe message queue operating with configurable worker threads (default: 2 workers). Ensures decoupling between the low-level filesystem hooks and downstream analytical engines.
- **Normalized Data Model (`core/event.py`):**
  The `FileSecurityEvent` dataclass standardizes every filesystem operation:
  - Identification: Unique event ID (`EVT-<timestamp>-<hex>`), timestamp.
  - File Attributes: `source_path`, `destination_path`, `filename`, `extension`, `size_bytes`.
  - Attribution: `user`, `process_name`, `pid`, `process_path`.
  - Forensics & Integrity: `hash_before`, `hash_after`, `integrity_status`.
  - Security Classifications: `destination_type`, `sensitivity`, `authorization`, `severity`, `risk_score`.
  - Detection Context: `detection_reasons`, `content_patterns`, `is_mass_transfer`, `is_after_hours`, `ml_anomaly_score`.

### 5.3 File Classification & Deep Content DLP
- **Multi-Vector File Classifier (`detection/classifier.py`):**
  Evaluates files using a three-tier priority ladder:
  1. *Filename Regex Patterns:* Inspects filenames for keywords (`password`, `credential`, `id_rsa`, `salary`, `audit`).
  2. *File Extensions:* Flags sensitive extensions (`.pem`, `.key`, `.kdbx` $\rightarrow$ `CRITICAL`; `.sql`, `.db` $\rightarrow$ `CONFIDENTIAL`).
  3. *Directory Hierarchy:* Maps folder paths (`/credentials/`, `/finance/`, `/restricted/`) to sensitivity tiers.
- **Deep Content DLP Scanner (`detection/sensitive_data_detector.py`):**
  Scans text files (up to 2 MB) across `.txt`, `.csv`, `.json`, `.log`, `.env`, `.xml`, `.yaml`, `.ini`:
  - **Emails:** RFC 5322 regex pattern.
  - **Phone Numbers:** E.164 and North American format.
  - **Credit Card Numbers:** Evaluates candidate digit sequences against the **Luhn Modulo-10 checksum algorithm**.
  - **API Keys & Tokens:** Detects AWS, bearer, secret, and access token structures.
  - **RSA/OpenSSH Private Keys:** Detects `BEGIN PRIVATE KEY` PEM headers.
  - **Passwords:** Scans configuration key-value pairs (`password = ...`).
  - **Data Privacy Masking:** All extracted secrets are masked before persistence (`****-****-****-1234`, `j***@corp.example`, `[REDACTED_SECRET]`).

### 5.4 Cryptographic File Integrity Verification
- **Streaming Dual-Hash Engine (`integrity/hashing.py`):**
  Computes SHA-256 and legacy MD5 digests in streaming $64\text{ KB}$ ($65,536\text{ bytes}$) buffers. This prevents RAM exhaustion even when hashing large gigabyte-sized files. Includes exponential backoff retries to handle OS file access locks.
- **Integrity Checker (`integrity/integrity_checker.py`):**
  Compares pre-transfer and post-transfer cryptographic hashes. Flags differences as `MISMATCH` (tampering/corruption) or `MATCH` (integrity preserved).

### 5.5 Declarative Policy & Rules Engine
- **Policies Configuration (`config/policies.json`):**
  Contains 7 production DLP rules:
  1. `POL-001`: Block/Alert Sensitive Data to Removable Media (USB)
  2. `POL-002`: Flag Transfers to Unknown / Unverified Destination
  3. `POL-003`: After-Hours Sensitive File Activity
  4. `POL-004`: Mass File Transfer Velocity Anomaly
  5. `POL-005`: Cryptographic Data Tampering / Integrity Mismatch
  6. `POL-006`: Unapproved Script / Shell Binary Execution Attribution
  7. `POL-007`: Private Key & Credential Exfiltration Pattern
- **Policy Engine (`policy/policy_engine.py`):**
  Evaluates rules in `MONITOR_ALERT` mode, calculates cumulative policy risk boosts, and triggers immediate incident creation when critical rules are violated.

### 5.6 Transparent Risk Scoring Engine
Located in `detection/risk_engine.py`, the engine calculates a deterministic, explainable risk score between 0 and 100 with an itemized human-readable justification list:

$$\text{Risk Score} = \min\left(100, \sum W_i + \text{Policy Boost}\right)$$

```text
Weights Applied:
• Sensitivity:       CRITICAL (+35), RESTRICTED (+25), CONFIDENTIAL (+15)
• Destination:       USB Removable Storage (+25), Unknown Destination (+20), Network Share (+15)
• Integrity:         Cryptographic SHA-256 Mismatch / Tampering (+35)
• Behavioral:        Mass Velocity Breach (+20), After-Hours Activity (+15)
• Attribution:       Script Interpreter / CLI Process (+20)
• Content Secrets:   High-Risk Keys/Credentials Found in Content (+25)
• Machine Learning:  Isolation Forest Outlier Score > 0.60 (+20)
```

**Severity Classification:**
- **CRITICAL:** Score $75 - 100$
- **HIGH:** Score $50 - 74$
- **MEDIUM:** Score $25 - 49$
- **LOW:** Score $0 - 24$

### 5.7 Machine Learning Anomaly Detection
- **Model Architecture (`ml/`):**
  Uses an unsupervised `IsolationForest` (100 estimators, 5% contamination factor) from `scikit-learn`.
- **Feature Vector (8 Dimensions):**
  1. `size_bytes`: File size in bytes.
  2. `destination_type_code`: Mapped integer (LOCAL: 0, APPROVED: 1, SHARE: 2, CLOUD: 3, UNKNOWN: 4, USB: 5).
  3. `sensitivity_code`: Mapped integer (PUBLIC: 0, INTERNAL: 1, CONFIDENTIAL: 2, RESTRICTED: 3, CRITICAL: 4).
  4. `hour_of_day`: Operation hour (0–23).
  5. `is_after_hours`: Binary indicator (1.0 or 0.0).
  6. `files_per_minute`: Recent user transfer velocity.
  7. `is_mass_transfer`: Velocity threshold breached flag.
  8. `sensitive_patterns_count`: Number of sensitive tokens matched.
- **Fail-Safe & Explainability:**
  Feature vectors are normalized using `StandardScaler`. If no trained model is present, SentinelDLP trains an initial baseline or falls back gracefully without interrupting rule-based scoring. ML scores never override deterministic rules; they only provide an additive boost.

### 5.8 Relational Storage & Database Management
- **SQLite with WAL Mode (`database/database.py`):**
  Uses SQLite 3 with Write-Ahead Logging (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`) ensuring concurrent reads and writes do not lock the database during heavy file bursts.
- **Repositories (`database/repositories.py`):**
  Dedicated repositories handle CRUD operations: `EventRepository`, `IncidentRepository`, `AlertRepository`, `USBRepository`, `EvidenceRepository`, and `SettingsRepository`.
- **Indexes:**
  Optimized B-tree indexes cover timestamps, users, severities, incident foreign keys, and file paths.

### 5.9 Forensic Evidence Vault & Chain of Custody
Whenever a HIGH or CRITICAL incident is created, `evidence/evidence_collector.py` packages an isolated forensic folder under `evidence_vault/<incident_id>/`:
1. `incident.json`: Structured incident metadata and risk breakdown.
2. `events.json`: Full telemetry envelopes for all linked events.
3. `timeline.csv`: Chronological CSV of all operations.
4. `affected_files.csv`: Detailed spreadsheet of affected files, sizes, and integrity results.
5. `hashes.txt`: Pre- and post-transfer cryptographic SHA-256 digests.
6. `process_info.json`: Attributed process names, PIDs, executables, and users.
7. `usb_info.json`: Connected removable device hardware metadata.
8. `chain_of_custody.json`: Tamper-evident ledger of forensic custody actions.
9. `manifest_sha256.txt`: Cryptographic seal of all package files, signed by `EvidenceHasher`.

### 5.10 Email Alert & Notification Subsystem
- **Transport Security (`alerts/email_alert.py`):**
  Standard Python `smtplib` using `STARTTLS` over port 587. Sourced credentials from environment variables (`SENTINELDLP_SMTP_USER`, `SENTINELDLP_SMTP_PASSWORD`).
- **Deduplication & Cooldown (`alerts/alert_manager.py`):**
  Groups rapid event bursts into a single aggregated incident alert within a 15-second aggregation window and enforces a 30-second cooldown per alert channel to prevent inbox flooding.

### 5.11 Forensic Investigation PDF Report Generator
- **Engine (`reports/report_generator.py`):**
  Uses `reportlab` to compile multi-page executive investigation dossiers stored in `reports_archive/`.
- **Report Sections:**
  1. Executive Summary & Incident Classification
  2. Incident Overview Metadata & Attribution
  3. Risk Analysis & Itemized Detection Reasons
  4. File Activity & Cryptographic Integrity Table
  5. Chronological Forensic Timeline
  6. Recommended Incident Response Actions
  7. Technical Attestation & Cryptographic Sealing Verification

### 5.12 SOC Analyst Desktop Console
- **PySide6 / Qt6 Dark Theme (`gui/`):**
  Provides a unified SOC workstation dashboard styled with modern dark-mode CSS:
  1. **Dashboard Overview:** Real-time KPI metric cards (Total Events, Criticals, USB Transfers, Active Incidents) and an active incidents overview.
  2. **Live Event Monitor:** Live event feed with search, severity filtering, and an event inspection pane.
  3. **Incident Management:** Incident triage interface allowing status transitions (`INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`) with analyst justification notes.
  4. **Forensic Evidence & Vault:** Interactive timeline viewer, SHA-256 manifest validator, and direct vault folder opener.
  5. **Simulation Center:** One-click simulation scenario triggers with live streaming execution logs.
  6. **Policies & Settings:** Dynamic JSON editor for `settings.json` and `policies.json`.

### 5.13 Threat Simulation Engine
- **Engine (`simulation/simulator.py`):**
  Generates synthetic data and executes 6 realistic threat scenarios to test the entire ingestion, detection, integrity, alerting, and evidence packaging pipeline non-destructively.

---

## 6. Core Algorithms & Mathematical Formulations

### 6.1 Streaming Cryptographic Chunked Hashing
To process arbitrary file sizes without memory spikes:
$$\text{Chunk Buffer} = 65,536 \text{ bytes (64 KB)}$$
```python
def calculate_file_hash(path, algo="sha256", chunk_size=65536):
    hasher = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()
```

### 6.2 Temporal Sliding-Window Correlation
Detects implicit `COPIED` operations by pairing destination creations with source accesses:
$$\Delta t = t_{\text{dest\_created}} - t_{\text{src\_accessed}} \le W_{\text{correlation}} \quad (W_{\text{correlation}} = 5.0\text{ s})$$
$$\text{Condition: } \text{Filename}_{\text{dest}} = \text{Filename}_{\text{src}} \land |\text{Size}_{\text{dest}} - \text{Size}_{\text{src}}| < 1024 \implies \text{Event} = \text{COPIED}$$

### 6.3 Luhn Modulo-10 Checksum Algorithm
Validates candidate credit card numbers extracted by regex:
$$\sum_{i=1}^{n} d_i' \equiv 0 \pmod{10}$$
where digits are processed from right to left, doubling every second digit:
$$d_i' = \begin{cases} 2d_i - 9 & \text{if } 2d_i > 9 \\ 2d_i & \text{if } 2d_i \le 9 \\ d_i & \text{otherwise} \end{cases}$$

### 6.4 Isolation Forest Anomaly Formulation
Measures data point isolation depth across an ensemble of decision trees:
$$s(x, n) = 2^{-\frac{E(h(x))}{c(n)}}$$
where $E(h(x))$ is the average path length to isolate sample $x$, and $c(n)$ is the average path length of an unsuccessful search in a binary search tree:
$$c(n) = 2\left(\ln(n - 1) + 0.5772156649\right) - \frac{2(n - 1)}{n}$$
- $s \to 1.0$: Highly anomalous point (outlier).
- $s < 0.5$: Normal baseline behavior.

---

## 7. Database Schema & Data Models

SentinelDLP uses SQLite 3 with WAL enabled. The relational structure is summarized below:

```mermaid
erDiagram
    FILE_EVENTS ||--o| INCIDENTS : "belongs to"
    INCIDENTS ||--o{ ALERTS : "triggers"
    INCIDENTS ||--o{ EVIDENCE_RECORDS : "contains"
    EVIDENCE_RECORDS ||--o{ CHAIN_OF_CUSTODY : "tracked by"
    USB_SESSIONS ||--o{ FILE_EVENTS : "aggregates"

    FILE_EVENTS {
        string id PK "EVT-..."
        real timestamp "Unix Epoch"
        string event_type "CREATED/COPIED/MOVED"
        string source_path
        string destination_path
        string filename
        string extension
        integer size_bytes
        string user
        string process_name
        integer pid
        string process_path
        string hash_before "SHA-256"
        string hash_after "SHA-256"
        string integrity_status "MATCH/MISMATCH"
        string destination_type "LOCAL/USB/..."
        string sensitivity "PUBLIC..CRITICAL"
        string authorization "AUTHORIZED/..."
        integer risk_score "0 - 100"
        string severity "LOW/MED/HIGH/CRIT"
        string detection_reasons "JSON Array"
        string confidence "CONFIRMED/HIGH/..."
        string incident_id FK
        integer is_mass_transfer "0 or 1"
        integer is_after_hours "0 or 1"
        real ml_anomaly_score "0.0 - 1.0"
        string content_patterns "JSON Object"
    }

    INCIDENTS {
        string id PK "INC-YYYY-XXXX"
        string title
        string severity "HIGH/CRITICAL"
        integer risk_score "0 - 100"
        real created_at
        real updated_at
        string user
        string source
        string destination
        integer affected_files_count
        string processes "JSON Array"
        string detection_reasons "JSON Array"
        string status "NEW/INVESTIGATING/RESOLVED/FALSE_POSITIVE"
        string evidence_path
        string notes
    }

    ALERTS {
        string id PK
        string incident_id FK
        real timestamp
        string severity
        string title
        string message
        string recipients
        string channel "EMAIL/CONSOLE"
        string status "SENT/FAILED"
    }

    USB_SESSIONS {
        string session_id PK
        string device_id
        string device_name
        string mount_point
        real connected_at
        real disconnected_at
        string user
        integer files_transferred
        integer total_bytes
        integer sensitive_files
        integer risk_score
    }

    EVIDENCE_RECORDS {
        string id PK
        string incident_id FK
        string file_name
        string file_path
        string sha256_hash
        string description
        string collected_by
        real created_at
    }

    CHAIN_OF_CUSTODY {
        string id PK
        string evidence_id FK
        string action "INITIAL_SEAL/TRANSFER/..."
        string actor
        real timestamp
        string details
    }
```

---

## 8. Configuration & Policy Rules Reference

### 8.1 System Settings (`config/settings.json`)
- `system.db_path`: Database file location (default: `./data/sentineldlp.db`).
- `system.evidence_vault`: Directory for forensic packages (default: `./evidence_vault`).
- `system.reports_dir`: Destination directory for PDF reports (default: `./reports_archive`).
- `monitoring.watch_paths`: Directory paths monitored by the filesystem observer.
- `monitoring.approved_destinations`: Whitelisted destination paths.
- `monitoring.correlation_window_seconds`: Time window to associate source and destination operations (default: `5.0` s).
- `integrity.chunk_size_bytes`: Buffer size for streaming SHA-256 computation (default: `65536`).
- `behavioral.mass_transfer_threshold`: File count trigger for velocity anomalies (default: `15` files in `60` s).
- `behavioral.after_hours_start` / `end`: Business hours boundaries (`22:00` to `06:00`).
- `alerts.email_enabled`: Master switch for SMTP email alerts.
- `alerts.cooldown_seconds`: Cooldown between duplicate alerts (default: `30` s).
- `alerts.aggregation_window_seconds`: Multi-event aggregation window (default: `15` s).

### 8.2 Declarative DLP Policies (`config/policies.json`)
- **POL-001 (Removable Media Exfiltration):** Triggers `CRITICAL` severity (+30 risk boost) when `CONFIDENTIAL`, `RESTRICTED`, or `CRITICAL` data is transferred to a USB device.
- **POL-002 (Unknown Destination Movement):** Triggers `HIGH` severity (+20 risk boost) when internal or sensitive data moves to an unapproved destination.
- **POL-003 (After-Hours Sensitive Operations):** Triggers `HIGH` severity (+20 risk boost) for sensitive file activity outside business hours.
- **POL-004 (Mass Transfer Anomaly):** Triggers `HIGH` severity (+25 risk boost) when file velocity exceeds threshold.
- **POL-005 (Cryptographic Tampering):** Triggers `CRITICAL` severity (+35 risk boost) when pre- and post-transfer SHA-256 hashes do not match.
- **POL-006 (Suspicious Script Execution):** Flags files touched by interpreters (`bash`, `python`, `powershell`, `cmd.exe`) with `MEDIUM` severity (+20 risk boost).
- **POL-007 (Credential & Key Exfiltration):** Triggers `CRITICAL` severity (+30 risk boost) when private keys, API tokens, or credential files are transferred externally.

---

## 9. CLI Command Reference & Operational Runbook

SentinelDLP provides an integrated CLI executable (`./sentineldlp` or `python3 main.py`):

| Command | Syntax | Operational Description |
|---|---|---|
| **start** | `./sentineldlp start [-d]` | Starts the background monitoring daemon. Optional `-d` (`--dashboard`) also launches the PySide6 SOC console. |
| **dashboard** | `./sentineldlp dashboard` | Opens the standalone PySide6 Dark-Mode Security Operations Console. |
| **simulate** | `./sentineldlp simulate [1-6]` | Runs automated threat simulation scenarios (runs all 6 if scenario number is omitted). |
| **incidents** | `./sentineldlp incidents [ID]` | Lists all recorded incidents or opens the full forensic dossier for a specific incident ID. |
| **report** | `./sentineldlp report <ID>` | Generates a formal SOC investigation PDF report in `reports_archive/`. |
| **status** | `./sentineldlp status` | Displays real-time endpoint telemetry, event counts, active USB sessions, and incident statistics. |
| **train** | `./sentineldlp train` | Trains and persists the unsupervised Isolation Forest model in `models/`. |
| **test** | `./sentineldlp test` | Executes the complete 19-test automated test suite using `pytest`. |

---

## 10. Threat Simulation Scenarios (Scenarios 1–6)

SentinelDLP includes 6 built-in, non-destructive simulation scenarios designed to validate the entire detection and forensics pipeline:

| Scenario | Name | Test Actions & Description | Expected Severity | Expected Risk Score | Primary System Action |
|---|---|---|---|---|---|
| **1** | **Normal File Activity** | Standard public and internal notes copied to an approved local folder. | `LOW` | $0 - 24$ | `LOG_ONLY` (Persisted to database) |
| **2** | **Restricted Document Movement** | Restricted merger and strategy PDF moved to an unapproved local folder. | `MEDIUM` | $25 - 49$ | `ALERT` (Logged, flagged for review) |
| **3** | **Confidential Exfiltration to USB** | Financial statement CSV containing employee PII copied to simulated USB. | `HIGH` | $50 - 74$ | `EMAIL_ALERT` + USB session metrics updated |
| **4** | **Mass File Velocity Anomaly** | Rapid burst transfer of 20+ files in seconds exceeding velocity limits. | `HIGH` | $50 - 74$ | `BEHAVIORAL_ALERT` (Mass transfer flagged) |
| **5** | **Cryptographic Integrity Failure** | File tampered with in transit (hash mismatch: source $\ne$ destination). | `CRITICAL` | $75 - 100$ | `IMMEDIATE_INCIDENT` + Vault created |
| **6** | **Multi-Vector Critical Exfiltration** | Private keys + USB target + after-hours + mass velocity + ML anomaly. | `CRITICAL` | $80 - 100$ | `CRITICAL_EVIDENCE_SEAL` + Priority alert + Vault |

---

## 11. Testing & Quality Assurance

SentinelDLP maintains an automated test suite executed via `pytest`:
```bash
./sentineldlp test
# or
pytest tests/ -v
```

### Test Suite Structure (19 Automated Tests)
1. `tests/test_alerts.py`:
   - `test_alert_templates`: HTML and plaintext template rendering.
   - `test_alert_manager_deduplication_and_cooldown`: 15s aggregation and 30s cooldown logic.
2. `tests/test_classifier.py`:
   - `test_file_classifier_patterns`: Regex patterns, extensions, and directory paths.
3. `tests/test_database.py`:
   - `test_database_crud_operations`: Schema setup, indexes, and repository CRUD queries.
4. `tests/test_evidence.py`:
   - `test_forensic_timeline`: Event ordering and CSV timeline generation.
   - `test_evidence_collector_package_generation`: Creation of all 9 vault artifacts and sealed manifest.
   - `test_pdf_report_generator`: ReportLab PDF document compilation.
5. `tests/test_hashing.py`:
   - `test_calculate_bytes_hash`: In-memory hashing.
   - `test_file_hashing_and_dual`: 64 KB chunked streaming SHA-256 and MD5 computation.
   - `test_integrity_checker_match_and_mismatch`: Comparison of intact vs modified files.
6. `tests/test_ml.py`:
   - `test_feature_extractor`: 8D feature extraction and mapping.
   - `test_ml_train_predict_and_manager`: Training, joblib serialization, and inference.
7. `tests/test_monitoring.py`:
   - `test_process_tracker`: Process name, PID, and user attribution.
   - `test_usb_monitor_and_session`: USB mount detection and session statistics.
   - `test_event_collector_pipeline`: End-to-end event enrichment pipeline.
8. `tests/test_policy.py`:
   - `test_policy_and_rules_evaluation`: Declarative rules and policy boost calculation.
9. `tests/test_risk_engine.py`:
   - `test_risk_scoring_engine`: Deterministic additive weighting and severity threshold mapping.
10. `tests/test_sensitive_detector.py`:
    - `test_sensitive_data_detector`: Luhn checksum validation, regex matching, and data masking.
11. `tests/test_simulation.py`:
    - `test_simulation_scenarios`: Execution of all 6 simulation scenarios.

**Test Execution Status:** 19 Passed in ~16.5 seconds with 100% pass rate.

---

## 12. Security, Privacy, and Boundary Constraints

### 12.1 Privacy by Design
- **Zero Plaintext Credential Logging:** Real passwords, raw private keys, and full 16-digit credit card numbers are never stored in application logs or SQLite event columns.
- **Data Masking:** Sensitive strings are masked at the point of ingestion (`****-****-****-4242`, `j***@corp.example`, `[REDACTED_SECRET]`).
- **Environment Variable Isolation:** Sensitive credentials (such as SMTP mail passwords) are loaded strictly from OS environment variables (`SENTINELDLP_SMTP_PASSWORD`).

### 12.2 Boundary Disclaimers (Honest Architecture)
In compliance with engineering integrity principles:
1. **Host-Filesystem Scope:** SentinelDLP operates at the host operating system filesystem layer. It does not perform network packet capture (pcap) or decrypt TLS/HTTPS traffic.
2. **Process Attribution Resolution:** Without a custom kernel-level minifilter driver, ephemeral processes terminating in less than 5 milliseconds may have their PID/name attributed as `UNKNOWN` with `LOW` confidence due to OS handle recycling.
3. **Non-Destructive Posture:** SentinelDLP is configured by default in `MONITOR_ALERT` mode. It flags and preserves evidence rather than abruptly terminating user processes or unmounting drives.

---

## 13. Future Technical Roadmap

1. **Kernel-Level Drivers:** Implement a Windows Minifilter Driver (`FLTMGR`) and Linux eBPF hooks for guaranteed pre-write write blocking.
2. **Optical Character Recognition (OCR):** Integrate Tesseract OCR to extract and scan text embedded in images, scans, and PDF documents.
3. **Enterprise SIEM Forwarders:** Build native CEF (Common Event Format) and Syslog forwarders for Splunk, Elastic SIEM, and Microsoft Sentinel.
4. **Behavioral Baseline Clustering:** Extend ML with DBSCAN / Autoencoders to establish personalized baseline profiles per employee account.

---
*Documentation generated for SentinelDLP Version 1.0.0. All rights reserved.*
