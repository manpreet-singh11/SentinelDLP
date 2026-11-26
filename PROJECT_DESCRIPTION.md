# SentinelDLP — Complete System Architecture, Flowcharts & Working Guide

> **Project Name:** SentinelDLP — Intelligent Secure File Transfer Monitoring, Data Loss Prevention & Digital Forensics Platform  
> **Author & Developer:** Manpreet  
> **Repository Location:** `SentinelDLP/`  
> **Target Audience:** Security Engineers, SOC Analysts, System Auditors, Academic Evaluators  

---

## 1. Executive Summary & Purpose

**SentinelDLP** is an enterprise-grade, defensive endpoint cybersecurity platform designed to solve a critical blind spot in modern infrastructure: **unauthorized movement, leakage, or exfiltration of sensitive organizational data via removable media, network paths, and rogue local processes**.

While standard Antivirus (AV) and Endpoint Detection & Response (EDR) solutions focus on identifying malicious binaries (malware, ransomware, exploits), they are fundamentally blind to legitimate authorized users copying unencrypted confidential intellectual property, employee PII, or API keys to external drives.

SentinelDLP closes this gap by implementing:
1. **Real-time, non-blocking telemetry:** Filesystem monitoring via Watchdog and USB storage tracking without kernel driver instability.
2. **Multi-layer file & content DLP:** Path classification, filename matching, and regex deep content discovery equipped with the **Luhn mod-10 algorithm** for credit card validation and automated data masking.
3. **Cryptographic integrity verification:** Dual-algorithm streaming chunk hashing (SHA-256 and MD5) to verify if files were modified, corrupted, or tampered with during transfer.
4. **Behavioral velocity & temporal profiling:** Sliding-window tracking of transfer frequency (files per minute, mass transfers) and after-hours/weekend activity.
5. **Transparent, explainable risk scoring:** Deterministic 0–100 risk scoring where every penalty is itemized with clear human-readable justifications, supplemented by an **unsupervised Machine Learning (Isolation Forest)** anomaly score.
6. **Automated digital forensics vaulting:** Automated creation of sealed, court-ready forensic evidence dossiers (SHA-256 manifests, process trees, file timelines, chain-of-custody ledgers) when severe threats occur.
7. **SOC Operations Console:** A PySide6 desktop interface with dark neon aesthetics (Aurora theme) and multi-page ReportLab forensic PDF generation.

---

## 2. System Flowcharts & Visual Dataflows

### 2.1 End-to-End System Processing Pipeline Flowchart

The following flowchart illustrates the entire lifecycle of an event: from initial operating system action to alerting, database persistence, and forensic evidence sealing.

```mermaid
flowchart TD
    subgraph SENSORS["1. Ingestion & Sensing Layer"]
        A1["Filesystem Event<br/>(Watchdog Observer)"] --> Q["Asynchronous EventBus Queue<br/>(Thread-safe Queue)"]
        A2["USB Device Polling<br/>(Mount / Unmount Tracker)"] --> Q
    end

    subgraph WORKERS["2. Asynchronous EventBus Workers"]
        Q --> W1["EventBus Worker 1"]
        Q --> W2["EventBus Worker 2"]
        W1 --> EC["EventCollector<br/>(Pipeline Coordinator)"]
        W2 --> EC
    end

    subgraph PIPELINE["3. 15-Stage Detection & Enrichment Pipeline"]
        EC --> ST1["1. Temporal Correlation<br/>(5s Window: Detect COPY vs CREATE)"]
        ST1 --> ST2["2. Destination Classification<br/>(LOCAL / USB / NETWORK / CLOUD)"]
        ST2 --> ST3["3. Process & User Attribution<br/>(psutil Handle Scan & Confidence Level)"]
        ST3 --> ST4["4. Sensitivity Classification<br/>(CRITICAL, RESTRICTED, CONFIDENTIAL, etc.)"]
        ST4 --> ST5["5. Content Inspection & Masking<br/>(Luhn Checksum, API Keys, Private Keys)"]
        ST5 --> ST6["6. Streaming Cryptographic Hashing<br/>(SHA-256 Pre vs Post: MATCH / MISMATCH)"]
        ST6 --> ST7["7. Behavioral & Velocity Tracking<br/>(Files/min, Mass Transfer, After-Hours)"]
        ST7 --> ST8["8. Machine Learning Evaluation<br/>(Isolation Forest 8-D Feature Vector)"]
        ST8 --> ST9["9. Declarative Rules Evaluation<br/>(policies.json Violations)"]
        ST9 --> ST10["10. Deterministic Risk Scoring<br/>(0-100 Score + Human-Readable Reasons)"]
        ST10 --> ST11["11. Authorization Verdict<br/>(AUTHORIZED / UNAUTHORIZED / SUSPICIOUS)"]
        ST11 --> ST12["12. USB Session Metrics Update<br/>(Bytes Transferred & Sensitive Count)"]
    end

    subgraph STORAGE["4. Persistence & Security Logs"]
        ST12 --> DB[("SQLite Database<br/>(WAL Mode: file_events)")]
        ST12 --> SEC_LOG["Security Audit Log<br/>(logs/security.log)"]
    end

    subgraph TRIAGE["5. Severity Evaluation & Triage"]
        ST12 --> DEC{Risk >= 50?<br/>HIGH or CRITICAL}
        DEC -- No: LOW / MEDIUM --> LOG_ONLY["Log Event & Display in GUI Monitor"]
        DEC -- Yes: HIGH / CRITICAL --> INC["Trigger Incident & Alert Candidates"]
    end

    subgraph RESPONSES["6. Automated Forensics & Incident Actions"]
        INC --> AM["AlertManager<br/>(Cooldown: 30s | Aggregation: 15s)"]
        INC --> IM["IncidentManager<br/>(Creates INC-YYYY-XXXX)"]
        
        AM --> SMTP["SMTP TLS Dispatcher<br/>(Email Notification with Masked Data)"]
        IM --> VAULT["Forensic Evidence Vault<br/>(evidence_vault/INC-XXXX/)"]
        
        VAULT --> V1["incident.json & events.json"]
        VAULT --> V2["timeline.csv & affected_files.csv"]
        VAULT --> V3["hashes.txt & process_info.json"]
        VAULT --> V4["chain_of_custody.json"]
        VAULT --> V5["manifest_sha256.txt (Cryptographic Seal)"]
        
        IM --> PDF["ReportLab Forensic PDF Generator<br/>(reports_archive/SentinelDLP_Report.pdf)"]
    end

    subgraph SOC["7. SOC Operations Console"]
        DB --> GUI["PySide6 Desktop Dashboard<br/>(Overview, Monitor, Triage, Vault, Simulator)"]
        VAULT --> GUI
    end
```

---

### 2.2 The 15-Step Event Enrichment Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor OS as OS / User
    participant FS as Watchdog Monitor
    participant EB as EventBus (Queue)
    participant EC as EventCollector
    participant CL as Classifier & Content Scanner
    participant CRYPT as Cryptographic Hasher
    participant BEH as Behavioral Analyzer
    participant ML as Isolation Forest ML
    participant RISK as Risk & Policy Engine
    participant DB as SQLite WAL Database
    participant EV as Evidence Vault Manager

    OS->>FS: Writes / Copies file to USB or folder
    FS->>EB: publish("raw:filesystem_event", raw_data)
    EB->>EC: Worker thread delivers event payload
    
    EC->>EC: Correlates with recent events (detects COPY)
    EC->>CL: Classify path, extension & scan content (Luhn CC, keys)
    CL-->>EC: Sensitivity (e.g. CRITICAL) + Masked samples
    
    EC->>CRYPT: Compute streaming SHA-256 pre & post hashes
    CRYPT-->>EC: Hash digest + Integrity status (MATCH / MISMATCH)
    
    EC->>BEH: Update rolling window for user
    BEH-->>EC: Velocity (files/min), Mass burst flag, After-hours flag
    
    EC->>ML: Pass 8-dimensional feature vector
    ML-->>EC: Anomaly score (0.0 to 1.0)
    
    EC->>RISK: Compute weighted score (0–100) + policy checks
    RISK-->>EC: Final Risk Score + Severity + Itemized reasons
    
    EC->>DB: INSERT into file_events (Normalized event record)
    
    alt Event Severity is HIGH or CRITICAL
        EC->>EV: Create/Update incident & build evidence package
        EV->>EV: Assemble JSON, CSV, hashes & write manifest_sha256.txt
        EV->>DB: INSERT into incidents & evidence_records
    end
```

---

### 2.3 Incident Management State Transition Diagram

Every security incident in SentinelDLP follows a deterministic forensic lifecycle designed to prevent alert fatigue and support formal analyst triage:

```mermaid
stateDiagram-v2
    [*] --> NEW: High/Critical Event Triggered
    
    NEW --> INVESTIGATING: SOC Analyst opens dossier
    
    INVESTIGATING --> CONFIRMED: Verified malicious exfiltration / unauthorized breach
    INVESTIGATING --> FALSE_POSITIVE: Verified authorized business exception
    INVESTIGATING --> RESOLVED: Corrective action taken (remediation completed)
    
    CONFIRMED --> RESOLVED: Quarantine / Disciplinary / Legal action completed
    FALSE_POSITIVE --> RESOLVED: Policy whitelist adjusted
    
    RESOLVED --> [*]: Case archived in evidence vault
```

---

## 3. High-Level System Architecture

SentinelDLP follows an **11-Layer Clean Architecture**, ensuring modularity, isolation of concerns, testability, and zero thread contention.

```
+-------------------------------------------------------------------------------+
|                      Layer 11: Interface & Reporting                          |
|    - PySide6 SOC Desktop Dashboard (Aurora Dark Neon Theme / Neo GUI)        |
|    - Multi-Page Forensic PDF Report Generator (ReportLab Platypus)            |
|    - Interactive CLI (CLI daemon, simulation, triage, report generation)      |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 10: Alert & Notification                           |
|    - AlertManager: Cooldown periods (30s) & Aggregation windows (15s)         |
|    - EmailAlertService: Python smtplib with TLS over Port 587                 |
|    - Sensitive Data Redaction: Passwords and keys masked in notifications    |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 9: Relational Persistence & Vault                  |
|    - SQLite3 Database with Write-Ahead Logging (WAL) Mode enabled             |
|    - Repository Pattern: Event, Incident, Alert, USB, Evidence, Settings      |
|    - Tamper-Evident Evidence Vault: 9 structured forensic files per incident   |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 8: Machine Learning Anomaly Engine                 |
|    - Unsupervised Isolation Forest (100 Estimators, 5% Contamination)         |
|    - StandardScaler feature normalization                                     |
|    - 8-Dimensional Feature Vector: size, dest, sens, hour, after-hours, fpm  |
|    - Cold-start automated baseline training and graceful fallback             |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 7: Policy & Transparent Risk Scoring               |
|    - Deterministic 0-100 additive scoring model                               |
|    - Severity classification: LOW (0-24), MEDIUM (25-49), HIGH (50-74),       |
|      CRITICAL (75-100)                                                        |
|    - Declarative JSON Rules Engine (policies.json)                            |
|    - Every risk decision produces human-readable bulleted justifications      |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 6: Behavioral Velocity & Attribution               |
|    - ProcessTracker: Active file-handle scanning via psutil + process tree    |
|    - Confidence Levels: CONFIRMED, HIGH, MEDIUM, LOW, UNKNOWN                 |
|    - Rolling 60-second temporal window tracking files/minute and mass bursts  |
|    - After-hours (22:00-06:00) and weekend activity detector                  |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 5: Cryptographic Integrity Verification            |
|    - Streaming 64 KB chunk hash computation (hashlib)                         |
|    - Primary SHA-256 + Legacy MD5 dual-hashing without reading full RAM       |
|    - Pre- vs. Post-transfer comparison: MATCH vs MISMATCH (tamper detection)  |
|    - File-lock exponential retry mechanism                                    |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 4: Classification & Deep Content DLP               |
|    - FileClassifier: Directory mapping, filename regex, extension rules       |
|    - SensitiveDataDetector: Deep content scanning for text files (< 2 MB)     |
|    - Regex patterns for API keys, private keys, passwords, employee IDs       |
|    - Mathematical Luhn Algorithm (mod 10) for valid Credit Card detection     |
|    - Automated masking engine for PII and credentials                         |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 3: Correlation & Normalization                     |
|    - EventCollector: Master pipeline orchestrator                             |
|    - Sliding 5.0-second correlation window matching CREATE/MODIFY to COPIED   |
|    - Normalization into FileSecurityEvent dataclass                           |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 2: Core Asynchronous Event Bus                     |
|    - Thread-safe Queue (maxsize=10,000)                                       |
|    - Multi-worker daemon thread pool (EventBusWorker-1, EventBusWorker-2)     |
|    - Publish/Subscribe topic routing (raw events, processed, incident alerts) |
+-------------------------------------------------------------------------------+
                                       |
+-------------------------------------------------------------------------------+
|                      Layer 1: Sensors & System Ingestion                      |
|    - FileSystemMonitor: Watchdog recursive directory observer                 |
|    - USBMonitor: Polling thread for removable block devices and mount points  |
|    - Platform Compatibility Layer: Windows & Linux abstraction adapters       |
+-------------------------------------------------------------------------------+
```

---

## 4. Complete Technology Stack Matrix

| Domain | Technology / Library | Version | Function in SentinelDLP |
| :--- | :--- | :--- | :--- |
| **Runtime Language** | Python | 3.11+ (Tested on 3.14) | Core asynchronous engine and business logic |
| **Filesystem Telemetry** | `watchdog` | >= 3.0.0 | Low-overhead directory event notifications |
| **System & Process Attribution** | `psutil` | >= 5.9.0 | Active process open-handle inspection and process tree resolution |
| **Cryptographic Primitives** | `hashlib` | Standard Library | Streaming SHA-256 and MD5 cryptographic integrity digests |
| **Relational Database** | `sqlite3` (WAL Mode) | Standard Library | High-concurrency ACID storage for events, incidents, and audit trails |
| **Machine Learning** | `scikit-learn` | >= 1.3.0 | Unsupervised `IsolationForest` anomaly scoring and outlier detection |
| **Feature Processing** | `pandas`, `numpy` | >= 2.0.0, >= 1.24.0 | Numerical feature vector creation and normalization matrices |
| **SOC Desktop GUI** | `PySide6` (Qt6) | >= 6.5.0 | Dark-mode Operations Console with Aurora fluid animations |
| **Forensic PDF Reports** | `reportlab` | >= 4.0.0 | Multi-page forensic PDF generation with Flowable tables and charts |
| **Alert Transport** | `smtplib`, `email` | Standard Library | TLS-encrypted SMTP security alert dispatcher |
| **Model Persistence** | `joblib` | >= 1.3.0 | Serializing and loading the trained model and StandardScaler |
| **Testing & Quality Assurance** | `pytest` | >= 7.0.0 | Comprehensive automated test suite across all 11 layers |

---

## 5. Detailed Working of Every Subsystem

### 5.1 System Orchestration & Startup Lifecycle (`main.py`)

When SentinelDLP starts, `main.py` executes the following sequence:
1. **Logging Initialization:** Configures rotating logs in `logs/` for application events (`application.log`), security violations (`security.log`), and runtime errors (`error.log`) using `config/logging_config.json`.
2. **Configuration Loading:** Reads `config/settings.json` and normalizes relative paths against `PROJECT_ROOT`.
3. **Subsystem Context Wiring (`build_system_context`):**
   - Connects to SQLite with WAL mode.
   - Instantiates all repositories (`EventRepository`, `IncidentRepository`, `AlertRepository`, `USBRepository`, `EvidenceRepository`, `SettingsRepository`).
   - Starts the asynchronous `EventBus` with 2 background worker threads.
   - Loads the ML model or automatically trains a baseline model via `ModelManager.ensure_model_exists()`.
   - Initializes `EvidenceCollector`, `IncidentManager`, `AlertManager`, and `ForensicReportGenerator`.
   - Wires up `ProcessTracker`, `USBMonitor`, `EventCollector`, and `FileSystemMonitor`.
   - Mounts the `SimulationEngine` with pre-configured attack scenarios.
4. **Execution Routing:** Depending on CLI arguments, launches the persistent monitoring daemon, the PySide6 SOC Dashboard, the threat simulator, or generates PDF forensic reports.

---

### 5.2 Sensor & Ingestion Subsystems (`monitoring/`)

#### 1. FileSystemMonitor (`monitoring/filesystem_monitor.py`)
- Employs the `watchdog.observers.Observer` to monitor directory trees recursively.
- Translates native OS notifications (`FileCreatedEvent`, `FileModifiedEvent`, `FileDeletedEvent`, `FileMovedEvent`) into SentinelDLP `raw:filesystem_event` envelopes.
- **Exclusion Filtering:** Automatically drops noise from temporary file extensions (`.tmp`, `.swp`, `.lock`, `~`) and internal system paths to keep CPU utilization minimal.

#### 2. USBMonitor (`monitoring/usb_monitor.py`)
- Executes a background polling thread every 2.0 seconds (customizable).
- Queries the `platform_compat` adapter to detect newly mounted removable drives or the educational simulated USB mount (`simulation_data/simulated_usb`).
- Manages an active `USBSession` object that tracks device ID, volume mount point, plug-in timestamp, total files copied, cumulative bytes, and maximum risk score.
- Publishes `USB_CONNECTED` and `USB_DISCONNECTED` events to the EventBus.

#### 3. ProcessTracker (`monitoring/process_tracker.py`)
- Solves the attribution question: *Who and what moved the file?*
- Iterates active processes using `psutil`, inspecting open file descriptors (`proc.open_files()`) to match the target file path.
- Resolves executable name, PID, full command line, process owner, and parent process name.
- **Forensic Accuracy Rule:** If an open file handle is locked or terminated instantaneously, the tracker attributes the event as `UNKNOWN` with `ConfidenceLevel.LOW`, preventing fabricated forensic data.

---

### 5.3 Asynchronous Event Bus & Temporal Correlation (`core/`)

#### EventBus (`core/event_bus.py`)
- Implements a singleton, thread-safe asynchronous message bus backed by `queue.Queue(maxsize=10000)`.
- Sensors publish raw events without waiting for heavy disk I/O, hash calculation, or database queries.
- Worker threads (`EventBusWorker-1`, `EventBusWorker-2`) pop tasks and dispatch them to registered subscriber callbacks.

#### Temporal Correlation Engine (`monitoring/event_collector.py`)
- Standard OS kernels report a file copy as a sequence of independent `CREATED` and `MODIFIED` events at the destination, losing connection to the source file.
- SentinelDLP solves this with an in-memory sliding cache (`_recent_source_events`, default 5.0 seconds).
- When a `CREATED` event occurs, the engine checks recent source events for a matching filename and compatible file size (within 1024 bytes).
- If matched, the event type is upgraded to `EventType.COPIED`, the true source path is linked, and confidence is set to `ConfidenceLevel.HIGH`.

---

### 5.4 Multi-Vector Classification & Deep Content DLP (`detection/`)

#### FileClassifier (`detection/classifier.py`)
Classifies file sensitivity into 5 tiers:
1. `CRITICAL`: Private cryptographic keys (`.pem`, `.key`), credential databases, SSH keys.
2. `RESTRICTED`: Merger & acquisition strategies, customer PII records, trade secrets.
3. `CONFIDENTIAL`: Financial audits, salary spreadsheets, quarterly performance sheets.
4. `INTERNAL`: Internal staff guides, weekly meeting minutes, internal documentation.
5. `PUBLIC`: Press releases, public announcements, open system specifications.

Evaluated in priority order:
1. **Filename Patterns:** Regex matching sensitive keywords (`*salary*`, `*credential*`, `*key*`, `*merger*`).
2. **File Extensions:** Designated extensions (`.pem`, `.key`, `.db`, `.kdbx`).
3. **Directory Hierarchy:** Parent folder names (e.g. `restricted/`, `confidential/`, `public/`).

#### SensitiveDataDetector (`detection/sensitive_data_detector.py`)
- Scans textual files (`.txt`, `.csv`, `.json`, `.log`, `.xml`, `.md`, `.env`, `.cfg`, `.ini`) up to 2 MB.
- Employs optimized regular expressions to discover:
  - **Emails:** RFC 5322 compliant regex.
  - **Phone Numbers:** International and US phone formats.
  - **Credit Card Numbers:** Major credit card number patterns.
  - **API Keys & Tokens:** Generic and high-entropy secret patterns (`api_key = "..."`).
  - **Private Cryptographic Keys:** `-----BEGIN RSA PRIVATE KEY-----` headers.
  - **Password Assignments:** `password = "..."` assignments.

#### Mathematical Credit Card Validation (Luhn Checksum)
To eliminate false positives from random 16-digit numbers, candidate card numbers are verified using the **Luhn Algorithm (Mod 10 Checksum)**:
$$\sum_{i=1}^{n} d_i' \equiv 0 \pmod{10}$$
Where every second digit from the right is doubled (and subtracts 9 if $> 9$). Only strings passing this mathematical checksum are flagged as credit cards.

#### Privacy-Preserving Data Masking
Discovered sensitive data is never stored in plaintext within logs or databases:
- Email: `j***@corp.example`
- Credit Card: `****-****-****-1234`
- API Keys / Passwords / RSA Keys: `[REDACTED_SECRET]`

---

### 5.5 Cryptographic Integrity Verification (`integrity/`)

Located in `integrity/hashing.py` and `integrity/integrity_checker.py`:
- Calculates streaming cryptographic digests using 64 KB chunks (`DEFAULT_CHUNK_SIZE = 65536`), preventing memory exhaustion when hashing large multi-gigabyte files.
- Computes **SHA-256** (primary) and **MD5** (legacy forensic support).
- **In-Transit Tamper Detection:** Compares pre-transfer hash ($H_{\text{source}}$) with post-transfer hash ($H_{\text{dest}}$):
  - If $H_{\text{source}} == H_{\text{dest}} \rightarrow$ `IntegrityStatus.MATCH`
  - If $H_{\text{source}} \neq H_{\text{dest}} \rightarrow$ `IntegrityStatus.MISMATCH` (Triggers an immediate +35 risk penalty and CRITICAL tamper incident)
- **Retry Handling:** Includes exponential backoff retries (up to 3 attempts with 0.1s delay) to handle Windows file-locking race conditions during active writes.

---

### 5.6 Behavioral Velocity & Temporal Profiling (`detection/behavioral_analyzer.py`)

Maintains an in-memory sliding window history per user (default 60 seconds):
- **Transfer Velocity:** Computes real-time files per minute:
  $$\text{FPM} = \frac{\text{Event Count}}{\text{Window Seconds}} \times 60$$
- **Mass Transfer Detection:** If the number of files transferred within the window breaches the threshold ($\ge 15$ files), flags `is_mass_transfer = True` (+20 risk penalty).
- **After-Hours Anomaly:** Compares timestamps against business hours (standard: 06:00 to 22:00) and working days (Monday–Friday). Transfers occurring late at night or on weekends are flagged `is_after_hours = True` (+15 risk penalty).

---

### 5.7 Machine Learning Anomaly Detection (`ml/`)

#### 1. Feature Vectorization (`ml/feature_engineering.py`)
Transforms each security event into an 8-dimensional numerical feature vector:

| Index | Feature Name | Description / Encoding |
| :---: | :--- | :--- |
| `0` | `size_bytes` | File size in bytes (float) |
| `1` | `destination_type_code` | Categorical integer mapping: LOCAL=0, APPROVED=1, NETWORK=2, CLOUD=3, UNKNOWN=4, USB=5 |
| `2` | `sensitivity_code` | Ordinal encoding: PUBLIC=0, INTERNAL=1, CONFIDENTIAL=2, RESTRICTED=3, CRITICAL=4 |
| `3` | `hour_of_day` | Hour of timestamp (0.0 to 23.0) |
| `4` | `is_after_hours` | Binary indicator (1.0 = outside business hours / weekend, 0.0 = normal) |
| `5` | `files_per_minute` | Rolling velocity metric (float) |
| `6` | `is_mass_transfer` | Binary indicator (1.0 = velocity burst $\ge 15$, 0.0 = normal) |
| `7` | `sensitive_patterns_count`| Total count of sensitive patterns discovered in content |

#### 2. Isolation Forest Model (`ml/train.py`, `ml/predict.py`)
- Employs `sklearn.ensemble.IsolationForest` configured with 100 estimators and 5% contamination rate (`contamination=0.05`).
- Normalizes features using `sklearn.preprocessing.StandardScaler`.
- Converts raw decision function output into a normalized anomaly score ranging from $0.0$ (completely normal) to $1.0$ (severe anomaly).
- When the anomaly score exceeds $0.60$, a +20 risk penalty is applied with an explicit explanation.
- **Fail-Safe Operation:** If no model file exists, SentinelDLP automatically trains a baseline model on synthetic enterprise distributions. If scikit-learn is unavailable, ML defaults to `0.0` without interrupting rule evaluation.

---

### 5.8 Declarative Policy & Transparent Risk Engine (`detection/risk_engine.py`)

#### Deterministic Scoring Formula
Every event is scored transparently on an integer scale from 0 to 100:
$$\text{Risk Score} = \min\left(100, \sum W_i + \text{Policy Boost}\right)$$

#### Weight Configuration Matrix

| Dimension | Trigger Condition | Weight ($W_i$) |
| :--- | :--- | :---: |
| **Sensitivity** | File classified as `CRITICAL` | **+35** |
| **Sensitivity** | File classified as `RESTRICTED` | **+25** |
| **Sensitivity** | File classified as `CONFIDENTIAL` | **+15** |
| **Destination** | Destination is Removable Storage / `USB` | **+25** |
| **Destination** | Destination is `UNKNOWN` or unverified path | **+20** |
| **Destination** | Destination is Remote `NETWORK_SHARE` | **+15** |
| **Integrity** | Cryptographic mismatch / Tampering (`MISMATCH`) | **+35** |
| **Velocity** | Mass transfer velocity threshold breached ($\ge 15$ files) | **+20** |
| **Temporal** | Outside standard business hours or weekend | **+15** |
| **Attribution** | Initiated by CLI/script interpreter (`powershell`, `cmd`, `bash`, `python`) | **+20** |
| **Content Discovery**| High-risk secrets found (API key, private key, password, credit card) | **+25** |
| **Machine Learning**| Isolation Forest anomaly score $> 0.60$ | **+20** |
| **Policy Violation**| Explicit rule trigger from `policies.json` | **+10 to +30** |

#### Severity Thresholds
- **LOW:** $0 \le \text{Score} \le 24$ (Routine operations, logged only)
- **MEDIUM:** $25 \le \text{Score} \le 49$ (Policy warnings, dashboard highlight)
- **HIGH:** $50 \le \text{Score} \le 74$ (Security incident candidate, alert dispatch)
- **CRITICAL:** $75 \le \text{Score} \le 100$ (Immediate priority incident, evidence sealing, alert dispatch)

Every evaluation outputs a list of human-readable justifications, ensuring zero "black-box" decisions.

---

### 5.9 Database Architecture (`database/`)

The platform utilizes SQLite configured with **Write-Ahead Logging (WAL)** mode (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`), enabling non-blocking concurrent reads while background workers write telemetry.

```mermaid
erDiagram
    FILE_EVENTS {
        string id PK
        real timestamp
        string event_type
        string source_path
        string destination_path
        string filename
        string extension
        integer size_bytes
        string user
        string process_name
        integer pid
        string process_path
        string hash_before
        string hash_after
        string hash_algorithm
        string integrity_status
        string destination_type
        string sensitivity
        string authorization
        integer risk_score
        string severity
        string detection_reasons
        string confidence
        string incident_id FK
        integer is_mass_transfer
        integer is_after_hours
        real ml_anomaly_score
        string content_patterns
    }

    INCIDENTS {
        string id PK
        string title
        string severity
        integer risk_score
        real created_at
        real updated_at
        string user
        string source
        string destination
        integer affected_files_count
        string processes
        string detection_reasons
        string status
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
        string channel
        string status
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
        string action
        string actor
        real timestamp
        string details
    }

    SYSTEM_SETTINGS {
        string key PK
        string value
        real updated_at
    }

    INCIDENTS ||--o{ FILE_EVENTS : "aggregates"
    INCIDENTS ||--o{ ALERTS : "triggers"
    INCIDENTS ||--o{ EVIDENCE_RECORDS : "contains"
    EVIDENCE_RECORDS ||--o{ CHAIN_OF_CUSTODY : "tracks"
```

---

### 5.10 Digital Forensics Evidence Vault & Sealing (`evidence/`)

When an event triggers HIGH or CRITICAL severity, the `EvidenceCollector` constructs a sealed forensic archive inside `evidence_vault/<incident_id>/`.

Each vault directory contains 9 tamper-evident forensic artifacts:
1. `incident.json`: Structured incident metadata, risk scores, and detection reasons.
2. `events.json`: Complete telemetry envelopes for all linked events.
3. `timeline.csv`: Normalized chronological sequence of events for forensic timeline reconstruction.
4. `affected_files.csv`: Tabular inventory of affected files, extensions, sizes, sensitivities, and hashes.
5. `hashes.txt`: Cryptographic report contrasting pre- and post-transfer SHA-256 digests.
6. `process_info.json`: Detailed process attribution, PIDs, executable paths, and command lines.
7. `usb_info.json`: Device metadata, mount points, serial numbers, and session transfer statistics.
8. `chain_of_custody.json`: Tamper-evident ledger logging all evidence acquisitions, views, and analyst status changes.
9. `manifest_sha256.txt`: **Cryptographic Seal** containing the SHA-256 hash of every single file in the evidence vault. Any subsequent alteration of evidence invalidates this seal.

---

### 5.11 Alerting & Deduplication Engine (`alerts/`)

Located in `alerts/alert_manager.py`:
- **Thresholding:** Dispatches alerts only for events meeting `minimum_severity` (default `HIGH`).
- **Grouping Key:** Deduplicates alerts using the composite key: `User:DestinationType`.
- **Aggregation Window (15 seconds):** When a user copies multiple sensitive files in a burst, SentinelDLP aggregates them into a single comprehensive incident notification rather than flooding the analyst's inbox.
- **Cooldown Window (30 seconds):** Suppresses redundant notifications for the same user and destination until the cooldown expires.
- **Transport Security:** Employs standard Python `smtplib` with `starttls()` over port 587. Passwords and API credentials are sourced securely from environment variables (`SENTINELDLP_SMTP_USER`, `SENTINELDLP_SMTP_PASSWORD`).

---

### 5.12 Forensic PDF Report Generation (`reports/`)

Located in `reports/report_generator.py`:
- Generates official SOC investigation PDF documents stored in `reports_archive/`.
- Built with **ReportLab Platypus** Flowable typography, featuring:
  1. **Header Banner & Executive Summary:** Incident ID, classification, severity badge, and overall assessment.
  2. **Incident Overview Metadata Table:** Attributed user, destination, timestamp, and affected file counts.
  3. **Risk Analysis Breakdown:** Itemized risk score table detailing every contributing factor.
  4. **File Activity & Cryptographic Integrity Table:** Filenames, sensitivities, source/destination paths, SHA-256 digests, and MATCH/MISMATCH statuses.
  5. **Chronological Forensic Timeline:** Exact microsecond narrative of actions.
  6. **Recommended Incident Response Actions:** Prescribed NIST/SANS containment and remediation steps based on observed severity.
  7. **Technical Forensic Attestation:** Cryptographic sealing statement confirming chain of custody integrity.

---

### 5.13 SOC Desktop Console (`gui/`)

SentinelDLP provides an advanced desktop SOC operations console built with PySide6 (Qt6):
- **Aurora Redesign (`gui/neo.py`):** An animated, dark neon glassmorphism UI with drifting background gradients, real-time KPI scorecards, severity color coding, and responsive tabs.
- **Classic Fallback (`gui/main_window.py`):** A clean dark-mode operational dashboard.
- **Operational Views:**
  1. **Dashboard Overview:** 6 real-time KPI metrics cards and live incidents table.
  2. **Live Event Monitor:** Real-time event feed with instant text search, severity dropdown filtering, and an event inspector panel.
  3. **Incident Management:** Analyst triage workflow (`NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`) with modal prompts for required analyst justification notes.
  4. **Forensic Evidence & Vault:** Visual chronological timeline, SHA-256 manifest explorer, and direct OS explorer buttons to view sealed vault directories.
  5. **Simulation Center:** One-click execution of the 6 threat scenarios with streaming log output.
  6. **Policies & Settings:** Live interactive configuration editor for thresholds and watch paths.

---

## 6. Threat Simulation Scenarios (Scenarios 1–6)

SentinelDLP includes 6 built-in, repeatable simulation scenarios in `simulation/scenarios.py` to test and demonstrate system capabilities without harming endpoint data:

```
+---------------------------------------------------------------------------------------------------+
| # | Scenario Name                 | Description                     | Expected Outcome             |
|---|-------------------------------|---------------------------------|------------------------------|
| 1 | Normal File Activity          | Public text notes copied to     | Severity: LOW (Risk: ~0-24)  |
|   |                               | approved destination            | Action: Log only             |
|---|-------------------------------|---------------------------------|------------------------------|
| 2 | Restricted Document Movement  | Restricted M&A strategy PDF     | Severity: MEDIUM/HIGH        |
|   |                               | moved to unapproved destination | Action: Policy alert         |
|---|-------------------------------|---------------------------------|------------------------------|
| 3 | Confidential USB Exfiltration | Confidential financial CSV      | Severity: HIGH (Risk: ~65)   |
|   |                               | copied to simulated USB         | Action: USB session + Alert  |
|---|-------------------------------|---------------------------------|------------------------------|
| 4 | Mass File Velocity Anomaly    | Rapid burst transfer of 18      | Severity: HIGH (Risk: ~65)   |
|   |                               | files in under 3 seconds        | Action: Behavioral alert     |
|---|-------------------------------|---------------------------------|------------------------------|
| 5 | Cryptographic Tamper Failure  | File content modified in transit| Severity: CRITICAL (Risk: 85)|
|   |                               | (Source SHA-256 != Dest SHA-256)| Action: Tamper incident      |
|---|-------------------------------|---------------------------------|------------------------------|
| 6 | Multi-Vector Critical Breach  | Private key + USB + mass burst  | Severity: CRITICAL (Risk: 95)|
|   |                               | + after-hours + ML anomaly      | Action: Evidence sealed + PDF|
+---------------------------------------------------------------------------------------------------+
```

---

## 7. Directory & File Organization Reference

```
SentinelDLP/
├── main.py                     # Master CLI entry point & component orchestrator
├── setup.py                    # Package installer (enables 'sentineldlp' CLI command)
├── requirements.txt            # Python dependencies (watchdog, psutil, reportlab, etc.)
├── pytest.ini                  # Pytest configuration
├── README.md                   # Quickstart guide and repository overview
├── PROJECT_DESCRIPTION.md      # This comprehensive architecture and flow guide
│
├── core/                       # Core Event Infrastructure
│   ├── constants.py            # Enums (Severity, Sensitivity, EventType, etc.)
│   ├── event.py                # FileSecurityEvent dataclass & serialization
│   ├── event_bus.py            # Thread-safe multi-worker asynchronous Queue
│   └── exceptions.py           # Custom exception hierarchy
│
├── monitoring/                 # Sensing & Telemetry Subsystems
│   ├── filesystem_monitor.py   # Watchdog filesystem event observer
│   ├── usb_monitor.py          # USB mount poller & session metric tracker
│   ├── process_tracker.py      # psutil open file handle & process tree tracker
│   └── event_collector.py      # 15-step enrichment pipeline coordinator
│
├── detection/                  # Detection & Scoring Engines
│   ├── classifier.py           # Sensitivity classifier (path, regex, extension)
│   ├── sensitive_data_detector.py # Content scanner (Luhn algorithm & data masking)
│   ├── destination_analyzer.py # Destination classifier (LOCAL, USB, NETWORK, etc.)
│   ├── behavioral_analyzer.py  # Velocity rolling window & after-hours analyzer
│   ├── rules_engine.py         # Declarative policy evaluator (policies.json)
│   └── risk_engine.py          # Deterministic 0-100 explainable risk scorer
│
├── integrity/                  # Cryptographic Integrity Subsystem
│   ├── hashing.py              # 64 KB streaming SHA-256 & MD5 dual hasher
│   └── integrity_checker.py    # Pre/Post transfer tamper verification
│
├── policy/                     # Security Policy & Enforcement
│   ├── policy_engine.py        # Violation resolution & policy boost calculation
│   └── authorization.py        # Status engine (AUTHORIZED, UNAUTHORIZED, etc.)
│
├── ml/                         # Machine Learning Component
│   ├── feature_engineering.py  # 8-dimensional numerical feature extractor
│   ├── model_manager.py        # Cold-start training & model lifecycle manager
│   ├── train.py                # Isolation Forest training script
│   └── predict.py              # Anomaly score inference engine
│
├── database/                   # Relational Persistence
│   ├── database.py             # SQLite WAL connection & schema initialization
│   └── repositories.py         # Repository pattern CRUD accessors
│
├── evidence/                   # Digital Forensics Vault Subsystem
│   ├── incident_manager.py     # Incident state machine & dossier tracker
│   ├── evidence_collector.py   # Assembles 9 sealed vault artifacts
│   ├── evidence_hasher.py      # Computes directory SHA-256 manifest
│   ├── timeline.py             # Normalized chronological timeline generator
│   └── chain_of_custody.py     # Tamper-evident audit ledger
│
├── alerts/                     # Notification Subsystem
│   ├── alert_manager.py        # Aggregation (15s) & Cooldown (30s) engine
│   ├── email_alert.py          # TLS SMTP email dispatcher
│   └── alert_templates.py      # HTML & plain-text alert formatting
│
├── reports/                    # Forensic PDF Reporting
│   └── report_generator.py     # ReportLab multi-page forensic PDF builder
│
├── gui/                        # PySide6 SOC Desktop Interface
│   ├── neo.py                  # Aurora modern neon dark theme & dashboard
│   ├── main_window.py          # Classic SOC Operations Console
│   ├── dashboard.py            # KPI cards & overview tables
│   ├── events.py               # Live event table with search & filtering
│   ├── incidents.py            # Analyst triage interface & notes editor
│   ├── evidence_viewer.py      # Visual timeline & sealed vault explorer
│   ├── simulation_view.py      # Interactive scenario execution runner
│   ├── settings_view.py        # Live JSON policy configuration editor
│   └── theme.py                # Dark theme stylesheets and color tokens
│
├── platform_compat/            # Cross-Platform Adapters
│   ├── base.py                 # Abstract OS platform interface
│   ├── windows.py              # Windows drive, mount & user queries
│   ├── linux.py                # Linux mount, procfs & user queries
│   └── detector.py             # Automatic OS adapter factory
│
├── simulation/                 # Threat Simulation Subsystem
│   ├── simulator.py            # Scenario execution engine
│   ├── scenarios.py            # Scenario definitions (1 through 6)
│   └── test_data_generator.py  # Generates test files and directories
│
├── config/                     # Configuration Files
│   ├── settings.json           # Global system parameters, paths, and thresholds
│   ├── policies.json           # Declarative DLP rules and actions
│   └── logging_config.json     # Log formatters, handlers, and rotating file rules
│
├── evidence_vault/             # Sealed forensic packages (one folder per incident)
├── reports_archive/            # Generated forensic investigation PDF reports
├── logs/                       # application.log, security.log, error.log
└── tests/                      # Automated test suite (pytest)
```

---

## 8. CLI Command & Operational Quick Reference

SentinelDLP can be operated via either `python main.py <command>` or `./sentineldlp <command>`:

| Command | Usage | Description |
| :--- | :--- | :--- |
| **`start`** | `python main.py start [-d]` | Starts the continuous background monitoring daemon (add `-d` to also launch GUI) |
| **`dashboard`** | `python main.py dashboard` | Launches the PySide6 Aurora SOC Operations Console |
| **`simulate`** | `python main.py simulate [1-6]` | Executes automated threat scenarios (e.g. `simulate 5` for integrity tamper test) |
| **`incidents`** | `python main.py incidents [ID]` | Lists all recorded incidents or displays a full forensic dossier for an incident ID |
| **`report`** | `python main.py report <ID>` | Compiles an official multi-page forensic PDF report in `reports_archive/` |
| **`status`** | `python main.py status` | Prints real-time system telemetry KPIs and counts |
| **`train`** | `python main.py train` | Retrains the baseline Machine Learning Isolation Forest model |
| **`test`** | `python main.py test` | Runs the automated `pytest` test suite across all subsystems |

---

## 9. Summary & Key Takeaways

SentinelDLP provides an end-to-end, forensically sound, and explainable Data Loss Prevention solution:
- **No black-box scores:** Every risk calculation produces clear bulleted justifications.
- **No data loss during transfers:** Dual streaming SHA-256 integrity checks immediately catch corruption or tampering.
- **Privacy-first:** Discovered sensitive information is masked before reaching logs or emails.
- **Legally defensible:** Incidents automatically assemble sealed SHA-256 evidence packages with chain of custody tracking.
- **High performance:** Asynchronous event queues and SQLite Write-Ahead Logging ensure endpoints remain responsive.
