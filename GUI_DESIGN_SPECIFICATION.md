# SentinelDLP — Comprehensive Project & GUI Design Specification

> **Target Audience:** UI/UX Designers, Frontend Developers, and Software Engineers redesigning or replacing the SentinelDLP Graphical User Interface.  
> **Project Root:** `SentinelDLP/`  
> **Current Tech Stack:** Python 3.11+, PySide6 (Qt6 for Python), SQLite3 (WAL mode), Watchdog, Psutil, Scikit-Learn, ReportLab.

---

## 1. Project Overview & Mission

**SentinelDLP** is a modular, defensive host-based cybersecurity platform engineered to protect enterprise endpoints from insider threats, accidental data leakage, and unauthorized removable media (USB) exfiltration.

It combines continuous non-blocking filesystem observation, deep content inspection (regex & Luhn algorithm), dual-hash streaming integrity verification (SHA-256 / MD5), explainable deterministic risk scoring (0–100), unsupervised machine learning anomaly detection (Isolation Forest), automated forensic evidence vault sealing, and an intuitive Security Operations Center (SOC) management console.

### The 14 Core Operational & Forensic Questions the GUI Answers
1. **What file activity occurred?** (`CREATED`, `MODIFIED`, `DELETED`, `MOVED`, `COPIED`, `ACCESSED`)
2. **When did it occur?** (High-precision microsecond Unix timestamp & ISO-8601 string)
3. **Which user performed it?** (Attributed OS username and active login session)
4. **Which process and PID were involved?** (Binary name, Process ID, command path)
5. **Where did the file originate?** (Source directory path and classification)
6. **Where did the file go?** (`LOCAL`, `USB`, `NETWORK_SHARE`, `CLOUD_FOLDER`, `UNKNOWN`)
7. **Was the file sensitive?** (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `CRITICAL`)
8. **Was the movement authorized?** (`AUTHORIZED`, `UNAUTHORIZED`, `SUSPICIOUS`, `EXCEPTION`)
9. **Was the file modified or corrupted in transit?** (`MATCH` vs `MISMATCH` SHA-256 integrity check)
10. **Was the destination suspicious?** (Checked against destination whitelist and USB paths)
11. **How risky was the event (0–100 score)?** (Deterministic additive score with itemized reasons)
12. **Should an administrator be alerted?** (SMTP TLS email with 15s aggregation and 30s cooldown)
13. **What evidence should be preserved in the vault?** (Sealed package with hashes, timelines, logs, and SHA-256 manifest)
14. **Can an investigator reconstruct the timeline afterward?** (Normalized chronological CSV, UI table, and PDF report)

---

## 2. System Architecture & Backend Contract

The GUI sits at Layer 11 of an 11-layer architecture:

```
[ Hardware / OS: Windows & Linux ]
        │
[ Layer 1: Ingestion & Monitoring ] ── (Watchdog, USB Poller, Psutil Process Tracker)
        │
[ Layer 2: Asynchronous EventBus ] ── (Thread-Safe Multi-Worker Queue)
        │
[ Layer 3: Correlation Engine ] ── (Sliding-window 5.0s correlation for COPIED operations)
        │
[ Layers 4, 5, 6: Detection, Integrity & Behavior ]
        ├── Classifier (Path, Extension, Filename)
        ├── Deep Content DLP (Regex, Luhn Credit Cards, API Keys, Private Keys, Masking)
        ├── Streaming Cryptographic Hasher (SHA-256 & MD5 in 64 KB chunks)
        └── Behavioral Analyzer (Rolling velocity tracker, after-hours detection)
        │
[ Layers 7 & 8: Policy, ML & Risk Engine ]
        ├── Declarative Policies (config/policies.json: POL-001 to POL-007)
        ├── Isolation Forest ML Engine (8-feature numerical anomaly detector)
        └── Deterministic Risk Scoring Engine (Additive 0–100 score)
        │
[ Layer 9: Relational Persistence & Vault ]
        ├── SQLite 3 (WAL mode: data/sentineldlp.db)
        └── Forensic Evidence Vault (evidence_vault/INC-XXXX/)
        │
[ Layer 10: Email Alerting Subsystem ] ── (SMTP TLS Dispatcher with aggregation)
        │
[ Layer 11: SOC Presentation Interfaces ]
        ├── Master CLI (main.py / sentineldlp)
        ├── Forensic PDF Report Generator (ReportLab: reports_archive/)
        └── SOC Desktop GUI (gui/)  <─── [YOU ARE DESIGNING / REPLACING THIS]
```

---

## 3. Current GUI Architecture & Structure

The GUI files currently reside in `SentinelDLP/gui/`:

| File | Purpose | Key Responsibilities |
|---|---|---|
| `main_window.py` | Primary Shell | Window container (1200x780 min), global styling, top tab navigation, status bar, and 5-second telemetry polling timer. |
| `dashboard.py` | SOC Telemetry Overview | 6 KPI metric cards, active incidents table with severity color badges, manual refresh button. |
| `events.py` | Live Telemetry Stream | Real-time event log, keyword search, severity filter dropdown, split-pane forensic detail inspector. |
| `incidents.py` | Incident Management & Triage | Incident triage list, status workflow actions (`INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), analyst justification notes, one-click PDF report generator. |
| `evidence_viewer.py` | Forensic Vault & Timeline | Incident selection dropdown, interactive chronological timeline table, SHA-256 evidence manifest viewer, "Open Vault Folder" OS shortcut. |
| `simulation_view.py` | Demonstration Center | Scenario cards for Scenarios 1–6, "Run All" batch execution, streaming live monospace terminal console. |
| `settings_view.py` | Configuration & Policies | Monospace JSON configuration editor, syntax validation, "Reload from Disk", "Save Configuration". |
| `theme.py` | Design Tokens & Stylesheet | Dark theme stylesheet (CSS/QSS), severity badge colors, card border accents. |
| `__init__.py` | Package Initializer | Exports views and version metadata. |

---

## 4. Screen-by-Screen Detailed Functional Breakdown

### Screen 1: Dashboard Overview (`DashboardView`)
* **Purpose:** Executive summary and real-time situational awareness for SOC analysts.
* **Header:**
  - Title: "Security Operations Center (SOC) Overview"
  - Subtitle: "Real-time telemetry, threat severity scores, and active endpoint incidents."
  - Action Button: `[ Refresh Telemetry ]`
* **KPI Metrics Grid (6 Metric Cards):**
  1. **Total Events Monitored** (Color accent: `#3b82f6` Blue) — Total count of recorded filesystem events.
  2. **Critical Threat Events** (Color accent: `#ef4444` Red) — Count of events scoring $\ge 75$ risk.
  3. **High Risk Transfers** (Color accent: `#f97316` Orange) — Count of events scoring $50–74$ risk.
  4. **Removable USB Movements** (Color accent: `#a855f7` Purple) — Count of file movements to/from USB drives.
  5. **Sensitive Data Alerts** (Color accent: `#ec4899` Pink) — Count of files containing PII, cards, or keys.
  6. **Tamper / Integrity Errors** (Color accent: `#eab308` Yellow) — Count of cryptographic hash mismatches.
* **Active Incidents Table:**
  - Section Title: "Active Security Incidents Requiring Analyst Review"
  - Columns:
    1. `Incident ID` (e.g., `INC-2026-C2AE`)
    2. `Severity` (Badge: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
    3. `Risk Score` (Badge: 0–100)
    4. `Title` (e.g., "Critical Data Exfiltration to Removable USB Storage")
    5. `User` (e.g., `analyst_john` or OS user)
    6. `Destination` (e.g., `USB (/media/usb0)`)
    7. `Status` (`NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`)

---

### Screen 2: Live Event Monitor (`EventsView`)
* **Purpose:** Real-time stream of all endpoint filesystem telemetry with immediate deep-inspection capabilities.
* **Control Bar:**
  - Search Input: Filter text field (`"Filter by filename, user, process, or destination..."`) with live instantaneous filtering.
  - Severity Filter Dropdown: `All Severities`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
  - Action Button: `[ Refresh Events ]` (fetches latest 300 events from SQLite).
* **Events Table (Upper Splitter Pane):**
  - Columns:
    1. `Timestamp` (Formatted: `YYYY-MM-DD HH:MM:SS`)
    2. `Event` (`COPIED`, `CREATED`, `MODIFIED`, `MOVED`, `DELETED`, `ACCESSED`)
    3. `Filename` (e.g., `customer_passwords.csv`, `financial_q3.xlsx`)
    4. `Sensitivity` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `CRITICAL`)
    5. `Destination` (`LOCAL`, `USB`, `NETWORK_SHARE`, `CLOUD_FOLDER`, `UNKNOWN`)
    6. `User` (Attributed OS username)
    7. `Process` (Process name & PID, e.g., `python.exe (PID: 4920)`)
    8. `Risk` (Score badge 0–100)
    9. `Integrity` (`MATCH`, `MISMATCH`, `NOT_APPLICABLE`)
* **Forensic Event Inspector (Lower Splitter Pane):**
  - Displays selected event's full forensic envelope:
    - Event ID and exact microsecond epoch.
    - Full source path $\rightarrow$ destination path.
    - File size in bytes.
    - SHA-256 pre-transfer and post-transfer cryptographic hashes.
    - Matched DLP sensitive tokens (masked, e.g., `****-****-****-1234`).
    - Isolation Forest ML anomaly score and outlier flag.
    - Itemized risk scoring explanation breakdown.

---

### Screen 3: Incident Management & Analyst Triage (`IncidentsView`)
* **Purpose:** Investigation queue where security analysts triage alerts, document findings, flag false positives, and compile official forensic reports.
* **Action Toolbar:**
  - Filter Dropdown: `All Incidents`, `NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`.
  - Button `[ Investigate ]` $\rightarrow$ Transitions selected incident to `INVESTIGATING`.
  - Button `[ Confirm Incident ]` (Red `#ef4444`) $\rightarrow$ Confirms active security breach.
  - Button `[ Mark False Positive ]` (Green `#16a34a`) $\rightarrow$ Prompts for analyst rationale, sets status to `FALSE_POSITIVE`.
  - Button `[ Resolve ]` $\rightarrow$ Closes incident with resolution notes.
  - Button `[ Generate PDF Report ]` $\rightarrow$ Compiles comprehensive forensic investigation PDF into `reports_archive/`.
  - Button `[ Refresh ]` $\rightarrow$ Reloads incident queue.
* **Incidents Table (Upper Splitter Pane):**
  - Columns: `Incident ID`, `Severity`, `Risk`, `Title`, `User`, `Files Count`, `Status`.
* **Incident Investigation Dossier (Lower Splitter Pane):**
  - Shows complete incident summary: description, timestamp, attributed user, destination, primary policy violated, total affected files, and audit trail of analyst notes.

---

### Screen 4: Forensic Evidence Vault & Chain of Custody (`EvidenceView`)
* **Purpose:** Inspect legally defensible evidence packages preserved on disk, verify cryptographic manifests, and review chronological action timelines.
* **Header Controls:**
  - Dropdown: "Select Incident Evidence Package" (populates with incident ID, severity, and timestamp).
  - Button: `[ Open Vault Folder ]` (Launches OS File Explorer / Nautilus directly at `evidence_vault/<incident_id>/`).
  - Button: `[ Refresh ]`.
* **Reconstructed Forensic Timeline Table (Upper Splitter Pane):**
  - Columns:
    1. `Time` (Chronological timestamp)
    2. `Severity` (Color-coded severity badge)
    3. `Event Type` (`FILE_ACCESS`, `FILE_TRANSFER`, `USB_MOUNT`, `TAMPER_DETECTED`)
    4. `Actor` (User / Process name)
    5. `Resource` (File path or device mount)
    6. `Action Summary` (Human-readable narrative)
* **Cryptographic Evidence Manifest & Chain-of-Custody Ledger (Lower Splitter Pane):**
  - Displays raw `manifest_sha256.txt` (verifies integrity of `incident.json`, `events.json`, `timeline.csv`, `affected_files.csv`, `hashes.txt`).
  - Shows Chain of Custody ledger entries (Who accessed evidence, when, hash check result).

---

### Screen 5: Threat Simulation & Demonstration Center (`SimulationView`)
* **Purpose:** Educational and test demonstration center allowing users/evaluators to trigger 6 realistic threat scenarios non-destructively and observe live reactions.
* **6 Threat Scenario Cards (2-Column Grid):**
  1. **Scenario 1: Normal Authorized Internal File Movement**
     - Expected: `LOW` (Risk 0–24)
     - Description: User copies standard public document between approved local folders.
  2. **Scenario 2: Restricted File Copied to Network Destination**
     - Expected: `MEDIUM` (Risk 25–49)
     - Description: Movement of internal company policy document to network location.
  3. **Scenario 3: Sensitive Credentials Exfiltrated to Removable USB**
     - Expected: `HIGH` (Risk 50–74)
     - Description: Copying passwords and API keys to simulated removable USB storage.
  4. **Scenario 4: Mass File Transfer Velocity Anomaly**
     - Expected: `HIGH` (Risk 50–74)
     - Description: Rapid burst transfer exceeding velocity threshold (15+ files in under 5s).
  5. **Scenario 5: Cryptographic Data Tampering / Hash Mismatch**
     - Expected: `CRITICAL` (Risk 75–100)
     - Description: File content altered in transit causing SHA-256 integrity failure.
  6. **Scenario 6: Combined Critical Security Breach**
     - Expected: `CRITICAL` (Risk 75–100)
     - Description: High-velocity exfiltration of critical RSA keys and credit cards to USB with corrupted checksum.
* **Global Controls:**
  - Button: `[ Execute All 6 Scenarios Sequentially ]` (Purple `#7c3aed`)
  - Button: `[ Clear Output Log ]`
* **Real-Time Simulation Terminal Output:**
  - Monospace streaming console displaying stage progress, pass/fail verdicts, observed vs expected risk scores, and generated incident IDs.

---

### Screen 6: System Policies & Settings (`SettingsView`)
* **Purpose:** View, edit, and validate system configuration parameters and declarative detection policies without editing code.
* **Components:**
  - Monospace JSON text editor loading `config/settings.json` and `config/policies.json`.
  - Validation check preventing invalid JSON from breaking the application.
  - Buttons: `[ Reload From Disk ]`, `[ Save Configuration ]`.

---

## 5. Master Window Layout & Status Bar

* **Window Dimensions:** Default `1200 x 780` (Resizable, minimum `1000 x 650`).
* **Window Title:** `"SentinelDLP — Intelligent Secure File Transfer Monitoring, DLP & Digital Forensics Platform"`
* **Status Bar Indicators (Bottom Bar):**
  - Left: System operational message (`"SentinelDLP System Operational. Continuous endpoint monitoring engaged."`)
  - Permanent Widget 1: Platform status (e.g., `Platform: WIN32 Adapter Active` in `#38bdf8` Cyan)
  - Permanent Widget 2: Database status (`Database: SQLite WAL Mode Online` in `#10b981` Green)
  - Permanent Widget 3: Defensive monitoring status (`Status: Defensive Monitoring Active` in `#a855f7` Purple)
* **Periodic Background Polling:**
  - Background QTimer triggers every 5 seconds (5000 ms) to refresh dashboard telemetry and reload metrics automatically when active.

---

## 6. Color Palette & Visual Design Tokens

| Token Name | Hex Code | Usage |
|---|---|---|
| **Background Dark Primary** | `#0b0f19` | Deepest background (terminals, text inputs, main canvas) |
| **Background Dark Surface** | `#0f172a` | Tab panes, cards, table headers, containers |
| **Background Dark Surface High** | `#1e293b` | Table rows, buttons unselected, borders, dialogs |
| **Border / Gridlines** | `#334155` | Table cell borders, container dividers, card outlines |
| **Text Primary** | `#f8fafc` | Headings, active values, selected tab labels |
| **Text Secondary / Muted** | `#94a3b8` | Subtitles, table headers, inactive tabs, placeholder text |
| **Primary Accent / Brand** | `#2563eb` / `#3b82f6` | Active tab indicator, default action buttons, Low severity |
| **Severity CRITICAL** | `#ef4444` / `#dc2626` | Score 75–100, danger buttons, alert banners |
| **Severity HIGH** | `#f97316` / `#ea580c` | Score 50–74, high threat indicator |
| **Severity MEDIUM** | `#eab308` / `#ca8a04` | Score 25–49, warning badges, integrity alert |
| **Severity LOW** | `#3b82f6` / `#2563eb` | Score 0–24, informational logs |
| **Success / Safe / Resolved** | `#10b981` / `#16a34a` | Status Resolved / False Positive, Online indicators |
| **Purple / USB Accent** | `#a855f7` / `#7c3aed` | USB devices, Simulation master triggers, Defense status |
| **Pink Accent** | `#ec4899` | Sensitive DLP pattern discovery indicators |
| **Cyan Accent** | `#38bdf8` | Terminal text, platform adapter badges |

---

## 7. Data Models & Enums Reference for GUI Fields

### Enums (`core/constants.py`)
* **`EventType`:** `CREATED`, `MODIFIED`, `DELETED`, `MOVED`, `COPIED`, `ACCESSED`, `UNKNOWN`
* **`SensitivityTier`:** `PUBLIC` (0), `INTERNAL` (1), `CONFIDENTIAL` (2), `RESTRICTED` (3), `CRITICAL` (4)
* **`DestinationType`:** `LOCAL`, `USB`, `NETWORK_SHARE`, `CLOUD_FOLDER`, `UNKNOWN`
* **`AuthorizationStatus`:** `AUTHORIZED`, `UNAUTHORIZED`, `SUSPICIOUS`, `EXCEPTION`
* **`IntegrityStatus`:** `MATCH`, `MISMATCH`, `NOT_APPLICABLE`, `ERROR`
* **`Severity`:** `LOW` (0–24), `MEDIUM` (25–49), `HIGH` (50–74), `CRITICAL` (75–100)
* **`IncidentStatus`:** `NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`

### Data Record Schemas

#### 1. Event Record (`FileSecurityEvent` / SQLite `file_events` table)
```typescript
interface FileSecurityEvent {
  id: string;                    // e.g. "EVT-20261115-A1B2C3"
  timestamp: number;             // Unix float (1731639000.123456)
  timestamp_iso: string;         // "2026-11-15T08:30:00.123456"
  event_type: string;            // "COPIED" | "CREATED" | ...
  source_path: string;           // "/path/to/source.txt"
  destination_path: string;      // "/media/usb/dest.txt"
  filename: string;              // "dest.txt"
  extension: string;             // ".txt"
  size_bytes: number;            // 1048576
  user: string;                  // "analyst_john"
  process_name: string;          // "python.exe"
  pid: number;                   // 4920
  process_path: string;          // "C:\\Python314\\python.exe"
  destination_type: string;      // "USB"
  sensitivity: string;           // "CRITICAL"
  authorization: string;         // "UNAUTHORIZED"
  severity: string;              // "CRITICAL"
  risk_score: number;            // 85 (0-100)
  integrity_status: string;      // "MATCH" | "MISMATCH"
  hash_before: string;           // SHA-256 (64 hex characters)
  hash_after: string;            // SHA-256 (64 hex characters)
  detection_reasons: string[];   // ["Restricted file copied to USB", "Credit card pattern found"]
  content_patterns: string[];    // ["CREDIT_CARD", "PRIVATE_KEY"]
  is_mass_transfer: boolean;     // true | false
  is_after_hours: boolean;       // true | false
  ml_anomaly_score: number;      // float (e.g. 0.72)
  incident_id?: string;          // "INC-2026-C2AE"
}
```

#### 2. Incident Record (SQLite `incidents` table)
```typescript
interface Incident {
  id: string;                    // e.g. "INC-2026-C2AE"
  created_at: number;            // Unix float
  created_at_iso: string;        // "2026-11-15T08:30:00"
  title: string;                 // "Critical Data Exfiltration to Removable USB Storage"
  severity: string;              // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
  risk_score: number;            // 90
  status: string;                // "NEW" | "INVESTIGATING" | "CONFIRMED" | "FALSE_POSITIVE" | "RESOLVED"
  primary_user: string;          // "analyst_john"
  destination_summary: string;   // "Removable USB Drive (D:\\)"
  policy_id: string;             // "POL-001"
  total_files: number;           // 5
  total_bytes: number;           // 20971520
  detection_summary: string;     // Summary of reasons
  analyst_notes: string;         // Audit notes left by SOC analyst
  evidence_vault_path: string;   // "./evidence_vault/INC-2026-C2AE"
}
```

---

## 8. Python Backend Integration Interface

When instantiating the GUI, `main.py` provides the system context (`ctx`) into `MainWindow`:

```python
# main.py -> run_gui(ctx)
window = MainWindow(
    db=ctx["db"],                         # Database (SQLite connection & queries)
    collector=ctx["event_collector"],     # EventCollector (Monitors intake)
    usb_monitor=ctx["usb_monitor"],       # USBMonitor (Hardware & sessions)
    incident_manager=ctx["incident_manager"], # IncidentManager (Lifecycle)
    alert_manager=ctx["alert_manager"],   # AlertManager (SMTP dispatch)
    simulator=ctx["simulator"]            # SimulationEngine (Scenarios 1-6)
)
```

### Key Python Methods Used by Views:
* **`db` / Repositories:**
  - `EventRepository(db).get_recent(limit=300) -> list[dict]`
  - `EventRepository(db).get_counts_by_severity() -> dict`
  - `IncidentRepository(db).get_all() -> list[dict]`
  - `IncidentRepository(db).get_by_status(status) -> list[dict]`
  - `IncidentRepository(db).update_status(incident_id, new_status, notes=None)`
  - `USBRepository(db).get_active_sessions() -> list[dict]`
* **`ForensicReportGenerator`:**
  - `generator.generate_report(incident_id, db) -> filepath_of_generated_pdf`
* **`SimulationEngine`:**
  - `simulator.run_scenario(scenario_number: int) -> dict` (returns pass, score, severity, etc.)

---

## 9. Recommendations & Modern UI Upgrade Ideas

If you are redesigning or replacing the GUI files:
1. **Modern Layout:** Consider replacing standard tab buttons with a sleek **Left Sidebar Navigation** (Dashboard, Live Telemetry, Incidents, Evidence Vault, Simulator, Settings).
2. **Interactive Visualizations:** Integrate real-time graphs for:
   - File transfer velocity over time (Files/min chart).
   - Severity distribution donut chart (Critical, High, Medium, Low).
   - Sensitivity category breakdown bar chart.
3. **Analyst Quick-Action Modals:** Clean pop-up dialogs with confirmation when marking an incident as `FALSE_POSITIVE` or `CONFIRMED`.
4. **Toast / Notification System:** Non-intrusive floating toast notifications whenever an incident escalates or a USB drive is attached.
5. **Framework Flexibility:** The backend cleanly separates business logic into `Database`, `Repositories`, and `Simulator`, so you can build with:
   - **Modern PySide6 / PyQt6** with QSS or QML.
   - **CustomTkinter** for lightweight modern dark styling.
   - **Streamlit / Dash / FastAPI + React** if a web-based SOC dashboard is preferred.
