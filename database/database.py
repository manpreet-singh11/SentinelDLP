"""
SQLite Database Connection and Schema Management for SentinelDLP.
Enables WAL (Write-Ahead Logging) for high-performance concurrent reads and writes.
"""
import sqlite3
import os
import logging
from typing import Optional

logger = logging.getLogger("SentinelDLP.Database.Manager")

class Database:
    """Manages SQLite connection lifecycle and schema migrations."""

    def __init__(self, db_path: str = "./data/sentineldlp.db"):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        # Test connection; if OneDrive/OS restrictions prevent opening, fall back to writable local storage
        try:
            test_conn = sqlite3.connect(self.db_path, timeout=5.0)
            try:
                test_conn.execute("PRAGMA journal_mode=WAL;")
            except sqlite3.OperationalError:
                test_conn.execute("PRAGMA journal_mode=DELETE;")
            test_conn.execute("SELECT 1;")
            test_conn.close()
        except sqlite3.OperationalError:
            import tempfile, shutil
            fallback_dir = os.path.join(tempfile.gettempdir(), "sentineldlp_data")
            os.makedirs(fallback_dir, exist_ok=True)
            fallback_db = os.path.join(fallback_dir, "sentineldlp.db")
            if os.path.exists(self.db_path) and not os.path.exists(fallback_db):
                try:
                    shutil.copyfile(self.db_path, fallback_db)
                except Exception:
                    pass
            logger.warning(f"Database path {self.db_path} locked by filesystem permissions. Using local path {fallback_db}")
            self.db_path = fallback_db

        self.initialize_schema()

    def get_connection(self) -> sqlite3.Connection:
        """Create and configure a new SQLite connection."""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        # Enable Write-Ahead Logging for high concurrency with fallback
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
        except sqlite3.OperationalError:
            try:
                conn.execute("PRAGMA journal_mode=DELETE;")
            except sqlite3.OperationalError:
                pass
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def initialize_schema(self) -> None:
        """Create tables and performance indexes if not existing."""
        conn = self.get_connection()
        try:
            with conn:
                # 1. file_events
                conn.execute("""
                CREATE TABLE IF NOT EXISTS file_events (
                    id TEXT PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    destination_path TEXT,
                    filename TEXT NOT NULL,
                    extension TEXT,
                    size_bytes INTEGER DEFAULT 0,
                    user TEXT NOT NULL,
                    process_name TEXT,
                    pid INTEGER,
                    process_path TEXT,
                    hash_before TEXT,
                    hash_after TEXT,
                    hash_algorithm TEXT DEFAULT 'sha256',
                    integrity_status TEXT DEFAULT 'NOT_VERIFIED',
                    destination_type TEXT NOT NULL,
                    sensitivity TEXT NOT NULL,
                    authorization TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    detection_reasons TEXT,
                    confidence TEXT NOT NULL,
                    incident_id TEXT,
                    is_mass_transfer INTEGER DEFAULT 0,
                    is_after_hours INTEGER DEFAULT 0,
                    ml_anomaly_score REAL,
                    content_patterns TEXT
                );
                """)

                # 2. incidents
                conn.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    user TEXT NOT NULL,
                    source TEXT,
                    destination TEXT,
                    affected_files_count INTEGER DEFAULT 1,
                    processes TEXT,
                    detection_reasons TEXT,
                    status TEXT NOT NULL,
                    evidence_path TEXT,
                    notes TEXT
                );
                """)

                # 3. alerts
                conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    timestamp REAL NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    recipients TEXT,
                    channel TEXT DEFAULT 'EMAIL',
                    status TEXT DEFAULT 'SENT',
                    FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE SET NULL
                );
                """)

                # 4. usb_sessions
                conn.execute("""
                CREATE TABLE IF NOT EXISTS usb_sessions (
                    session_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    device_name TEXT,
                    mount_point TEXT NOT NULL,
                    connected_at REAL NOT NULL,
                    disconnected_at REAL,
                    user TEXT NOT NULL,
                    files_transferred INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    sensitive_files INTEGER DEFAULT 0,
                    risk_score INTEGER DEFAULT 0
                );
                """)

                # 5. evidence_records
                conn.execute("""
                CREATE TABLE IF NOT EXISTS evidence_records (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    description TEXT,
                    collected_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
                );
                """)

                # 6. chain_of_custody
                conn.execute("""
                CREATE TABLE IF NOT EXISTS chain_of_custody (
                    id TEXT PRIMARY KEY,
                    evidence_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    details TEXT,
                    FOREIGN KEY (evidence_id) REFERENCES evidence_records (id) ON DELETE CASCADE
                );
                """)

                # 7. system_settings
                conn.execute("""
                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """)

                # Indexes for fast querying
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON file_events(timestamp);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON file_events(user);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON file_events(severity);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_incident ON file_events(incident_id);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON file_events(source_path);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_dest ON file_events(destination_path);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);")

            logger.info(f"Database schema initialized at {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to initialize database schema: {e}", exc_info=True)
            raise
        finally:
            conn.close()
