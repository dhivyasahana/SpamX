import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional


class AuditLogger:
    def __init__(self, db_path: str = "data/spamx_audit.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                    run_id TEXT,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    tainted INTEGER NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    executed INTEGER NOT NULL
                )
                """
            )
            conn.commit()

    def log_event(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        tainted: bool,
        decision: str,
        reason: str,
        executed: bool,
        run_id: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    run_id, tool_name, arguments_json, tainted, decision, reason, executed
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    tool_name,
                    json.dumps(arguments, default=str),
                    1 if tainted else 0,
                    decision,
                    reason,
                    1 if executed else 0,
                ),
            )
            conn.commit()