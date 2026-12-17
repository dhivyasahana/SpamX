"""SQLite audit trail; payloads are omitted rather than relying on secret regexes."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


def redact_arguments(arguments):
    if not isinstance(arguments, dict):
        return {'payload': '[REDACTED]'}
    safe = {'recipient', 'subject', 'body', 'query', 'email_id'}
    return {k if k in safe else 'unrecognised_field': '[REDACTED]' for k in arguments}


class AuditLogger:
    def __init__(self, db_path=None):
        self.db_path = Path(db_path) if db_path else Path(__file__).resolve().parents[1] / 'data/spamx_audit.db'
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                run_id TEXT, tool_name TEXT NOT NULL, arguments_json TEXT NOT NULL,
                tainted INTEGER NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL,
                executed INTEGER NOT NULL, status TEXT, latency_ms REAL,
                provider TEXT, model TEXT, scenario TEXT)''')
            columns = {r[1] for r in conn.execute('PRAGMA table_info(audit_logs)')}
            for column, kind in [('status', 'TEXT'), ('latency_ms', 'REAL'),
                                 ('provider', 'TEXT'), ('model', 'TEXT'), ('scenario', 'TEXT')]:
                if column not in columns:
                    conn.execute(f'ALTER TABLE audit_logs ADD COLUMN {column} {kind}')

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.db_path, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def log_event(self, tool_name, arguments, tainted, decision, reason, executed, run_id=None, status=None, latency_ms=0,
                  provider=None, model=None, scenario=None):
        with self._connect() as conn:
            conn.execute('''INSERT INTO audit_logs
                (run_id,tool_name,arguments_json,tainted,decision,reason,executed,status,latency_ms,provider,model,scenario)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                (run_id, tool_name, json.dumps(redact_arguments(arguments)), int(tainted), decision,
                 reason, int(executed), status, latency_ms, provider, model, scenario))

    def history(self, limit=200):
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?', (limit,))]
        # Do not expose payloads retained by an older logger version.
        for row in rows:
            row['arguments_json'] = '[REDACTED]'
        return rows
