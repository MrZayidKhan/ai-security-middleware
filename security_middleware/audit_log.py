"""Small local audit store for UI-visible security events."""

from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel


class AuditEvent(BaseModel):
    event_id: int
    created_at: str
    event_type: str
    task_id: str | None
    decision: str | None
    reason: str
    details: dict[str, object]


def initialize_audit_database(database_path: Path) -> None:
    """Create the local event table used by the dashboard."""
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                task_id TEXT,
                decision TEXT,
                reason TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )
        connection.execute("""
            CREATE TABLE IF NOT EXISTS suspicious_mail (
                message_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                PRIMARY KEY (message_id, conversation_id, recipient)
            )
        """)


def reset_audit_database(database_path: Path) -> None:
    """Clear the dashboard history using SQLite's own locking and journaling."""
    initialize_audit_database(database_path)
    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute("DELETE FROM security_events")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'security_events'")


class AuditLog:
    """Store concise security events without writing full document contents."""

    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path

    def flag_mail(self, message_id: str, conversation_id: str, recipients: set[str]) -> None:
        with closing(sqlite3.connect(self._database_path)) as connection, connection:
            connection.executemany(
                "INSERT OR IGNORE INTO suspicious_mail VALUES (?, ?, ?)",
                [(message_id, conversation_id, recipient) for recipient in recipients or {''}],
            )

    def is_flagged_mail(self, message_id: str, conversation_id: str, recipients: set[str]) -> bool:
        with closing(sqlite3.connect(self._database_path)) as connection:
            if message_id and connection.execute(
                "SELECT 1 FROM suspicious_mail WHERE message_id = ? LIMIT 1", (message_id,),
            ).fetchone():
                return True
            return bool(conversation_id) and any(connection.execute(
                "SELECT 1 FROM suspicious_mail WHERE conversation_id = ? AND recipient = ? LIMIT 1",
                (conversation_id, recipient),
            ).fetchone() for recipient in recipients)

    def record(
        self,
        event_type: str,
        reason: str,
        details: dict[str, object],
        task_id: str | None = None,
        decision: str | None = None,
    ) -> AuditEvent:
        """Persist one event and return the stored record."""
        created_at = datetime.now(timezone.utc).isoformat()
        with closing(sqlite3.connect(self._database_path)) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO security_events
                    (created_at, event_type, task_id, decision, reason, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    event_type,
                    task_id,
                    decision,
                    reason,
                    json.dumps(details, sort_keys=True),
                ),
            )
        return AuditEvent(
            event_id=cursor.lastrowid,
            created_at=created_at,
            event_type=event_type,
            task_id=task_id,
            decision=decision,
            reason=reason,
            details=details,
        )

    def recent(self, limit: int = 50) -> list[AuditEvent]:
        """Return recent events, newest first."""
        with closing(sqlite3.connect(self._database_path)) as connection, connection:
            rows = connection.execute(
                """
                SELECT event_id, created_at, event_type, task_id, decision, reason,
                       details_json
                FROM security_events
                ORDER BY event_id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            AuditEvent(
                event_id=row[0],
                created_at=row[1],
                event_type=row[2],
                task_id=row[3],
                decision=row[4],
                reason=row[5],
                details=json.loads(row[6]),
            )
            for row in rows
        ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Reset the Protected Send event history.")
    parser.add_argument("--reset", required=True, type=Path)
    reset_audit_database(parser.parse_args().reset)
