"""Tests for locally stored, content-minimized security events."""

from pathlib import Path

from security_middleware.audit_log import AuditLog, initialize_audit_database, reset_audit_database


def test_audit_log_stores_and_returns_event_metadata(tmp_path: Path) -> None:
    database_path = tmp_path / "events.db"
    initialize_audit_database(database_path)
    audit_log = AuditLog(database_path)

    event = audit_log.record(
        "content_inspection",
        "Suspicious content was held.",
        {"content_id": "synthetic-case", "finding_count": 1},
        task_id="task-1",
        decision="HOLD_FOR_REVIEW",
    )

    recent = audit_log.recent()
    assert recent[0] == event
    assert "content" not in recent[0].details


def test_audit_operations_release_database_file_immediately(tmp_path):
    from security_middleware.audit_log import AuditLog, initialize_audit_database
    database = tmp_path / 'mail.db'
    initialize_audit_database(database)
    audit = AuditLog(database)
    audit.record('mail_action_policy', 'Approval required', {}, decision='FORCE_ASK')
    assert audit.recent()[0].decision == 'FORCE_ASK'
    database.unlink()  # Windows rejects this if a SQLite handle is still open.
    assert not database.exists()


def test_reset_clears_events_and_restarts_counter(tmp_path):
    database = tmp_path / 'events.db'
    reset_audit_database(database)
    audit = AuditLog(database)
    audit.record('inspection', 'first demo', {})
    audit.record('inspection', 'second demo', {})
    reset_audit_database(database)
    assert audit.recent() == []
    assert audit.record('inspection', 'clean demo', {}).event_id == 1
