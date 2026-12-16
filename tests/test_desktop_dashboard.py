from security_middleware.audit_log import AuditLog, initialize_audit_database, reset_audit_database
from security_middleware.desktop_dashboard import snapshot


def test_dashboard_shows_diagnostics_and_refreshes_after_reset(tmp_path):
    db = tmp_path / "dashboard.db"
    initialize_audit_database(db)
    log = AuditLog(db)
    log.record("middleware_inspection", "Cleaned", {"prompt_review": {"decision": "SANITIZE"}},
               decision="RELEASED")
    log.record("mail_content_inspection", "Possible phishing",
               {"mail_review": {"category": "Possible phishing", "signals": ["Credential request"]}},
               decision="UNCERTAIN")
    report = snapshot(db, "credential request", "mail_content_inspection")
    assert report["counts"] == {"SANITIZE": 1, "UNCERTAIN": 1}
    assert [event["reason"] for event in report["events"]] == ["Possible phishing"]
    reset_audit_database(db)
    assert snapshot(db) == {"counts": {}, "events": []}
