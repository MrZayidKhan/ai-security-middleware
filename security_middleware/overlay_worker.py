"""Private stdio detector process for the Windows Protected Send overlay."""

import argparse
import json
import sys
from pathlib import Path
from uuid import UUID

from security_middleware.audit_log import AuditLog
from security_middleware.connector_service import ConnectorService
from security_middleware.content_protection import ContentInspector
from security_middleware.horizon_detector import HorizonDetector, MAX_INPUT_CHARACTERS

MAX_FRAME_BYTES = 2 * 1024 * 1024


def reply(service, request, audit=None):
    if not isinstance(request, dict):
        raise ValueError("Invalid request.")
    operation = request.get("operation")
    if operation == "delivery" and audit is not None:
        if set(request) != {"operation", "target", "outcome"}:
            raise ValueError("Invalid delivery fields.")
        target = UUID(request["target"]).hex
        outcome = request["outcome"]
        reasons = {
            "COMPOSER_ACCEPTED": "Antigravity consumed the approved draft.",
            "UNCONFIRMED": "Protected Send could not confirm composer acceptance.",
        }
        if outcome not in reasons:
            raise ValueError("Invalid delivery outcome.")
        audit.record("middleware_forward", reasons[outcome], {"origin": "protected_send"},
                     task_id=target, decision=outcome)
        return {"state": "recorded"}
    fields = {"inspect": "text", "poll": "ticket", "cancel": "ticket"}
    if operation == "ping" and set(request) == {"operation"}:
        return {"state": "available"}
    if not isinstance(operation, str) or operation not in fields:
        raise ValueError("Invalid operation.")
    field = fields[operation]
    if set(request) != {"operation", "target", field}:
        raise ValueError("Invalid request fields.")
    handler = {"inspect": service.inspect, "poll": service.poll, "cancel": service.cancel}[operation]
    return handler(request[field], request["target"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", required=True, type=Path)
    parser.add_argument("--audit-db", required=True, type=Path)
    args = parser.parse_args()
    try:
        detector = HorizonDetector.from_advisory_profile(args.model_dir)
        inspector = ContentInspector(detector=detector, classify_sanitized_text=True, mark_redactions=False,
                                     max_content_characters=MAX_INPUT_CHARACTERS)
        args.audit_db.parent.mkdir(parents=True, exist_ok=True)
        service = ConnectorService(inspector, args.audit_db, include_evidence=True, allow_review=False,
                                   max_text=MAX_INPUT_CHARACTERS)
    except Exception:
        print("Local Protected Send could not initialize.", file=sys.stderr)
        return 1
    while frame := sys.stdin.buffer.readline(MAX_FRAME_BYTES + 1):
        if len(frame) > MAX_FRAME_BYTES:
            return 1
        try:
            request = json.loads(frame)
            if request == {"operation": "health"}:
                probe = detector.detect("Summarize the meeting schedule.")
                result = {"state": "available" if probe.risk == "benign" else "error"}
            else:
                result = reply(service, request, AuditLog(args.audit_db))
        except Exception:
            result = {"state": "error", "reason": "Local inspection failed. Nothing was sent."}
        print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
