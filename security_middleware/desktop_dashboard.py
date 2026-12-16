"""Read-only audit snapshot for the integrated Windows dashboard."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path


def snapshot(database: Path, search: str = "", event_type: str = "") -> dict:
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        with db:
            db.execute("BEGIN")
            counts = db.execute("""
                SELECT CASE
                    WHEN json_valid(details_json) AND decision = 'RELEASED'
                         AND json_extract(details_json, '$.prompt_review.decision') = 'SANITIZE'
                    THEN 'SANITIZE' ELSE coalesce(decision, '') END AS outcome, count(*)
                FROM security_events GROUP BY outcome
            """).fetchall()
            rows = db.execute("""
                SELECT event_id AS id, created_at, event_type, task_id, decision, reason, details_json
                FROM security_events
                WHERE (?1 = '' OR event_type = ?1) AND
                      (?2 = '' OR instr(lower(reason), lower(?2)) OR
                       instr(lower(details_json), lower(?2)) OR
                       instr(lower(coalesce(task_id, '')), lower(?2)) OR
                       instr(cast(event_id AS TEXT), ?2))
                ORDER BY event_id DESC LIMIT 150
            """, (event_type, search)).fetchall()
    return {"counts": dict(counts), "events": [dict(row) for row in rows]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--search", default="")
    parser.add_argument("--event", default="")
    args = parser.parse_args()
    print(json.dumps(snapshot(args.database, args.search, args.event)))


if __name__ == "__main__":
    main()
