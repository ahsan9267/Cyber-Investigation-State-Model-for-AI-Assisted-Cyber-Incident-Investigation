"""Read-only storage, collector-warning and historical-handoff inspection."""

import argparse
import getpass
import json
import os
from pathlib import Path
import uuid

from spine.manager_database import connect_manager_database
from spine.manager_handoff import read_investigation_handoff


PROJECT = Path(__file__).resolve().parents[1]


def inspect(connection, *, project=PROJECT, verify_handoff=False):
    with connection.transaction():
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        database, user = connection.execute("SELECT current_database(), current_user").fetchone()
        sizes = connection.execute("""
            SELECT name, pg_total_relation_size(name::regclass)
            FROM (VALUES ('investigation.routing_decisions'),
                         ('investigation.case_reassessments'),
                         ('ingestion.records')) AS objects(name)
        """).fetchall()
        report = {
            "database": database, "user": user,
            "relation_sizes_bytes": dict(sizes),
            "database_size_bytes": connection.execute("SELECT pg_database_size(current_database())").fetchone()[0],
            "inspection_is_read_only": True,
        }
        statuses = {}
        for filename in ("collector_status.json", "manager_status.json"):
            path = project / "data" / "checkpoints" / filename
            if path.is_file():
                statuses[filename] = json.loads(path.read_text(encoding="utf-8-sig"))
        source = statuses.get("collector_status.json", {}).get("sources", {}).get("suricata", {})
        report["suricata"] = source
        manager = statuses.get("manager_status.json", {})
        report["manager"] = {key: manager.get(key) for key in ("state", "database", "updated_at", "last_work", "last_cycle")}
        work_id = manager.get("last_work", {}).get("work_id")
        latest_case = None
        if work_id:
            work_id = uuid.UUID(work_id)
            row = connection.execute("""
                SELECT snapshot_document, assigned_case_id
                FROM investigation.routing_decisions WHERE work_id=%s
            """, (work_id,)).fetchone()
            if row:
                report["latest_completed_routing_snapshot_format"] = row[0].get("storage_format", "legacy_full_document")
                latest_case = row[1]
        task_id = None
        if verify_handoff:
            if latest_case is not None:
                row = connection.execute("""
                    SELECT task_id FROM investigation.pending_investigation_work
                    WHERE case_id=%s AND status='pending'
                    ORDER BY case_revision DESC, task_id LIMIT 1
                """, (latest_case,)).fetchone()
            else:
                row = connection.execute("""
                    SELECT task_id FROM investigation.pending_investigation_work
                    WHERE status='pending' ORDER BY created_at DESC, task_id LIMIT 1
                """).fetchone()
            task_id = row[0] if row else None
    if task_id is not None:
        handoff = read_investigation_handoff(connection, task_id)
        report["historical_handoff_check"] = {
            "task_id": str(task_id),
            "case_revision": handoff["task"]["case_revision"],
            "historical_member_count": len(handoff["historical_context"]["evidence"]),
            "historical_assessment_count": len(handoff["historical_context"]["reassessments"]),
            "fingerprint_checks_passed": True,
            "task_claimed": handoff["execution"]["task_claimed"],
        }
    elif verify_handoff:
        report["historical_handoff_check"] = {"available": False, "reason": "No pending task available"}
    print(json.dumps(report, indent=2, default=str))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dbname", choices=["spine", "spine_step4_dev"], default="spine")
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--project", type=Path, default=PROJECT)
    parser.add_argument("--verify-handoff", action="store_true")
    parser.add_argument("--passfile", type=Path)
    args = parser.parse_args()
    passfile = args.passfile
    if passfile is None and os.environ.get("APPDATA"):
        candidate = Path(os.environ["APPDATA"]) / "SPINE" / "credentials" / "pgpass.conf"
        if candidate.is_file():
            passfile = candidate
    credentials = {"passfile": passfile} if passfile else {"password": getpass.getpass("spine_app password (read-only inspection): ")}
    with connect_manager_database(dbname=args.dbname, port=args.port, **credentials) as connection:
        inspect(connection, project=args.project, verify_handoff=args.verify_handoff)


if __name__ == "__main__":
    main()
