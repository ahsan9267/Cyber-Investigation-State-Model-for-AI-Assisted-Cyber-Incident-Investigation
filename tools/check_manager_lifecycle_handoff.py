"""Verify historical handoffs across closure and reactivation."""

from datetime import datetime, timezone
import getpass
import json
import uuid

from check_manager_reactivation import counts, expect, revision
from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_handoff import read_investigation_handoff
from spine.manager_lifecycle import close_case
from spine.manager_routing import process_record_work
from spine.manager_views import load_annotation_context
from spine.manager_work import discover_work
from spine.storage import store_record


def run_checks(connection):
    scope = f"step4-lifecycle-handoff/{uuid.uuid4()}"
    guid = str(uuid.uuid4())
    context = load_annotation_context()
    print(f"Retained development test scope: {scope}", flush=True)

    def sample(source_id, minute):
        record = build_envelope(
            raw_text=json.dumps({"fixture": source_id}),
            source="sysmon",
            collector="manager_lifecycle_handoff_check",
            record_kind="alert",
            source_scope=scope,
            source_record_id=source_id,
            observed_time=datetime.now(timezone.utc).isoformat(),
        )
        record["host"]["name"] = scope
        record["event"]["provider"] = "sysmon"
        record["event_time"] = {
            "utc": f"2026-10-11T12:{minute:02d}:00Z"
        }
        record["attributes"]["process"] = {
            "guid": guid,
            "image": r"C:\Lab\fixture.exe",
        }
        return record

    def route(record):
        with connection.transaction():
            expect(
                "fixture inserted",
                store_record(connection, record),
                "inserted",
            )
            discover_work(connection, source_scope=scope)
            work = connection.execute(
                """
                SELECT work_id
                FROM investigation.work_items
                WHERE work_kind = 'record'
                  AND record_id = %s
                  AND payload_sha256 = %s
                """,
                (record["record_id"], record["raw"]["sha256"]),
            ).fetchone()[0]
            result = process_record_work(
                connection, work, context=context
            )
        return uuid.UUID(str(result["case_id"]))

    def task_for(case_id, case_revision):
        rows = connection.execute(
            """
            SELECT task_id
            FROM investigation.pending_investigation_work
            WHERE case_id = %s AND case_revision = %s
              AND target_component = 'cyber_investigation_state'
              AND status = 'pending'
            """,
            (case_id, case_revision),
        ).fetchall()
        expect("exactly one pending task for revision", len(rows), 1)
        return rows[0][0]

    def checked_read(task_id):
        before = counts(connection)
        before_revision = revision(connection)
        result = read_investigation_handoff(connection, task_id)
        expect("handoff read adds no rows", counts(connection), before)
        expect("handoff read preserves routing revision", revision(connection), before_revision)
        expect(
            "handoff neither claims nor executes work",
            result["execution"],
            {
                "task_claimed": False,
                "task_acknowledged": False,
                "investigation_executed": False,
            },
        )
        expect("task remains pending", result["task"]["status"], "pending")
        return result

    first = sample("first", 0)
    case_id = route(first)
    first_task = task_for(case_id, 1)
    initial = checked_read(first_task)
    historical = initial["historical_context"]
    expect("initial handoff has one alert", len(historical["evidence"]), 1)
    expect("initial reassessment available", historical["reassessment_available"], True)

    close_case(
        connection,
        request_id=uuid.uuid4(),
        case_id=case_id,
        expected_case_revision=1,
        caller_label="lifecycle handoff test",
        reason="Synthetic historical handoff validation",
    )
    closed = checked_read(first_task)
    expect(
        "old task reports current closed case",
        closed["current_case"],
        {"status": "closed", "revision": 2, "has_newer_revision": True},
    )
    expect(
        "closure preserves historical task context",
        closed["historical_context"],
        historical,
    )
    expect(
        "closure creates no state task",
        connection.execute(
            """
            SELECT COUNT(*)
            FROM investigation.pending_investigation_work
            WHERE case_id = %s AND case_revision = 2
            """,
            (case_id,),
        ).fetchone()[0],
        0,
    )

    related = sample("related", 1)
    expect("related alert reactivates original case", route(related), case_id)

    old_after_reopening = checked_read(first_task)
    expect(
        "old task reports current reactivated case",
        old_after_reopening["current_case"],
        {"status": "active", "revision": 3, "has_newer_revision": True},
    )
    expect(
        "reactivation preserves original historical context",
        old_after_reopening["historical_context"],
        historical,
    )

    reopened_task = task_for(case_id, 3)
    reopened = checked_read(reopened_task)
    expect(
        "new task reflects current revision",
        reopened["current_case"],
        {"status": "active", "revision": 3, "has_newer_revision": False},
    )
    expect(
        "reactivation handoff includes both alerts",
        len(reopened["historical_context"]["evidence"]),
        2,
    )
    history = reopened["historical_context"]["history"]
    expect(
        "reactivation handoff has contiguous history",
        [entry["case_revision"] for entry in history],
        [1, 2, 3],
    )
    expect(
        "closure history has no manager work identity",
        history[1]["work_id"],
        None,
    )
    expect(
        "reactivation reassessment available",
        reopened["historical_context"]["reassessment_available"],
        True,
    )

    print("SUCCESS: lifecycle handoff checks passed")
    print(f"Committed synthetic fixture retained under: {scope}")
    print("No live cases changed; no investigation tasks executed.")


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(
        dbname="spine_step4_dev", password=password
    ) as connection:
        expect(
            "connected to development database",
            connection.execute("SELECT current_database()").fetchone()[0],
            "spine_step4_dev",
        )
        run_checks(connection)


if __name__ == "__main__":
    main()