"""Rollback-only closure checks against the development database."""

import getpass
import json
import uuid
from unittest.mock import patch

from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_lifecycle import close_case
from spine.manager_routing import process_record_work
from spine.manager_snapshot import build_locked_snapshot
from spine.manager_work import discover_work
from spine.storage import store_record

from check_manager_restart import TABLES, expect, revision


def counts(connection):
    tables = tuple(dict.fromkeys((
        *TABLES,
        "investigation.record_scheduling_metadata",
        "investigation.manager_scheduling_state",
        "investigation.recent_alert_policy",
        "investigation.case_closure_requests",
    )))
    return {
        table: connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]
        for table in tables
    }


def rejected(label, exception, action):
    try:
        action()
    except exception:
        print(f"PASS: {label}")
    else:
        raise AssertionError(f"Expected rejection: {label}")


def case_state(connection, case_id):
    return connection.execute(
        """
        SELECT status, revision, closed_at
        FROM investigation.cases
        WHERE case_id = %s
        """,
        (case_id,),
    ).fetchone()


def main():
    with connect_manager_database(
        dbname="spine_step4_dev",
        password=getpass.getpass("spine_app password: "),
    ) as connection:
        expect(
            "connected to development database",
            connection.execute("SELECT current_database()").fetchone()[0],
            "spine_step4_dev",
        )
        baseline = counts(connection)
        baseline_revision = revision(connection)

        with connection.transaction(force_rollback=True):
            scope = "step4-closure-check/" + str(uuid.uuid4())
            record = build_envelope(
                raw_text=json.dumps({
                    "test": "closure",
                    "scope": scope,
                    "value": "preserved\x00",
                }),
                source="sysmon",
                collector="manager_closure_check",
                record_kind="alert",
                source_scope=scope,
                source_record_id="original",
                observed_time="2026-10-11T12:00:00+00:00",
            )
            record["host"]["name"] = scope
            record["event"]["provider"] = "sysmon"
            record["event_time"] = {"utc": "2026-10-11T12:00:00Z"}
            record["attributes"]["process"] = {
                "guid": str(uuid.uuid4()),
            }

            expect("fixture stored", store_record(connection, record), "inserted")
            discover_work(connection, source_scope=scope)

            work_id = connection.execute(
                """
                SELECT work_id
                FROM investigation.work_items
                WHERE record_id = %s AND work_kind = 'record'
                """,
                (record["record_id"],),
            ).fetchone()[0]

            routed = process_record_work(connection, work_id)
            case_id = uuid.UUID(routed["case_id"])
            before_state = case_state(connection, case_id)
            before_counts = counts(connection)
            before_revision = revision(connection)

            task_rows = connection.execute(
                """
                SELECT task_id, case_revision, status, details
                FROM investigation.pending_investigation_work
                WHERE case_id = %s
                ORDER BY task_id
                """,
                (case_id,),
            ).fetchall()

            arguments = {
                "request_id": uuid.uuid4(),
                "case_id": case_id,
                "expected_case_revision": before_state[1],
                "caller_label": "closure-test",
                "reason": "Synthetic analyst closure test",
            }

            rejected(
                "stale revision rejected",
                ValueError,
                lambda: close_case(
                    connection,
                    **{
                        **arguments,
                        "expected_case_revision": before_state[1] + 1,
                    },
                ),
            )
            expect("stale request adds no rows", counts(connection), before_counts)

            with patch(
                "spine.manager_lifecycle._append_closure",
                side_effect=RuntimeError("injected audit failure"),
            ):
                rejected(
                    "audit failure rejected",
                    RuntimeError,
                    lambda: close_case(connection, **arguments),
                )

            expect(
                "audit failure restores active case",
                case_state(connection, case_id),
                before_state,
            )
            expect("audit failure leaves no rows", counts(connection), before_counts)
            expect(
                "audit failure preserves routing revision",
                revision(connection),
                before_revision,
            )

            with connection.transaction(force_rollback=True):
                close_case(connection, **arguments)
                expect(
                    "closure visible inside transaction",
                    case_state(connection, case_id)[0],
                    "closed",
                )

            expect(
                "rolled-back closure restores case",
                case_state(connection, case_id),
                before_state,
            )
            expect(
                "rolled-back closure removes audit and history",
                counts(connection),
                before_counts,
            )

            receipt = close_case(connection, **arguments)
            # Validate the two deferred audit/history references now.
            connection.execute("SET CONSTRAINTS ALL IMMEDIATE")

            expect("closure succeeds", receipt["repeated_request"], False)
            expect(
                "closure advances case revision once",
                receipt["closed_case_revision"],
                before_state[1] + 1,
            )
            expect(
                "closure advances global revision once",
                revision(connection),
                before_revision + 1,
            )
            expect(
                "actor label is self-reported",
                receipt["actor_identity_basis"],
                "self_reported",
            )

            history = connection.execute(
                """
                SELECT case_revision, work_id, event_type, closure_request_id
                FROM investigation.case_history
                WHERE case_id = %s
                ORDER BY case_revision
                """,
                (case_id,),
            ).fetchall()
            expect(
                "closure history has its own origin",
                history[-1],
                (
                    before_state[1] + 1,
                    None,
                    "case_closed",
                    arguments["request_id"],
                ),
            )

            snapshot = build_locked_snapshot(connection)
            expect(
                "closed case leaves active routing snapshot",
                str(case_id) in {
                    case["case_id"] for case in snapshot["snapshot"]["cases"]
                },
                False,
            )

            after_counts = counts(connection)
            repeated = close_case(connection, **arguments)
            expect("identical request recognized", repeated["repeated_request"], True)
            expect(
                "repeat retains original closure identity",
                repeated["history_id"],
                receipt["history_id"],
            )
            expect("repeat adds no rows", counts(connection), after_counts)
            expect(
                "repeat does not advance routing revision",
                revision(connection),
                before_revision + 1,
            )

            rejected(
                "request ID reuse with changed reason rejected",
                ValueError,
                lambda: close_case(
                    connection,
                    **{**arguments, "reason": "Different reason"},
                ),
            )
            rejected(
                "new request cannot close an already closed case",
                ValueError,
                lambda: close_case(
                    connection,
                    **{**arguments, "request_id": uuid.uuid4()},
                ),
            )

            expect(
                "existing downstream tasks remain unchanged",
                connection.execute(
                    """
                    SELECT task_id, case_revision, status, details
                    FROM investigation.pending_investigation_work
                    WHERE case_id = %s
                    ORDER BY task_id
                    """,
                    (case_id,),
                ).fetchall(),
                task_rows,
            )
            expect(
                "original evidence remains unchanged",
                connection.execute(
                    "SELECT document FROM ingestion.records WHERE record_id = %s",
                    (record["record_id"],),
                ).fetchone()[0],
                record,
            )

            for table in (
                "investigation.case_memberships",
                "investigation.evidence_views",
                "investigation.case_reassessments",
                "investigation.work_items",
            ):
                expect(
                    f"closure preserves row count in {table}",
                    after_counts[table],
                    before_counts[table],
                )

        expect("all temporary fixtures rolled back", counts(connection), baseline)
        expect(
            "global revision restored",
            revision(connection),
            baseline_revision,
        )

    print("SUCCESS: case closure checks passed")
    print("All fixtures rolled back; no live cases closed.")
    print("Historical handoff reads and automatic reactivation need separate checks.")


if __name__ == "__main__":
    main()