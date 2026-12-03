"""Rollback-only checks for automatic case reactivation."""

from datetime import datetime, timezone
import getpass
import json
from unittest.mock import patch
import uuid

from spine import manager_routing
from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_lifecycle import close_case
from spine.manager_snapshot import build_locked_snapshot
from spine.manager_views import load_annotation_context
from spine.manager_work import discover_work
from spine.storage import store_record


TABLES = (
    "ingestion.records",
    "ingestion.record_conflicts",
    "investigation.work_items",
    "investigation.work_attempts",
    "investigation.evidence_views",
    "investigation.cases",
    "investigation.case_memberships",
    "investigation.routing_decisions",
    "investigation.case_history",
    "investigation.case_relationships",
    "investigation.case_reassessments",
    "investigation.pending_investigation_work",
    "investigation.record_scheduling_metadata",
    "investigation.manager_scheduling_state",
    "investigation.recent_alert_policy",
    "investigation.case_closure_requests",
)


def expect(label, actual, expected):
    if actual != expected:
        raise AssertionError(
            f"{label}: expected {expected!r}, got {actual!r}"
        )
    print(f"PASS: {label}", flush=True)


def counts(connection):
    return {
        table: connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]
        for table in TABLES
    }


def revision(connection):
    return connection.execute(
        """
        SELECT revision
        FROM investigation.routing_state
        WHERE singleton_id = 1
        """
    ).fetchone()[0]


def case_state(connection, case_id):
    return connection.execute(
        """
        SELECT status, revision, closed_at
        FROM investigation.cases
        WHERE case_id = %s
        """,
        (case_id,),
    ).fetchone()


def run_checks(connection):
    baseline = counts(connection)
    initial_revision = revision(connection)
    scope = f"step4-reactivation-check/{uuid.uuid4()}"
    guid = str(uuid.uuid4())
    context = load_annotation_context()

    def sample(source_id, minute):
        record = build_envelope(
            raw_text=json.dumps({
                "fixture": source_id,
                "value": "preserved\x00",
            }),
            source="sysmon",
            collector="manager_reactivation_check",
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

    def queue(record):
        expect(
            "fixture inserted",
            store_record(connection, record),
            "inserted",
        )
        discover_work(connection, source_scope=scope)
        row = connection.execute(
            """
            SELECT work_id
            FROM investigation.work_items
            WHERE work_kind = 'record'
              AND record_id = %s
              AND payload_sha256 = %s
            """,
            (record["record_id"], record["raw"]["sha256"]),
        ).fetchone()
        if row is None:
            raise AssertionError("Fixture work was not discovered")
        return row[0]

    with connection.transaction(force_rollback=True):
        first = sample("first", 0)
        first_work = queue(first)
        first_result = manager_routing.process_record_work(
            connection, first_work, context=context
        )
        case_id = uuid.UUID(str(first_result["case_id"]))
        expect(
            "first alert creates an active case",
            case_state(connection, case_id)[:2],
            ("active", 1),
        )

        request_id = uuid.uuid4()
        close_case(
            connection,
            request_id=request_id,
            case_id=case_id,
            expected_case_revision=1,
            caller_label="reactivation test",
            reason="Synthetic closure for lifecycle validation",
        )
        closed_state = case_state(connection, case_id)
        expect("case closed at revision two", closed_state[:2], ("closed", 2))
        expect("closure timestamp retained", closed_state[2] is not None, True)

        active = build_locked_snapshot(connection)
        expect(
            "closed case absent from active snapshot",
            str(case_id) in {
                case["case_id"] for case in active["snapshot"]["cases"]
            },
            False,
        )
        retained = build_locked_snapshot(
            connection, include_closed=True
        )
        matching = [
            case for case in retained["snapshot"]["cases"]
            if case["case_id"] == str(case_id)
        ]
        expect("closed case retained for association", len(matching), 1)
        expect("retained status is closed", matching[0]["status"], "closed")

        before_replay = counts(connection)
        replay_revision = revision(connection)
        replay = manager_routing.process_record_work(
            connection, first_work, context=context
        )
        expect("completed work recognized", replay["repeated_work"], True)
        expect("replay adds no rows", counts(connection), before_replay)
        expect("replay preserves routing revision", revision(connection), replay_revision)
        expect("replay leaves case closed", case_state(connection, case_id), closed_state)

        related = sample("related", 1)
        related_work = queue(related)
        before_failure = counts(connection)
        failure_revision = revision(connection)

        with patch.object(
            manager_routing,
            "reassess_cases_for_work",
            side_effect=RuntimeError("Injected reassessment failure"),
        ):
            try:
                manager_routing.process_record_work(
                    connection, related_work, context=context
                )
            except RuntimeError as error:
                if str(error) != "Injected reassessment failure":
                    raise
            else:
                raise AssertionError("Injected failure was not raised")

        expect("failed reactivation restores closed case", case_state(connection, case_id), closed_state)
        expect("failed reactivation rolls back all rows", counts(connection), before_failure)
        expect("failed reactivation preserves global revision", revision(connection), failure_revision)
        expect(
            "failed work remains pending",
            connection.execute(
                """
                SELECT status, attempt_count, outcome
                FROM investigation.work_items
                WHERE work_id = %s
                """,
                (related_work,),
            ).fetchone(),
            ("pending", 0, None),
        )

        result = manager_routing.process_record_work(
            connection, related_work, context=context
        )
        expect("related alert retains original case", str(result["case_id"]), str(case_id))
        expect("reactivation opens revision three", case_state(connection, case_id), ("active", 3, None))
        expect("reactivation advances global revision once", revision(connection), failure_revision + 1)

        history = connection.execute(
            """
            SELECT case_revision, event_type
            FROM investigation.case_history
            WHERE case_id = %s
            ORDER BY case_revision
            """,
            (case_id,),
        ).fetchall()
        expect(
            "history records creation, closure and reactivation",
            history,
            [
                (1, "case_created"),
                (2, "case_closed"),
                (3, "case_reactivated"),
            ],
        )

        expect(
            "closure receipt remains retained",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.case_closure_requests
                WHERE request_id = %s AND case_id = %s
                """,
                (request_id, case_id),
            ).fetchone()[0],
            1,
        )
        expect(
            "both alert memberships retained",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.case_memberships
                WHERE case_id = %s
                """,
                (case_id,),
            ).fetchone()[0],
            2,
        )
        expect(
            "reactivation has one reassessment",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.case_reassessments
                WHERE case_id = %s AND case_revision = 3
                """,
                (case_id,),
            ).fetchone()[0],
            1,
        )
        expect(
            "reactivation has one pending state task",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.pending_investigation_work
                WHERE case_id = %s AND case_revision = 3
                  AND target_component = 'cyber_investigation_state'
                  AND status = 'pending'
                """,
                (case_id,),
            ).fetchone()[0],
            1,
        )

        completed_counts = counts(connection)
        completed_revision = revision(connection)
        repeated = manager_routing.process_record_work(
            connection, related_work, context=context
        )
        expect("reactivating work replay recognized", repeated["repeated_work"], True)
        expect("replay adds no lifecycle rows", counts(connection), completed_counts)
        expect("replay adds no revision", revision(connection), completed_revision)

        for record in (first, related):
            stored = connection.execute(
                """
                SELECT document FROM ingestion.records
                WHERE record_id = %s
                """,
                (record["record_id"],),
            ).fetchone()[0]
            expect("original evidence preserved", stored, record)

        connection.execute("SET CONSTRAINTS ALL IMMEDIATE")
        print("PASS: lifecycle foreign-key constraints valid")

    expect("all temporary rows rolled back", counts(connection), baseline)
    expect("global revision restored", revision(connection), initial_revision)


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(
        dbname="spine_step4_dev", password=password
    ) as connection:
        actual = connection.execute(
            "SELECT current_database()"
        ).fetchone()[0]
        expect("connected to development database", actual, "spine_step4_dev")
        run_checks(connection)

    print("SUCCESS: core reactivation checks passed")
    print("All fixtures rolled back; no live cases changed.")


if __name__ == "__main__":
    main()