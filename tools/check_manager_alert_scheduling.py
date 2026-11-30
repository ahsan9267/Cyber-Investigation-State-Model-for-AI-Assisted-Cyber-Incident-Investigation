"""Rollback integration checks for opt-in alert allocation."""

from datetime import datetime, timezone
import getpass
import json
import uuid
from unittest.mock import patch

from psycopg.types.json import Json

from spine.envelope import build_envelope
from spine.manager_classification import classify_record_batch
from spine.manager_database import connect_manager_database
from spine.manager_work import discover_work
from spine.manager_worker import process_next_work
from spine.storage import validate_record

from check_manager_restart import expect, revision


def scheduling_state(connection, scope):
    return connection.execute(
        """
        SELECT *
        FROM investigation.manager_scheduling_state
        WHERE scope_key = %s
        """,
        (scope,),
    ).fetchone()


def work_state(connection, scope):
    return connection.execute(
        """
        SELECT w.work_id, w.status, w.attempt_count, w.outcome
        FROM investigation.work_items AS w
        JOIN ingestion.records AS r ON r.record_id = w.record_id
        WHERE r.source_scope = %s
        ORDER BY w.work_id
        """,
        (scope,),
    ).fetchall()


def run_checks(connection):
    token = str(uuid.uuid4())
    scope = f"step4-alert-allocation-check/{token}"
    process_guid = str(uuid.uuid4())
    observed = datetime.now(timezone.utc).isoformat()
    before_revision = revision(connection)

    def insert_sample(name, kind, stored_at):
        record = build_envelope(
            raw_text=json.dumps({"test": name, "value": "\0"}),
            source="sysmon",
            collector="alert_allocation_check",
            record_kind=kind,
            source_scope=scope,
            source_record_id=name,
            observed_time=observed,
        )
        record["host"]["name"] = f"allocation-test-{token}"
        record["event"]["provider"] = "sysmon"
        record["event_time"] = {"utc": "2026-10-11T06:00:00Z"}
        record["attributes"]["process"] = {"guid": process_guid}
        record["attributes"]["preserved_null"] = "\0"
        validate_record(record)

        # Explicit arrival times make selection expectations deterministic.
        connection.execute(
            """
            INSERT INTO ingestion.records (
                record_id, collector, source_scope, source_record_id,
                raw_sha256, document, stored_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                record["record_id"],
                record["collector"],
                scope,
                name,
                record["raw"]["sha256"],
                Json(record),
                stored_at,
            ),
        )
        return record

    def discover(batch_size=10):
        return discover_work(
            connection,
            batch_size=batch_size,
            source_scope=scope,
            fair_scheduling=True,
            alert_allocation=True,
        )

    def process():
        return process_next_work(
            connection,
            source_scope=scope,
            fair_scheduling=True,
            alert_allocation=True,
        )

    with connection.transaction(force_rollback=True):
        old = insert_sample(
            "old-telemetry", "telemetry", "2026-01-01T00:00:00Z"
        )
        a = insert_sample(
            "alert-a", "alert", "2026-01-02T00:00:01Z"
        )
        b = insert_sample(
            "alert-b", "alert", "2026-01-02T00:00:02Z"
        )
        c = insert_sample(
            "alert-c", "alert", "2026-01-02T00:00:03Z"
        )
        recent = insert_sample(
            "recent-telemetry", "telemetry", "2026-01-03T00:00:00Z"
        )
        records = [old, a, b, c, recent]

        classified = classify_record_batch(
            connection, batch_size=10, source_scope=scope
        )
        expect("five records classified", classified["metadata_created"], 5)

        with connection.transaction(force_rollback=True):
            expect(
                "discovery reserves the first turn for an alert",
                discover(1),
                {"records_queued": 1, "conflicts_queued": 0},
            )
            selected_record = connection.execute(
                """
                SELECT w.record_id
                FROM investigation.work_items AS w
                JOIN ingestion.records AS r ON r.record_id = w.record_id
                WHERE r.source_scope = %s
                """,
                (scope,),
            ).fetchone()[0]
            expect(
                "middle-of-backlog alert selected before newer telemetry",
                selected_record,
                c["record_id"],
            )

        expect("discovery rollback removes work", work_state(connection, scope), [])
        expect(
            "discovery rollback removes new scheduling scope",
            scheduling_state(connection, scope),
            None,
        )

        expect(
            "bounded discovery queues all five records",
            discover(5),
            {"records_queued": 5, "conflicts_queued": 0},
        )

        before_turns = scheduling_state(connection, scope)
        before_work = work_state(connection, scope)
        before_processing_revision = revision(connection)

        with patch(
            "spine.manager_worker.append_attempt",
            side_effect=RuntimeError("Injected attempt-history failure"),
        ):
            try:
                process()
            except RuntimeError as error:
                if str(error) != "Injected attempt-history failure":
                    raise
            else:
                raise AssertionError("Injected failure was not raised")

        expect(
            "failed worker transaction restores scheduling turns",
            scheduling_state(connection, scope),
            before_turns,
        )
        expect(
            "failed worker transaction restores pending work",
            work_state(connection, scope),
            before_work,
        )
        expect(
            "failed worker transaction restores routing revision",
            revision(connection),
            before_processing_revision,
        )

        expected_order = [c, recent, a, old, b]
        case_ids = set()

        for expected_record in expected_order:
            result = process()
            expect("allocated worker completes work", result["status"], "completed")
            actual_record_id = connection.execute(
                """
                SELECT record_id
                FROM investigation.work_items
                WHERE work_id = %s
                """,
                (uuid.UUID(result["work_id"]),),
            ).fetchone()[0]
            expect(
                "worker follows alert/general and newest/oldest turns",
                actual_record_id,
                expected_record["record_id"],
            )

            if expected_record["record_kind"] == "alert":
                case_ids.add(result["case_id"])

        expect("three related alerts retain one case", len(case_ids), 1)

        turns = scheduling_state(connection, scope)
        expect("completed fixture is idle", process(), {"status": "idle"})
        expect(
            "idle worker does not advance turns",
            scheduling_state(connection, scope),
            turns,
        )
        expect(
            "rediscovery queues nothing",
            discover(),
            {"records_queued": 0, "conflicts_queued": 0},
        )
        expect(
            "empty discovery does not advance turns",
            scheduling_state(connection, scope),
            turns,
        )

        retry = insert_sample(
            "retry-alert", "alert", "2026-01-04T00:00:00Z"
        )
        records.append(retry)
        classify_record_batch(
            connection, batch_size=10, source_scope=scope
        )
        discover()

        turns = scheduling_state(connection, scope)
        with patch(
            "spine.manager_worker.process_record_work",
            side_effect=ValueError("Injected processing failure"),
        ):
            failed = process()

        expect("processing failure schedules retry", failed["status"], "retry_scheduled")
        expect("failed attempt numbering retained", failed["attempt_number"], 1)
        expect(
            "failed attempt consumes one allocation turn",
            scheduling_state(connection, scope) != turns,
            True,
        )

        turns = scheduling_state(connection, scope)
        expect("delayed retry is not selected", process(), {"status": "idle"})
        expect(
            "delayed-retry idle preserves turns",
            scheduling_state(connection, scope),
            turns,
        )

        connection.execute(
            """
            UPDATE investigation.work_items
            SET available_at = clock_timestamp() - INTERVAL '1 second'
            WHERE work_id = %s
            """,
            (uuid.UUID(failed["work_id"]),),
        )
        recovered = process()
        expect("retry succeeds", recovered["status"], "completed")
        expect("successful retry remains attempt two", recovered["attempt_number"], 2)

        for record in records:
            retained = connection.execute(
                """
                SELECT document::text
                FROM ingestion.records
                WHERE record_id = %s
                """,
                (record["record_id"],),
            ).fetchone()[0]
            expect("original evidence remains unchanged", json.loads(retained), record)

    expect("all temporary work rolled back", work_state(connection, scope), [])
    expect(
        "temporary scheduling scope rolled back",
        scheduling_state(connection, scope),
        None,
    )
    expect(
        "temporary metadata rolled back",
        connection.execute(
            """
            SELECT COUNT(*)
            FROM investigation.record_scheduling_metadata
            WHERE source_scope = %s
            """,
            (scope,),
        ).fetchone()[0],
        0,
    )
    expect("global routing revision restored", revision(connection), before_revision)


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

    print("SUCCESS: alert allocation integration checks passed")
    print("Temporary fixtures rolled back; live scheduling remains unchanged.")


if __name__ == "__main__":
    main()