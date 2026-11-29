"""Exercise opt-in fair scheduling in spine_step4_dev only.

Evidence/work fixtures roll back. One empty, uniquely scoped scheduling row
is committed to verify persistence across connections; it contains no evidence.
"""

from datetime import datetime, timedelta, timezone
import getpass
import json
from unittest.mock import patch
import uuid

from psycopg.types.json import Json

from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_scheduling import advance_turn, lock_schedule
from spine.manager_work import discover_work
from spine.manager_worker import process_next_work
from spine.storage import validate_record
from check_manager_restart import counts, expect, revision


def schedule_rows(connection):
    return connection.execute(
        "SELECT * FROM investigation.manager_scheduling_state ORDER BY scope_key"
    ).fetchall()


def flags(connection, scope):
    return connection.execute(
        "SELECT records_newest_next, conflicts_newest_next, worker_newest_next "
        "FROM investigation.manager_scheduling_state WHERE scope_key = %s", (scope,)
    ).fetchone()


def run_checks(connection):
    baseline = counts(connection)
    baseline_turns = schedule_rows(connection)
    baseline_revision = revision(connection)
    scope = f"step4-scheduling-check/{uuid.uuid4()}"
    now = datetime.now(timezone.utc)

    def sample(name, scope_name=scope, version="original"):
        return build_envelope(
            raw_text=json.dumps({"test": "scheduling", "name": name, "version": version}),
            source="sysmon", collector="manager_scheduling_check",
            record_kind="telemetry", source_scope=scope_name,
            source_record_id=name, observed_time=now.isoformat(),
        )

    def insert(record, when):
        validate_record(record)
        connection.execute(
            """INSERT INTO ingestion.records (
                record_id, collector, source_scope, source_record_id,
                raw_sha256, document, stored_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (record["record_id"], record["collector"],
             record["provenance"]["source_scope"],
             record["provenance"]["source_record_id"],
             record["raw"]["sha256"], Json(record), when),
        )

    def work_for(record, kind="record"):
        return connection.execute(
            "SELECT work_id FROM investigation.work_items "
            "WHERE record_id = %s AND work_kind = %s AND payload_sha256 = %s",
            (record["record_id"], kind, record["raw"]["sha256"]),
        ).fetchone()

    def discover(scope_name=scope, size=1):
        return discover_work(connection, source_scope=scope_name,
                             batch_size=size, fair_scheduling=True)

    def process(scope_name=scope):
        return process_next_work(connection, source_scope=scope_name,
                                 fair_scheduling=True, max_attempts=2,
                                 retry_base_seconds=60)

    def selected(result, record, kind="record"):
        expect("expected work selected", result["work_id"], str(work_for(record, kind)[0]))
        expect("work completed", result["status"], "completed")

    with connection.transaction(force_rollback=True):
        old, middle, new = (sample(name) for name in ("old", "middle", "new"))
        for record, days in ((old, 3), (middle, 2), (new, 1)):
            insert(record, now - timedelta(days=days))

        with connection.transaction(force_rollback=True):
            expect("newest discovery queues one", discover(),
                   {"records_queued": 1, "conflicts_queued": 0})
            expect("newest record selected first", work_for(new) is not None, True)
            expect("record discovery turn advanced", flags(connection, scope),
                   (False, True, True))
        expect("discovery rollback removes work", work_for(new), None)
        expect("discovery rollback removes new scheduling scope", flags(connection, scope), None)

        for record, expected_turn in ((new, False), (old, True), (middle, False)):
            discover()
            expect("alternating discovery selects expected record", work_for(record) is not None, True)
            expect("odd batch preserves next discovery turn", flags(connection, scope)[0], expected_turn)
        before_idle = schedule_rows(connection)
        expect("rediscovery is empty", discover(), {"records_queued": 0, "conflicts_queued": 0})
        expect("empty discovery does not advance turns", schedule_rows(connection), before_idle)
        expect("discovery does not advance routing revision", revision(connection), baseline_revision)

        with patch("spine.manager_worker.append_attempt",
                   side_effect=RuntimeError("injected attempt failure")):
            try:
                process()
            except RuntimeError as error:
                if str(error) != "injected attempt failure":
                    raise
            else:
                raise AssertionError("Expected attempt-history failure")
        expect("failed outer worker transaction restores scheduling state",
               schedule_rows(connection), before_idle)
        expect("failed outer worker transaction restores pending work",
               connection.execute("SELECT status, attempt_count FROM investigation.work_items WHERE work_id = %s",
                                  (work_for(new)[0],)).fetchone(), ("pending", 0))
        for record in (new, old, middle):
            selected(process(), record)
        before_idle = schedule_rows(connection)
        expect("completed scope is idle", process(), {"status": "idle"})
        expect("idle worker preserves turns", schedule_rows(connection), before_idle)

        dependency_scope = scope + "/dependencies"
        original = sample("original", dependency_scope)
        delayed = sample("delayed", dependency_scope)
        blocked = sample("blocked", dependency_scope)
        for record, days in ((original, 10), (blocked, 5), (delayed, 0)):
            insert(record, now - timedelta(days=days))
        conflicts = [sample("original", dependency_scope, str(i)) for i in range(3)]
        for index, record in enumerate(conflicts):
            validate_record(record)
            connection.execute(
                "INSERT INTO ingestion.record_conflicts "
                "(record_id, incoming_raw_sha256, incoming_document, detected_at) "
                "VALUES (%s, %s, %s, %s)",
                (record["record_id"], record["raw"]["sha256"], Json(record),
                 now + timedelta(minutes=index + 1)),
            )
        for record in (conflicts[2], conflicts[0], conflicts[1]):
            discover(dependency_scope)
            expect("conflict discovery alternates by detection time",
                   work_for(record, "conflict") is not None, True)
        expect("scope isolation preserves first scope turn", flags(connection, scope),
               (False, True, False))
        connection.execute(
            "UPDATE investigation.work_items SET available_at = clock_timestamp() + interval '1 day' WHERE work_id = %s",
            (work_for(delayed)[0],),
        )
        connection.execute(
            "UPDATE investigation.work_items SET status = 'blocked' WHERE work_id = %s",
            (work_for(blocked)[0],),
        )
        with patch("spine.manager_worker.process_record_work",
                   side_effect=ValueError("injected processing failure")):
            result = process(dependency_scope)
        expect("eligible original selected before newer dependent conflicts",
               result["work_id"], str(work_for(original)[0]))
        expect("processing failure still schedules retry", result["status"], "retry_scheduled")
        expect("committed failed attempt consumes one worker turn",
               flags(connection, dependency_scope)[2], False)
        expect("delayed, blocked and dependent items remain ineligible",
               process(dependency_scope), {"status": "idle"})
        expect("idle preserves failed-attempt turn", flags(connection, dependency_scope)[2], False)
        connection.execute(
            "UPDATE investigation.work_items SET available_at = clock_timestamp() WHERE work_id = %s",
            (work_for(original)[0],),
        )
        selected(process(dependency_scope), original)
        expect("retry attempt numbering preserved",
               connection.execute("SELECT attempt_count FROM investigation.work_items WHERE work_id = %s",
                                  (work_for(original)[0],)).fetchone()[0], 2)
        for record in (conflicts[2], conflicts[0], conflicts[1]):
            selected(process(dependency_scope), record, "conflict")
        expect("telemetry scheduling does not change routing revision",
               revision(connection), baseline_revision)

    expect("all evidence and work fixtures rolled back", counts(connection), baseline)
    expect("all temporary scheduling changes rolled back", schedule_rows(connection), baseline_turns)
    expect("global routing revision unchanged", revision(connection), baseline_revision)


def check_persistence(password):
    scope = f"step4-scheduling-persistence/{uuid.uuid4()}"
    with connect_manager_database(dbname="spine_step4_dev", password=password) as connection:
        before = revision(connection)
        with connection.transaction():
            key, turns = lock_schedule(connection, scope)
            advance_turn(connection, key, "record", turns["record"])
            advance_turn(connection, key, "worker", turns["worker"])
        expect("committed scheduling does not advance routing revision", revision(connection), before)
    with connect_manager_database(dbname="spine_step4_dev", password=password) as connection:
        expect("new connection reads committed scheduling turns",
               flags(connection, scope), (False, True, False))
        with connection.transaction(force_rollback=True):
            key, turns = lock_schedule(connection, scope)
            advance_turn(connection, key, "worker", turns["worker"])
        expect("rolled-back turn preserves committed scheduling state",
               flags(connection, scope), (False, True, False))
    print(f"Retained scheduling-only scope: {scope}")


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(dbname="spine_step4_dev", password=password) as connection:
        expect("connected to development database",
               connection.execute("SELECT current_database()").fetchone()[0], "spine_step4_dev")
        run_checks(connection)
    check_persistence(password)
    print("SUCCESS: fair scheduling checks passed")
    print("Evidence/work fixtures rolled back; one empty scheduling scope retained.")
    print("Reconnect persistence tested; abrupt exits, concurrency and throughput need separate checks.")


if __name__ == "__main__":
    main()
