"""Committed development fixtures for lifecycle restart/concurrency checks."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
import getpass
import json
import multiprocessing
from queue import Queue
import threading
import time
from unittest.mock import patch
import uuid

import check_manager_restart as restart
from check_manager_reactivation import (
    case_state,
    counts,
    expect,
    revision,
)
from spine import manager_worker
from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_lifecycle import close_case
from spine.manager_routing import process_record_work
from spine.manager_work import discover_work
from spine.storage import store_record


original_child = restart.child_worker
original_worker = manager_worker.process_next_work


def lifecycle_child(password, scope, mode):
    with patch.object(
        manager_worker,
        "process_next_work",
        partial(
            original_worker,
            fair_scheduling=True,
            alert_allocation=True,
        ),
    ):
        original_child(password, scope, mode)


def run_child(password, scope, mode, exit_code):
    with patch.object(restart, "child_worker", lifecycle_child):
        restart.run_child(password, scope, mode, exit_code)


def turns(connection, scope):
    return connection.execute(
        """
        SELECT *
        FROM investigation.manager_scheduling_state
        WHERE scope_key = %s
        """,
        (scope,),
    ).fetchone()


def run_checks(connection, password):
    scope = f"step4-lifecycle-reliability/{uuid.uuid4()}"
    guid = str(uuid.uuid4())
    print(f"Retained development test scope: {scope}", flush=True)

    def sample(source_id, minute):
        record = build_envelope(
            raw_text=json.dumps({"fixture": source_id}),
            source="sysmon",
            collector="manager_lifecycle_reliability_check",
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

    def add(records):
        with connection.transaction():
            for record in records:
                expect(
                    "fixture inserted",
                    store_record(connection, record),
                    "inserted",
                )
            result = discover_work(
                connection,
                source_scope=scope,
                fair_scheduling=True,
                alert_allocation=True,
            )
            expect(
                "fixture records discovered",
                result,
                {"records_queued": len(records), "conflicts_queued": 0},
            )

    def close(case_id, expected_revision):
        close_case(
            connection,
            request_id=uuid.uuid4(),
            case_id=case_id,
            expected_case_revision=expected_revision,
            caller_label="lifecycle reliability test",
            reason="Synthetic restart and concurrency validation",
        )

    first = sample("first", 0)
    add([first])
    first_work = connection.execute(
        """
        SELECT work_id FROM investigation.work_items
        WHERE work_kind = 'record' AND record_id = %s
        """,
        (first["record_id"],),
    ).fetchone()[0]
    first_result = process_record_work(connection, first_work)
    case_id = uuid.UUID(str(first_result["case_id"]))
    close(case_id, 1)
    closed = case_state(connection, case_id)

    related = sample("restart-related", 1)
    add([related])
    before = counts(connection)
    before_revision = revision(connection)
    before_turns = turns(connection, scope)

    run_child(password, scope, "before_commit", 71)
    expect("pre-commit exit restores closed case", case_state(connection, case_id), closed)
    expect("pre-commit exit leaves no partial rows", counts(connection), before)
    expect("pre-commit exit restores scheduling turns", turns(connection, scope), before_turns)
    expect("pre-commit exit preserves routing revision", revision(connection), before_revision)

    run_child(password, scope, "after_commit", 72)
    expect("restart reactivates original case", case_state(connection, case_id), ("active", 3, None))
    expect("restart advances routing revision once", revision(connection), before_revision + 1)
    expect(
        "restart creates no replacement case",
        counts(connection)["investigation.cases"],
        before["investigation.cases"],
    )
    expect(
        "restart commits exactly one reactivation",
        connection.execute(
            """
            SELECT COUNT(*) FROM investigation.case_history
            WHERE case_id = %s AND event_type = 'case_reactivated'
            """,
            (case_id,),
        ).fetchone()[0],
        1,
    )

    committed_counts = counts(connection)
    committed_revision = revision(connection)
    committed_turns = turns(connection, scope)
    run_child(password, scope, "restart_again", 73)
    expect("idle restart adds no rows", counts(connection), committed_counts)
    expect("idle restart preserves revision", revision(connection), committed_revision)
    expect("idle restart preserves turns", turns(connection, scope), committed_turns)

    close(case_id, 3)
    add([
        sample("concurrent-one", 2),
        sample("concurrent-two", 3),
    ])
    before_concurrency_revision = revision(connection)
    before_case_count = counts(connection)["investigation.cases"]
    ready = Queue()
    start = threading.Event()

    def competing_worker():
        with connect_manager_database(
            dbname="spine_step4_dev", password=password
        ) as worker_connection:
            pid = worker_connection.execute(
                "SELECT pg_backend_pid()"
            ).fetchone()[0]
            ready.put(pid)
            if not start.wait(timeout=10):
                raise RuntimeError("Worker start signal timed out")
            return original_worker(
                worker_connection,
                source_scope=scope,
                fair_scheduling=True,
                alert_allocation=True,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        with connection.transaction():
            connection.execute(
                """
                SELECT revision FROM investigation.routing_state
                WHERE singleton_id = 1 FOR UPDATE
                """
            ).fetchone()
            futures = [
                executor.submit(competing_worker)
                for _ in range(2)
            ]
            try:
                pids = [ready.get(timeout=10) for _ in range(2)]
                expect("workers use distinct connections", len(set(pids)), 2)
                start.set()

                deadline = time.monotonic() + 2
                waiting = set()
                while time.monotonic() < deadline:
                    connection.execute("SELECT pg_stat_clear_snapshot()")
                    waiting = {
                        row[0] for row in connection.execute(
                            """
                            SELECT pid FROM pg_stat_activity
                            WHERE pid = ANY(%s::integer[])
                              AND wait_event_type = 'Lock'
                            """,
                            (pids,),
                        ).fetchall()
                    }
                    if waiting == set(pids):
                        break
                    time.sleep(0.05)

                expect("both workers reached database lock waits", waiting, set(pids))
                expect(
                    "routing revision unchanged while lock held",
                    revision(connection),
                    before_concurrency_revision,
                )
            finally:
                start.set()

        results = [future.result(timeout=40) for future in futures]

    expect("both workers completed", [r["status"] for r in results], ["completed", "completed"])
    expect("workers processed distinct items", len({r["work_id"] for r in results}), 2)
    expect("both alerts retain original case", {str(r["case_id"]) for r in results}, {str(case_id)})
    expect("case reactivated then attached once", case_state(connection, case_id), ("active", 6, None))
    expect("both alerts advance global revision", revision(connection), before_concurrency_revision + 2)
    expect(
        "concurrency creates no replacement case",
        counts(connection)["investigation.cases"],
        before_case_count,
    )
    expect(
        "one reactivation per closure",
        connection.execute(
            """
            SELECT COUNT(*) FROM investigation.case_history
            WHERE case_id = %s AND event_type = 'case_reactivated'
            """,
            (case_id,),
        ).fetchone()[0],
        2,
    )
    expect(
        "all four fixture memberships retained",
        connection.execute(
            """
            SELECT COUNT(*) FROM investigation.case_memberships
            WHERE case_id = %s
            """,
            (case_id,),
        ).fetchone()[0],
        4,
    )

    for case_revision in (3, 5, 6):
        expect(
            f"revision {case_revision} has one reassessment",
            connection.execute(
                """
                SELECT COUNT(*) FROM investigation.case_reassessments
                WHERE case_id = %s AND case_revision = %s
                """,
                (case_id, case_revision),
            ).fetchone()[0],
            1,
        )
        expect(
            f"revision {case_revision} has one pending state task",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.pending_investigation_work
                WHERE case_id = %s AND case_revision = %s
                  AND target_component = 'cyber_investigation_state'
                  AND status = 'pending'
                """,
                (case_id, case_revision),
            ).fetchone()[0],
            1,
        )

    print("SUCCESS: lifecycle restart/concurrency checks passed")
    print(f"Committed synthetic fixtures retained under: {scope}")
    print("No live cases changed.")
    print("Database-server crashes and throughput were not tested.")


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
        run_checks(connection, password)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()