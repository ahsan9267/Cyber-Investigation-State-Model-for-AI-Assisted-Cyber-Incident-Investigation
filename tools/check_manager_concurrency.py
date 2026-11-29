"""Verify routing coordination between two database-connected workers."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import getpass
import json
import queue
import threading
import time
import uuid

from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_work import discover_work
from spine.manager_worker import process_next_work
from spine.storage import store_record

# Reuse read-only test helpers from the updated restart check.
from check_manager_restart import counts, expect, revision


def main():
    password = getpass.getpass("spine_app password: ")
    token = str(uuid.uuid4())
    scope = f"step4-concurrency-check/{token}"
    process_guid = str(uuid.uuid4())
    observed = datetime.now(timezone.utc).isoformat()

    def sample(number):
        record = build_envelope(
            raw_text=json.dumps({
                "test": "manager_concurrency",
                "token": token,
                "number": number,
            }),
            source="sysmon",
            collector="manager_concurrency_check",
            record_kind="alert",
            source_scope=scope,
            source_record_id=f"concurrent-{number}",
            observed_time=observed,
        )
        record["host"]["name"] = f"concurrency-test-{token}"
        record["event"]["provider"] = "sysmon"
        record["event_time"] = {
            "utc": f"2026-10-01T12:0{number}:00Z"
        }
        record["attributes"]["process"] = {
            "guid": process_guid,
            "image": r"C:\Lab\concurrency-fixture.exe",
        }
        return record

    ready = queue.Queue()
    start = threading.Event()

    def competing_worker():
        with connect_manager_database(
            dbname="spine_step4_dev",
            password=password,
        ) as connection:
            pid = connection.execute(
                "SELECT pg_backend_pid()"
            ).fetchone()[0]
            ready.put(pid)

            if not start.wait(timeout=15):
                raise RuntimeError("Worker start signal timed out")

            return process_next_work(
                connection,
                source_scope=scope,
            )

    def restarted_worker():
        with connect_manager_database(
            dbname="spine_step4_dev",
            password=password,
        ) as connection:
            return process_next_work(
                connection,
                source_scope=scope,
            )

    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        expect(
            "connected to development database",
            connection.execute(
                "SELECT current_database()"
            ).fetchone()[0],
            "spine_step4_dev",
        )

        print(f"Retained test scope: {scope}", flush=True)

        first = sample(0)
        second = sample(1)
        store_record(connection, first)
        store_record(connection, second)

        expect(
            "two committed alerts discovered",
            discover_work(connection, source_scope=scope),
            {"records_queued": 2, "conflicts_queued": 0},
        )

        before_counts = counts(connection)
        before_revision = revision(connection)

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(competing_worker)
                for _ in range(2)
            ]

            try:
                pids = [
                    ready.get(timeout=10)
                    for _ in range(2)
                ]
                expect(
                    "workers use distinct database connections",
                    len(set(pids)),
                    2,
                )

                with connection.transaction():
                    connection.execute(
                        """
                        SELECT revision
                        FROM investigation.routing_state
                        WHERE singleton_id = 1
                        FOR UPDATE
                        """
                    ).fetchone()

                    start.set()

                    # Verify both workers actually reach a database
                    # lock wait before releasing the parent lock.
                    deadline = time.monotonic() + 2.0
                    waiting = set()

                    while time.monotonic() < deadline:
                        connection.execute(
                            "SELECT pg_stat_clear_snapshot()"
                        )
                        rows = connection.execute(
                            """
                            SELECT pid
                            FROM pg_stat_activity
                            WHERE pid = ANY(%s)
                              AND wait_event_type = 'Lock'
                            """,
                            (pids,),
                        ).fetchall()

                        waiting = {row[0] for row in rows}

                        if waiting == set(pids):
                            break

                        time.sleep(0.05)

                    expect(
                        "both workers reached database lock waits",
                        waiting,
                        set(pids),
                    )
                    expect(
                        "routing revision unchanged while lock held",
                        revision(connection),
                        before_revision,
                    )

                # The parent transaction has released its lock.
                results = [
                    future.result(timeout=15)
                    for future in futures
                ]
            finally:
                start.set()

        expect(
            "both workers completed an item",
            sorted(result["status"] for result in results),
            ["completed", "completed"],
        )
        expect(
            "workers processed distinct work items",
            len({result["work_id"] for result in results}),
            2,
        )
        expect(
            "related alerts share one case",
            len({result["case_id"] for result in results}),
            1,
        )

        case_id = uuid.UUID(results[0]["case_id"])

        expect(
            "case revision reflects two attachments",
            connection.execute(
                """
                SELECT revision
                FROM investigation.cases
                WHERE case_id = %s
                """,
                (case_id,),
            ).fetchone()[0],
            2,
        )

        expected_counts = dict(before_counts)
        additions = {
            "investigation.cases": 1,
            "investigation.case_memberships": 2,
            "investigation.evidence_views": 2,
            "investigation.routing_decisions": 2,
            "investigation.case_history": 2,
            "investigation.pending_investigation_work": 2,
            "investigation.work_attempts": 2,
            "investigation.case_reassessments": 2,
        }

        for table, amount in additions.items():
            expected_counts[table] += amount

        expect(
            "exactly one case and two sets of routing and assessment rows",
            counts(connection),
            expected_counts,
        )
        expect(
            "global revision advanced for both alerts",
            revision(connection),
            before_revision + 2,
        )
        expect(
            "both work items completed on their first attempt",
            connection.execute(
                """
                SELECT w.status, w.attempt_count, COUNT(*)
                FROM investigation.work_items AS w
                JOIN ingestion.records AS r
                  ON r.record_id = w.record_id
                WHERE r.source_scope = %s
                GROUP BY w.status, w.attempt_count
                """,
                (scope,),
            ).fetchall(),
            [("completed", 1, 2)],
        )

        after_counts = counts(connection)
        after_revision = revision(connection)

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(restarted_worker)
                for _ in range(2)
            ]
            restarted = [
                future.result(timeout=15)
                for future in futures
            ]

        expect(
            "both restarted workers find no eligible work",
            restarted,
            [{"status": "idle"}, {"status": "idle"}],
        )
        expect(
            "restarted workers add no rows",
            counts(connection),
            after_counts,
        )
        expect(
            "restarted workers do not advance revision",
            revision(connection),
            after_revision,
        )

    print("SUCCESS: two-worker database concurrency checks passed")
    print(f"Committed synthetic evidence retained under: {scope}")
    print("This checks coordination, not throughput or incident accuracy.")


if __name__ == "__main__":
    main()