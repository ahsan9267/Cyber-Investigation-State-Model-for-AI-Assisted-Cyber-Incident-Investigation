"""Reuse restart/concurrency checks with alert allocation enabled."""

from functools import partial
import multiprocessing
from unittest.mock import patch

import check_manager_concurrency as concurrency
import check_manager_restart as restart

from spine import manager_worker
from spine.manager_database import connect_manager_database


original_child_worker = restart.child_worker
original_run_child = restart.run_child
original_process_next_work = manager_worker.process_next_work
original_counts = restart.counts
original_restart_discovery = restart.discover_work
original_concurrent_discovery = concurrency.discover_work


def scheduling_flags(connection, scope):
    row = connection.execute(
        """
        SELECT
            records_newest_next,
            conflicts_newest_next,
            worker_newest_next,
            record_alert_next,
            worker_alert_next,
            alert_records_newest_next,
            alert_worker_newest_next
        FROM investigation.manager_scheduling_state
        WHERE scope_key = %s
        """,
        (scope,),
    ).fetchone()

    if row is None:
        raise AssertionError("Fixture scheduling state is missing")

    return row


def acquire_routing_lock(connection):
    row = connection.execute(
        """
        SELECT revision
        FROM investigation.routing_state
        WHERE singleton_id = 1
        FOR UPDATE
        """
    ).fetchone()

    if row is None:
        raise AssertionError("Routing coordination row is missing")


def counts_with_metadata(connection):
    result = original_counts(connection)

    for table in (
        "investigation.manager_scheduling_state",
        "investigation.record_scheduling_metadata",
    ):
        result[table] = connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]

    return result


def checked_discovery(connection, *, source_scope, original):
    missing = connection.execute(
        """
        SELECT COUNT(*)
        FROM ingestion.records AS r
        WHERE r.source_scope = %s
          AND NOT EXISTS (
              SELECT 1
              FROM investigation.record_scheduling_metadata AS m
              WHERE m.record_id = r.record_id
                AND m.raw_sha256 = r.raw_sha256
                AND m.source_scope = r.source_scope
                AND m.stored_at = r.stored_at
                AND m.is_alert
          )
        """,
        (source_scope,),
    ).fetchone()[0]

    restart.expect(
        "committed alert fixtures have matching scheduling metadata",
        missing,
        0,
    )

    return original(
        connection,
        source_scope=source_scope,
        fair_scheduling=True,
        alert_allocation=True,
    )


def alert_child_worker(password, scope, mode):
    """Enable allocation inside each Windows-spawned child."""
    with patch.object(
        manager_worker,
        "process_next_work",
        partial(
            original_process_next_work,
            fair_scheduling=True,
            alert_allocation=True,
        ),
    ):
        original_child_worker(password, scope, mode)


def checked_run_child(password, scope, mode, expected_exit):
    original_run_child(password, scope, mode, expected_exit)

    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        with connection.transaction():
            acquire_routing_lock(connection)
            actual = scheduling_flags(connection, scope)

    # One alert discovery consumes the alert-discovery ordering turn
    # and switches the next record allocation to the general lane.
    # Only a committed worker consumes its two worker turns.
    expected = (
        (True, True, True, False, True, False, True)
        if mode == "before_commit"
        else (True, True, True, False, False, False, False)
    )

    restart.expect(
        f"{mode}: all allocation turns preserved correctly",
        actual,
        expected,
    )


def checked_concurrent_worker(connection, *, source_scope):
    with connection.transaction():
        acquire_routing_lock(connection)
        before = scheduling_flags(connection, source_scope)

        result = original_process_next_work(
            connection,
            source_scope=source_scope,
            fair_scheduling=True,
            alert_allocation=True,
        )

        after = scheduling_flags(connection, source_scope)
        expected = list(before)

        if result["status"] != "idle":
            # These fixtures contain alerts only, so either preferred
            # lane has eligible work until both records are completed.
            ordering_index = 6 if before[4] else 2
            expected[ordering_index] = not before[ordering_index]
            expected[4] = not before[4]

        restart.expect(
            "worker changes only its allocated ordering and lane turns",
            after,
            tuple(expected),
        )

    return result


def main():
    print(
        "\nChecking abrupt exits with alert allocation",
        flush=True,
    )

    with (
        patch.object(
            restart,
            "discover_work",
            partial(
                checked_discovery,
                original=original_restart_discovery,
            ),
        ),
        patch.object(restart, "child_worker", alert_child_worker),
        patch.object(restart, "run_child", checked_run_child),
        patch.object(restart, "counts", counts_with_metadata),
    ):
        restart.main()

    print(
        "\nChecking concurrent workers with alert allocation",
        flush=True,
    )

    with (
        patch.object(
            concurrency,
            "discover_work",
            partial(
                checked_discovery,
                original=original_concurrent_discovery,
            ),
        ),
        patch.object(
            concurrency,
            "process_next_work",
            checked_concurrent_worker,
        ),
        patch.object(concurrency, "counts", counts_with_metadata),
    ):
        concurrency.main()

    print("\nSUCCESS: alert-allocation reliability checks passed")
    print("Committed synthetic fixtures remain in spine_step4_dev.")
    print("Database-server crashes and throughput were not tested.")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()