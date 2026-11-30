"""Run existing restart/concurrency checks with fair scheduling enabled."""

from functools import partial
import multiprocessing
from unittest.mock import patch

import check_manager_concurrency as concurrency
import check_manager_restart as restart

from spine import manager_worker
from spine.manager_database import connect_manager_database


# Keep original references so wrappers do not call themselves.
original_child_worker = restart.child_worker
original_run_child = restart.run_child
original_process_next_work = manager_worker.process_next_work
original_counts = restart.counts


def scheduling_flags(connection, scope):
    row = connection.execute(
        """
        SELECT
            records_newest_next,
            conflicts_newest_next,
            worker_newest_next
        FROM investigation.manager_scheduling_state
        WHERE scope_key = %s
        """,
        (scope,),
    ).fetchone()

    if row is None:
        raise AssertionError("Expected fixture scheduling state")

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


def counts_with_scheduling(connection):
    result = original_counts(connection)
    result["investigation.manager_scheduling_state"] = (
        connection.execute(
            """
            SELECT COUNT(*)
            FROM investigation.manager_scheduling_state
            """
        ).fetchone()[0]
    )
    return result


def fair_child_worker(password, scope, mode):
    """Install the fair worker inside each Windows-spawned child."""
    with patch.object(
        manager_worker,
        "process_next_work",
        partial(original_process_next_work, fair_scheduling=True),
    ):
        original_child_worker(password, scope, mode)


def checked_run_child(password, scope, mode, expected_exit):
    original_run_child(password, scope, mode, expected_exit)

    # Wait until PostgreSQL has released the interrupted transaction.
    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        with connection.transaction():
            acquire_routing_lock(connection)
            actual = scheduling_flags(connection, scope)

    # Discovery queued exactly one record, consuming its discovery turn.
    # A pre-commit exit must not consume the worker turn.
    expected = (
        (False, True, True)
        if mode == "before_commit"
        else (False, True, False)
    )

    restart.expect(
        f"{mode}: scheduling turns preserved correctly",
        actual,
        expected,
    )


def checked_concurrent_worker(connection, *, source_scope):
    """Check each turn while holding the existing coordination lock."""
    with connection.transaction():
        acquire_routing_lock(connection)
        before = scheduling_flags(connection, source_scope)

        result = original_process_next_work(
            connection,
            source_scope=source_scope,
            fair_scheduling=True,
        )

        after = scheduling_flags(connection, source_scope)

        restart.expect(
            "worker leaves discovery turns unchanged",
            after[:2],
            before[:2],
        )

        expected_worker_turn = (
            before[2]
            if result["status"] == "idle"
            else not before[2]
        )

        restart.expect(
            "worker advances once per attempt and never while idle",
            after[2],
            expected_worker_turn,
        )

    return result


def main():
    print("\nChecking abrupt exits with fair scheduling", flush=True)

    with (
        patch.object(
            restart,
            "discover_work",
            partial(restart.discover_work, fair_scheduling=True),
        ),
        patch.object(restart, "child_worker", fair_child_worker),
        patch.object(restart, "run_child", checked_run_child),
        patch.object(restart, "counts", counts_with_scheduling),
    ):
        restart.main()

    print("\nChecking concurrent workers with fair scheduling", flush=True)

    with (
        patch.object(
            concurrency,
            "discover_work",
            partial(concurrency.discover_work, fair_scheduling=True),
        ),
        patch.object(
            concurrency,
            "process_next_work",
            checked_concurrent_worker,
        ),
        patch.object(concurrency, "counts", counts_with_scheduling),
    ):
        concurrency.main()

    print("\nSUCCESS: fair-scheduling reliability checks passed")
    print("Committed restart/concurrency fixtures remain in spine_step4_dev.")
    print("Database-server crashes and throughput were not tested.")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()