"""Check recent-policy persistence across process exits and concurrent workers."""

from functools import partial
import multiprocessing
from unittest.mock import patch

import check_manager_alert_reliability as allocation
import check_manager_concurrency as concurrency
import check_manager_restart as restart

from spine.manager_database import connect_manager_database
from spine.manager_recent_policy import (
    configure_recent_alert_policy,
    parse_recent_since,
    read_locked_recent_policy,
)


# Synthetic fixtures are inserted now, so their arrival times qualify.
# This boundary applies only to the unique development fixture scopes.
BOUNDARY = parse_recent_since("2026-10-01T00:00:00Z")


def counts_with_policy(connection):
    result = allocation.counts_with_metadata(connection)
    table = "investigation.recent_alert_policy"
    result[table] = connection.execute(
        "SELECT COUNT(*) FROM investigation.recent_alert_policy"
    ).fetchone()[0]
    return result


def checked_discovery(connection, *, source_scope, original):
    configure_recent_alert_policy(
        connection,
        source_scope=source_scope,
        recent_since=BOUNDARY,
    )

    return allocation.checked_discovery(
        connection,
        source_scope=source_scope,
        original=original,
    )


def recent_child_worker(password, scope, mode):
    """Enable allocation in the spawned child; policy comes from the database."""
    allocation.alert_child_worker(password, scope, mode)


def checked_run_child(password, scope, mode, expected_exit):
    allocation.original_run_child(
        password, scope, mode, expected_exit
    )

    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        with connection.transaction():
            allocation.acquire_routing_lock(connection)
            flags = allocation.scheduling_flags(connection, scope)
            policy = read_locked_recent_policy(connection, scope)

    # Discovery used recent FIFO, leaving historical ordering unchanged.
    # A committed worker consumes its recent turn and alert/general turn.
    expected_flags = (
        (True, True, True, False, True, True, True)
        if mode == "before_commit"
        else (True, True, True, False, False, True, True)
    )

    restart.expect(
        f"{mode}: allocation flags preserved correctly",
        flags,
        expected_flags,
    )
    restart.expect(
        f"{mode}: fixed boundary survives reconnect",
        policy["recent_since"],
        BOUNDARY,
    )
    restart.expect(
        f"{mode}: committed discovery turn retained",
        policy["records_recent_next"],
        False,
    )
    restart.expect(
        f"{mode}: worker recent turn follows commit",
        policy["worker_recent_next"],
        mode == "before_commit",
    )


def checked_concurrent_worker(connection, *, source_scope):
    with connection.transaction():
        allocation.acquire_routing_lock(connection)
        before_flags = allocation.scheduling_flags(
            connection, source_scope
        )
        before_policy = read_locked_recent_policy(
            connection, source_scope
        )

        if before_policy is None:
            raise AssertionError("Fixture recent policy is missing")

        result = allocation.original_process_next_work(
            connection,
            source_scope=source_scope,
            fair_scheduling=True,
            alert_allocation=True,
        )

        after_flags = allocation.scheduling_flags(
            connection, source_scope
        )
        after_policy = read_locked_recent_policy(
            connection, source_scope
        )

        expected_flags = list(before_flags)
        expected_policy = dict(before_policy)

        if result["status"] != "idle":
            if before_flags[4]:
                # Alert lane: recent FIFO or historical ordering.
                if before_policy["worker_recent_next"]:
                    expected_policy["worker_recent_next"] = False
                else:
                    expected_flags[6] = not before_flags[6]
                    expected_policy["worker_recent_next"] = True
            else:
                # General lane does not consume the recent-policy turn.
                expected_flags[2] = not before_flags[2]

            expected_flags[4] = not before_flags[4]

        restart.expect(
            "worker changes only its allocated scheduling flags",
            after_flags,
            tuple(expected_flags),
        )
        restart.expect(
            "worker recent turn advances only on its allocated attempt",
            after_policy,
            expected_policy,
        )
        restart.expect(
            "worker retains the fixed recent boundary",
            after_policy["recent_since"],
            BOUNDARY,
        )

    return result


def main():
    print("\nChecking abrupt exits with recent FIFO enabled", flush=True)

    with (
        patch.object(
            restart,
            "discover_work",
            partial(
                checked_discovery,
                original=allocation.original_restart_discovery,
            ),
        ),
        patch.object(restart, "child_worker", recent_child_worker),
        patch.object(restart, "run_child", checked_run_child),
        patch.object(restart, "counts", counts_with_policy),
    ):
        restart.main()

    print("\nChecking concurrent workers with recent FIFO enabled", flush=True)

    with (
        patch.object(
            concurrency,
            "discover_work",
            partial(
                checked_discovery,
                original=allocation.original_concurrent_discovery,
            ),
        ),
        patch.object(
            concurrency,
            "process_next_work",
            checked_concurrent_worker,
        ),
        patch.object(concurrency, "counts", counts_with_policy),
    ):
        concurrency.main()

    print("\nSUCCESS: recent-policy reliability checks passed")
    print("Committed synthetic fixtures and policies remain in spine_step4_dev.")
    print("No live policy configured.")
    print("Database-server crashes and throughput were not tested.")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()