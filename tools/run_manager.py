"""Run durable Investigation Manager discovery and processing."""

import argparse
import getpass
import json
import signal
import sys
import threading
from datetime import datetime, timezone

from spine.manager_database import connect_manager_database
from spine.manager_work import discover_work
from spine.manager_worker import process_next_work
from manager_runtime import ManagerAlreadyRunning, ManagerRuntime


def positive_integer(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Expected a positive integer")
    return number


def emit(event, **details):
    print(
        json.dumps(
            {
                "time": datetime.now(timezone.utc).isoformat(),
                "event": event,
                **details,
            },
            ensure_ascii=True,
            sort_keys=True,
        ),
        flush=True,
    )


def queue_summary(connection, source_scope):
    if source_scope is None:
        rows = connection.execute(
            """
            SELECT status, COUNT(*)
            FROM investigation.work_items
            GROUP BY status
            ORDER BY status
            """
        ).fetchall()
    else:
        rows = connection.execute(
            """
            SELECT w.status, COUNT(*)
            FROM investigation.work_items AS w
            CROSS JOIN LATERAL (
                SELECT 1
                FROM ingestion.records AS r
                WHERE r.record_id = w.record_id
                  AND r.source_scope = %s
                LIMIT 1
            ) AS matched
            GROUP BY w.status
            ORDER BY w.status
            """,
            (source_scope,),
        ).fetchall()

    result = {"pending": 0, "completed": 0, "blocked": 0}
    result.update(dict(rows))
    return result

def main():
    parser = argparse.ArgumentParser(
        description="Discover and process persistent SPINE manager work."
    )
    parser.add_argument("--dbname", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=positive_integer, default=5432)
    parser.add_argument("--user", default="spine_app")
    parser.add_argument("--passfile")
    parser.add_argument("--source-scope")
    parser.add_argument("--fair-scheduling", action="store_true")
    parser.add_argument(
        "--alert-allocation",
        action="store_true",
        help="Reserve alternating discovery and worker turns for alerts.",
    )
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--batch-size", type=positive_integer, default=100)
    parser.add_argument("--poll-seconds", type=positive_integer, default=5)
    parser.add_argument("--max-attempts", type=positive_integer, default=5)
    args = parser.parse_args()

    if args.alert_allocation and not args.fair_scheduling:
        parser.error("--alert-allocation requires --fair-scheduling")

    if args.batch_size > 1000:
        parser.error("--batch-size must not exceed 1000")
    if args.max_attempts > 100:
        parser.error("--max-attempts must not exceed 100")
    if args.port > 65535:
        parser.error("--port must not exceed 65535")
    if args.source_scope is not None and (
        not args.source_scope.strip()
        or args.source_scope != args.source_scope.strip()
    ):
        parser.error("--source-scope must be nonempty, trimmed text")

    stop_requested = threading.Event()
    stop_reason = "signal"

    def request_stop(signum, frame):
        nonlocal stop_reason
        stop_reason = f"signal_{signum}"
        stop_requested.set()

    previous_handlers = {}

    try:
        with ManagerRuntime(
            database=args.dbname,
            source_scope=args.source_scope,
            fair_scheduling=args.fair_scheduling,
            mode="once" if args.once else "continuous",
        ) as runtime:
            runtime.status["alert_allocation"] = args.alert_allocation
            try:
                runtime.emit("manager_starting")

                for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                    signum = getattr(signal, name, None)
                    if signum is not None:
                        previous_handlers[signum] = signal.signal(
                            signum, request_stop
                        )

                # A stop marker remains until explicitly removed.
                if runtime.should_stop(stop_requested):
                    runtime.emit(
                        "manager_stopped",
                        reason=(
                            "stop_file"
                            if runtime.stop_path.exists()
                            else stop_reason
                        ),
                    )
                    return 0

                password = (
                    None
                    if args.passfile is not None
                    else getpass.getpass(f"{args.user} password: ")
                )

                with connect_manager_database(
                    dbname=args.dbname,
                    password=password,
                    passfile=args.passfile,
                    host=args.host,
                    port=args.port,
                    user=args.user,
                ) as connection:
                    actual_database, actual_user = connection.execute(
                        "SELECT current_database(), current_user"
                    ).fetchone()

                    if actual_database != args.dbname:
                        raise RuntimeError(
                            "Connected database differs from request"
                        )

                    runtime.emit(
                        "manager_started",
                        database=actual_database,
                        database_user=actual_user,
                        source_scope=args.source_scope,
                        mode="once" if args.once else "continuous",
                        fair_scheduling=args.fair_scheduling,
                        alert_allocation=args.alert_allocation,
                    )

                    while not runtime.should_stop(stop_requested):
                        discovered = discover_work(
                            connection,
                            batch_size=args.batch_size,
                            source_scope=args.source_scope,
                            fair_scheduling=args.fair_scheduling,
                            alert_allocation=args.alert_allocation,
                        )

                        processed = {
                            "completed": 0,
                            "retry_scheduled": 0,
                            "blocked": 0,
                        }

                        for _ in range(args.batch_size):
                            if runtime.should_stop(stop_requested):
                                break

                            result = process_next_work(
                                connection,
                                source_scope=args.source_scope,
                                max_attempts=args.max_attempts,
                                fair_scheduling=args.fair_scheduling,
                                alert_allocation=args.alert_allocation,
                            )
                            status = result["status"]

                            if status == "idle":
                                break
                            if status not in processed:
                                raise RuntimeError(
                                    f"Unexpected worker result: {status}"
                                )

                            processed[status] += 1
                            runtime.emit(
                                "work_result",
                                work_id=result["work_id"],
                                status=status,
                                attempt_number=result["attempt_number"],
                            )

                        runtime.emit(
                            "cycle_finished",
                            discovered=discovered,
                            processed=processed,
                            queue=queue_summary(
                                connection, args.source_scope
                            ),
                        )

                        if args.once:
                            break

                        runtime.wait(args.poll_seconds, stop_requested)

                    reason = (
                        "stop_file"
                        if runtime.stop_path.exists()
                        else stop_reason
                        if stop_requested.is_set()
                        else "once_complete"
                    )
                    runtime.emit("manager_stopped", reason=reason)
                    return 0

            except Exception as error:
                runtime.emit(
                    "manager_failed",
                    error_type=type(error).__name__,
                    message=(
                        "Runner stopped. Inspect the error and database "
                        "state before restarting."
                    ),
                )
                runtime.logger.exception("Manager runner failure")

                if sys.stderr is not None:
                    print(
                        f"{type(error).__name__}: {error}",
                        file=sys.stderr,
                    )
                return 1

            finally:
                for signum, previous in previous_handlers.items():
                    signal.signal(signum, previous)

    except ManagerAlreadyRunning as error:
        if sys.stderr is not None:
            print(str(error), file=sys.stderr)
        return 2

    except Exception as error:
        if sys.stderr is not None:
            print(
                f"Manager startup failed: {type(error).__name__}: {error}",
                file=sys.stderr,
            )
        return 1

if __name__ == "__main__":
    raise SystemExit(main())