"""Process durable manager work with bounded retries and attempt history."""

import json
import uuid

import psycopg
from psycopg.types.json import Json

from spine.manager_conflicts import process_conflict_work
from spine.manager_routing import process_record_work


def append_attempt(
    connection, *, work_id, attempt_number, result, details
):
    connection.execute(
        """
        INSERT INTO investigation.work_attempts (
            attempt_id, work_id, attempt_number, result, details
        )
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            uuid.uuid4(),
            work_id,
            attempt_number,
            result,
            Json(details),
        ),
    )


def process_next_work(
    connection,
    *,
    source_scope=None,
    max_attempts=5,
    fair_scheduling=False,
    alert_allocation=False,
    retry_base_seconds=5,
    retry_max_seconds=300,
):
    """Process at most one eligible work item.

    Discovery is separate: call discover_work() to populate the queue.

    Uses the same global coordination lock as the routing processors.
    Conflict work is eligible only after its original work completes.

    Processing runs inside a savepoint. On failure, its changes roll
    back before retry state and attempt history are written.

    Supports an outer transaction for rollback-based checks.
    """
    if type(fair_scheduling) is not bool:
        raise ValueError("fair_scheduling must be a boolean")
    if type(alert_allocation) is not bool:
        raise ValueError("alert_allocation must be a boolean")
    if alert_allocation and not fair_scheduling:
        raise ValueError("Alert allocation requires fair scheduling")

    if not connection.autocommit:
        raise RuntimeError("Use an autocommit manager connection")

    if source_scope is not None and (
        not isinstance(source_scope, str)
        or not source_scope.strip()
        or source_scope != source_scope.strip()
    ):
        raise ValueError("source_scope must be nonempty, trimmed text")

    if type(max_attempts) is not int or not 1 <= max_attempts <= 100:
        raise ValueError("max_attempts must be between 1 and 100")

    for name, value in (
        ("retry_base_seconds", retry_base_seconds),
        ("retry_max_seconds", retry_max_seconds),
    ):
        if type(value) is not int or not 1 <= value <= 86400:
            raise ValueError(f"{name} must be between 1 and 86400")

    if retry_max_seconds < retry_base_seconds:
        raise ValueError("Maximum retry delay must cover the base delay")

    with connection.transaction():
        # Always acquire the coordination lock before a work-item lock.
        # All manager case writers must follow this ordering.
        coordination = connection.execute(
            """
            SELECT revision
            FROM investigation.routing_state
            WHERE singleton_id = 1
            FOR UPDATE
            """
        ).fetchone()

        if coordination is None:
            raise RuntimeError("Routing coordination row is missing")

        if alert_allocation:
            from spine.manager_alert_scheduling import (
                select_alert_allocated_work,
            )
            work = select_alert_allocated_work(
                connection, source_scope=source_scope
            )
        elif fair_scheduling:
            from spine.manager_scheduling import select_fair_work
            work = select_fair_work(
                connection, source_scope=source_scope
            )
        else:
            work = connection.execute(
                """
                SELECT w.work_id, w.work_kind, w.attempt_count
                FROM investigation.work_items AS w
                JOIN ingestion.records AS r
                  ON r.record_id = w.record_id
                WHERE w.status = 'pending'
                  AND w.available_at <= clock_timestamp()
                  AND (%s::text IS NULL OR r.source_scope = %s)
                  AND (
                      w.work_kind = 'record'
                      OR (
                          w.work_kind = 'conflict'
                          AND EXISTS (
                              SELECT 1
                              FROM investigation.work_items AS original
                              WHERE original.work_kind = 'record'
                                AND original.record_id = w.record_id
                                AND original.payload_sha256 = r.raw_sha256
                                AND original.status = 'completed'
                          )
                      )
                  )
                ORDER BY w.available_at, w.created_at, w.work_id
                LIMIT 1
                FOR UPDATE OF w
                """,
                (source_scope, source_scope),
            ).fetchone()

        if work is None:
            # Idle means no eligible work now. Delayed, blocked or
            # dependency-waiting work may still exist.
            return {"status": "idle"}

        work_id, kind, previous_attempts = work
        attempt_number = previous_attempts + 1
        failure = None

        try:
            with connection.transaction():
                if kind == "record":
                    processed = process_record_work(connection, work_id)
                elif kind == "conflict":
                    processed = process_conflict_work(connection, work_id)
                else:
                    raise RuntimeError(f"Unsupported work kind: {kind}")

                if (
                    processed.get("status") != "completed"
                    or processed.get("repeated_work") is not False
                ):
                    raise RuntimeError(
                        "Selected pending work did not complete as expected"
                    )

                state = connection.execute(
                    """
                    SELECT status, attempt_count, outcome
                    FROM investigation.work_items
                    WHERE work_id = %s
                    """,
                    (work_id,),
                ).fetchone()

                if (
                    state is None
                    or state[0] != "completed"
                    or state[1] != attempt_number
                    or state[2] is None
                ):
                    raise RuntimeError(
                        "Processor acknowledgment disagrees with work state"
                    )

        except (psycopg.OperationalError, psycopg.InterfaceError):
            # Connection loss and operational transaction failures are
            # handled by the future runner. Do not attempt to acknowledge
            # work through a potentially unusable connection.
            raise
        except Exception as error:
            # The processing savepoint has rolled back by this point.
            failure = {
                "error_type": type(error).__name__,
                "error_message": str(error)[:4000],
            }

        if failure is None:
            append_attempt(
                connection,
                work_id=work_id,
                attempt_number=attempt_number,
                result="completed",
                details={
                    "work_kind": kind,
                    "processor_result": processed,
                },
            )
            return {
                **processed,
                "attempt_number": attempt_number,
            }

        blocked = attempt_number >= max_attempts
        result = "blocked" if blocked else "retry_scheduled"

        delay = min(
            retry_max_seconds,
            retry_base_seconds * (2 ** min(attempt_number - 1, 20)),
        )

        # last_error is TEXT, so retain an escaped JSON summary there.
        # The structured message is also retained in JSON attempt details.
        error_summary = json.dumps(
            failure, ensure_ascii=True, sort_keys=True
        )

        updated = connection.execute(
            """
            UPDATE investigation.work_items
            SET status = %s,
                attempt_count = %s,
                available_at = CASE
                    WHEN %s THEN available_at
                    ELSE clock_timestamp()
                         + (%s * INTERVAL '1 second')
                END,
                updated_at = CURRENT_TIMESTAMP,
                last_error = %s
            WHERE work_id = %s
              AND status = 'pending'
              AND attempt_count = %s
            RETURNING available_at
            """,
            (
                "blocked" if blocked else "pending",
                attempt_number,
                blocked,
                delay,
                error_summary,
                work_id,
                previous_attempts,
            ),
        ).fetchone()

        if updated is None:
            raise RuntimeError("Failed to record worker retry state")

        next_available = None if blocked else updated[0].isoformat()

        append_attempt(
            connection,
            work_id=work_id,
            attempt_number=attempt_number,
            result=result,
            details={
                "work_kind": kind,
                **failure,
                "processing_changes_rolled_back": True,
                "retry_delay_seconds": None if blocked else delay,
                "next_available_at": next_available,
                "max_attempts": max_attempts,
            },
        )

        return {
            "status": result,
            "work_id": str(work_id),
            "attempt_number": attempt_number,
            "next_available_at": next_available,
            **failure,
        }