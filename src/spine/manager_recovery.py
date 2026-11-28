"""Audited recovery of blocked Investigation Manager work."""

import uuid

from psycopg.types.json import Json


def validate_text(value, label, maximum):
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or len(value) > maximum
        or "\x00" in value
    ):
        raise ValueError(
            f"{label} must be trimmed, nonempty text "
            f"of at most {maximum} characters without null characters"
        )


def requeue_blocked_work(
    connection,
    work_id,
    *,
    requeue_id,
    expected_attempt_count,
    reason,
    requested_by,
):
    """Return blocked work to pending with a retained recovery record.

    requeue_id is a caller-supplied UUID identifying this recovery request.
    Repeating the same request returns its recorded result without
    requeueing again.

    expected_attempt_count prevents an outdated request from changing
    work that has undergone further processing.

    Does not reset attempts, remove errors from history, change cases,
    or acknowledge processing. Supports an outer transaction.
    """
    work_id = uuid.UUID(str(work_id))
    requeue_id = uuid.UUID(str(requeue_id))

    if (
        type(expected_attempt_count) is not int
        or expected_attempt_count < 0
    ):
        raise ValueError("Expected a nonnegative attempt count")

    validate_text(reason, "reason", 4000)
    validate_text(requested_by, "requested_by", 200)

    with connection.transaction():
        # Follow the same lock order as the worker and processors.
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

        work = connection.execute(
            """
            SELECT
                status,
                attempt_count,
                outcome,
                completed_at,
                available_at,
                updated_at,
                last_error
            FROM investigation.work_items
            WHERE work_id = %s
            FOR UPDATE
            """,
            (work_id,),
        ).fetchone()

        if work is None:
            raise LookupError(f"Work item not found: {work_id}")

        (
            status,
            attempt_count,
            outcome,
            completed_at,
            available_at,
            updated_at,
            last_error,
        ) = work

        existing = connection.execute(
            """
            SELECT
                work_id, prior_attempt_count, reason, requested_by
            FROM investigation.work_requeues
            WHERE requeue_id = %s
            """,
            (requeue_id,),
        ).fetchone()

        expected_request = (
            work_id,
            expected_attempt_count,
            reason,
            requested_by,
        )

        if existing is not None:
            if existing != expected_request:
                raise ValueError(
                    "Recovery request ID was already used with different inputs"
                )

            return {
                "status": "already_recorded",
                "requeue_id": str(requeue_id),
                "work_id": str(work_id),
                "current_work_status": status,
                "attempt_count": attempt_count,
                "repeated_request": True,
            }

        if status != "blocked":
            raise ValueError("Only blocked work can be requeued")

        if attempt_count != expected_attempt_count:
            raise RuntimeError(
                "Attempt count changed; inspect current work before retrying"
            )

        if outcome is not None or completed_at is not None:
            raise RuntimeError("Blocked work has an invalid completion state")

        previous_requeue = connection.execute(
            """
            SELECT requeue_id
            FROM investigation.work_requeues
            WHERE work_id = %s
              AND prior_attempt_count = %s
            """,
            (work_id, attempt_count),
        ).fetchone()

        if previous_requeue is not None:
            raise RuntimeError(
                "This blocked attempt count already has a recovery request"
            )

        database_user = connection.execute(
            "SELECT current_user"
        ).fetchone()[0]

        prior_state = {
            "status": status,
            "attempt_count": attempt_count,
            "outcome": outcome,
            "completed_at": None,
            "available_at": available_at.isoformat(),
            "updated_at": updated_at.isoformat(),
            "last_error": last_error,
            "database_user": database_user,
            "requested_by_basis": "caller_supplied_label",
        }

        connection.execute(
            """
            INSERT INTO investigation.work_requeues (
                requeue_id,
                work_id,
                prior_attempt_count,
                reason,
                requested_by,
                prior_state
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                requeue_id,
                work_id,
                attempt_count,
                reason,
                requested_by,
                Json(prior_state),
            ),
        )

        changed = connection.execute(
            """
            UPDATE investigation.work_items
            SET status = 'pending',
                available_at = clock_timestamp(),
                updated_at = CURRENT_TIMESTAMP
            WHERE work_id = %s
              AND status = 'blocked'
              AND attempt_count = %s
            RETURNING attempt_count
            """,
            (work_id, expected_attempt_count),
        ).fetchone()

        if changed is None:
            raise RuntimeError("Blocked work changed during recovery")

        return {
            "status": "requeued",
            "requeue_id": str(requeue_id),
            "work_id": str(work_id),
            "current_work_status": "pending",
            "attempt_count": changed[0],
            "repeated_request": False,
        }