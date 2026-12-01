"""Explicit case closure with revision checks and an immutable audit receipt."""

import uuid

from psycopg.types.json import Json

from spine.manager_snapshot import advance_routing_revision


def _text(value, name, maximum):
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or len(value) > maximum
        or "\x00" in value
    ):
        raise ValueError(
            f"{name} must be trimmed, nonempty text "
            f"of at most {maximum} characters without null characters"
        )
    return value


def _read_request(connection, request_id):
    row = connection.execute(
        """
        SELECT
            q.case_id,
            q.expected_case_revision,
            q.closed_case_revision,
            q.caller_label,
            q.reason,
            q.closed_at,
            q.history_id,
            q.actor_identity_basis,
            c.status,
            c.revision,
            h.case_id,
            h.case_revision,
            h.work_id,
            h.event_type,
            h.closure_request_id
        FROM investigation.case_closure_requests AS q
        JOIN investigation.cases AS c ON c.case_id = q.case_id
        JOIN investigation.case_history AS h ON h.history_id = q.history_id
        WHERE q.request_id = %s
        """,
        (request_id,),
    ).fetchone()

    if row is None:
        return None

    if (
        row[7] != "self_reported"
        or row[10] != row[0]
        or row[11] != row[2]
        or row[12] is not None
        or row[13] != "case_closed"
        or row[14] != request_id
        or row[2] != row[1] + 1
        or row[9] < row[2]
    ):
        raise RuntimeError("Closure receipt and case history disagree")

    return row


def _receipt(request_id, row, *, repeated):
    return {
        "request_id": str(request_id),
        "case_id": str(row[0]),
        "closed_case_revision": row[2],
        "closed_at": row[5].isoformat(),
        "history_id": str(row[6]),
        "caller_label": row[3],
        "actor_identity_basis": row[7],
        "reason": row[4],
        "current_case_status": row[8],
        "current_case_revision": row[9],
        "repeated_request": repeated,
    }


def _append_closure(
    connection,
    *,
    request_id,
    case_id,
    previous_revision,
    closed_revision,
    closed_at,
    caller_label,
    reason,
):
    history_id = uuid.uuid4()

    connection.execute(
        """
        INSERT INTO investigation.case_history (
            history_id, case_id, case_revision,
            work_id, event_type, details, closure_request_id
        )
        VALUES (%s, %s, %s, NULL, 'case_closed', %s, %s)
        """,
        (
            history_id,
            case_id,
            closed_revision,
            Json({
                "closure_request_id": str(request_id),
                "previous_case_revision": previous_revision,
                "caller_label": caller_label,
                "actor_identity_basis": "self_reported",
                "reason": reason,
                "closed_at": closed_at.isoformat(),
                "incident_resolution_established": False,
                "investigation_executed": False,
                "memberships_changed": False,
                "pending_tasks_changed": False,
            }),
            request_id,
        ),
    )

    connection.execute(
        """
        INSERT INTO investigation.case_closure_requests (
            request_id, case_id,
            expected_case_revision, closed_case_revision,
            caller_label, reason, history_id, closed_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            request_id,
            case_id,
            previous_revision,
            closed_revision,
            caller_label,
            reason,
            history_id,
            closed_at,
        ),
    )

def reactivate_case_revision(
    connection, *, case_id, expected_case_revision
):
    """Internal routing operation after a validated association decision.

    The caller must hold the routing coordination lock and own the
    transaction. History, membership and reassessment are written by
    that caller before committing.
    """
    from spine.manager_views import require_transaction

    require_transaction(connection)
    case_id = uuid.UUID(str(case_id))

    if (
        type(expected_case_revision) is not int
        or expected_case_revision < 1
    ):
        raise ValueError("Expected a positive integer case revision")

    previous = connection.execute(
        """
        SELECT c.closed_at, q.request_id
        FROM investigation.cases AS c
        JOIN investigation.case_closure_requests AS q
          ON q.case_id = c.case_id
         AND q.closed_at = c.closed_at
         AND q.closed_case_revision <= c.revision
        WHERE c.case_id = %s
          AND c.status = 'closed'
          AND c.revision = %s
        ORDER BY q.closed_case_revision DESC
        LIMIT 1
        FOR UPDATE OF c
        """,
        (case_id, expected_case_revision),
    ).fetchone()

    if previous is None:
        raise RuntimeError(
            "Closed case changed or its closure receipt is missing"
        )

    updated = connection.execute(
        """
        UPDATE investigation.cases
        SET status = 'active',
            closed_at = NULL,
            revision = revision + 1,
            updated_at = CURRENT_TIMESTAMP
        WHERE case_id = %s
          AND status = 'closed'
          AND revision = %s
        RETURNING revision
        """,
        (case_id, expected_case_revision),
    ).fetchone()

    if updated is None:
        raise RuntimeError("Case changed during reactivation")

    return updated[0], {
        "previous_case_revision": expected_case_revision,
        "previous_closed_at": previous[0].isoformat(),
        "closure_request_id": str(previous[1]),
        "basis": "new_alert_with_supported_association",
        "incident_confirmation_established": False,
    }

def close_case(
    connection,
    *,
    request_id,
    case_id,
    expected_case_revision,
    caller_label,
    reason,
):
    """Close an active case atomically; support an outer rollback transaction.

    Repeating the identical request returns its retained receipt.
    Reusing its ID with different inputs is rejected.

    Existing evidence, assessments and pending tasks remain retained.
    No evidence assessment or Step 5 execution is claimed by closure.
    """
    if not connection.autocommit:
        raise RuntimeError("Use an autocommit manager connection")

    request_id = uuid.UUID(str(request_id))
    case_id = uuid.UUID(str(case_id))

    if (
        type(expected_case_revision) is not int
        or expected_case_revision < 1
    ):
        raise ValueError("Expected a positive integer case revision")

    caller_label = _text(caller_label, "caller_label", 200)
    reason = _text(reason, "reason", 4000)

    with connection.transaction():
        # Same lock order as routing: global coordination before case state.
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

        retained = _read_request(connection, request_id)

        if retained is not None:
            if retained[:5] != (
                case_id,
                expected_case_revision,
                expected_case_revision + 1,
                caller_label,
                reason,
            ):
                raise ValueError(
                    "Closure request ID cannot be reused with different inputs"
                )
            return _receipt(request_id, retained, repeated=True)

        case = connection.execute(
            """
            SELECT status, revision
            FROM investigation.cases
            WHERE case_id = %s
            FOR UPDATE
            """,
            (case_id,),
        ).fetchone()

        if case is None:
            raise LookupError(f"Case not found: {case_id}")
        if case[0] != "active":
            raise ValueError("Only an active case can be closed")
        if case[1] != expected_case_revision:
            raise ValueError("Case revision changed; refresh before closing")

        history = connection.execute(
            """
            SELECT COUNT(*), MIN(case_revision), MAX(case_revision)
            FROM investigation.case_history
            WHERE case_id = %s
            """,
            (case_id,),
        ).fetchone()

        if history != (
            expected_case_revision,
            1,
            expected_case_revision,
        ):
            raise RuntimeError("Case revision history is incomplete")

        updated = connection.execute(
            """
            UPDATE investigation.cases
            SET status = 'closed',
                revision = revision + 1,
                closed_at = clock_timestamp(),
                updated_at = CURRENT_TIMESTAMP
            WHERE case_id = %s
              AND status = 'active'
              AND revision = %s
            RETURNING revision, closed_at
            """,
            (case_id, expected_case_revision),
        ).fetchone()

        if updated is None:
            raise RuntimeError("Case changed during closure")

        _append_closure(
            connection,
            request_id=request_id,
            case_id=case_id,
            previous_revision=expected_case_revision,
            closed_revision=updated[0],
            closed_at=updated[1],
            caller_label=caller_label,
            reason=reason,
        )

        advance_routing_revision(
            connection,
            expected_revision=coordination[0],
        )

        retained = _read_request(connection, request_id)
        if retained is None:
            raise RuntimeError("Closure receipt was not retained")

        return _receipt(request_id, retained, repeated=False)