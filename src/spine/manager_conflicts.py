"""Record preserved payload conflicts without replacing original evidence."""

import uuid

from psycopg.types.json import Json

from spine.association import fingerprint
from spine.manager_reassessment import reassess_cases_for_work
from spine.manager_routing import (
    append_case_history,
    increment_case_revision,
)
from spine.manager_snapshot import (
    advance_routing_revision,
    assert_snapshot_current,
    build_locked_snapshot,
)
from spine.manager_views import read_evidence_view
from spine.storage import validate_record


def completed_conflict_result(connection, work_id, *, repeated):
    row = connection.execute(
        """
        SELECT conflict_event_id, case_id, case_revision
        FROM investigation.conflict_events
        WHERE work_id = %s
        """,
        (work_id,),
    ).fetchone()

    if row is None:
        raise RuntimeError("Completed conflict work has no receipt")

    event_id, case_id, case_revision = row

    return {
        "status": "completed",
        "work_id": str(work_id),
        "conflict_event_id": str(event_id),
        "case_id": str(case_id) if case_id is not None else None,
        "case_revision": case_revision,
        "outcome": "conflict_recorded",
        "repeated_work": repeated,
    }


def process_conflict_work(connection, work_id):
    """Record one conflict and acknowledge its work atomically.

    Supports an outer transaction for rollback-based checks.
    Original routing must finish first; otherwise work remains pending.

    No original evidence, membership or routing decision is replaced.
    Case-consistency reassessment occurs before acknowledgement.
    """
    work_id = uuid.UUID(str(work_id))

    with connection.transaction():
        # Match the record processor's lock order:
        # routing coordination first, then the individual work item.
        bundle = build_locked_snapshot(connection, include_closed=True)
        snapshot = bundle["snapshot"]

        work = connection.execute(
            """
            SELECT
                work_kind,
                record_id,
                payload_sha256,
                status,
                available_at <= clock_timestamp(),
                outcome
            FROM investigation.work_items
            WHERE work_id = %s
            FOR UPDATE
            """,
            (work_id,),
        ).fetchone()

        if work is None:
            raise LookupError(f"Work item not found: {work_id}")

        kind, record_id, incoming_hash, status, available, outcome = work

        if kind != "conflict":
            raise ValueError("This processor accepts conflict work only")

        if status == "completed":
            if outcome != "conflict_recorded":
                raise RuntimeError("Unexpected completed conflict outcome")

            return completed_conflict_result(
                connection,
                work_id,
                repeated=True,
            )

        if status != "pending" or not available:
            return {
                "status": "not_ready",
                "work_id": str(work_id),
            }

        original_row = connection.execute(
            """
            SELECT
                record_id,
                collector,
                source_scope,
                source_record_id,
                raw_sha256,
                document
            FROM ingestion.records
            WHERE record_id = %s
            """,
            (record_id,),
        ).fetchone()

        if original_row is None:
            raise LookupError("Original evidence record is missing")

        (
            stored_id,
            collector,
            scope,
            source_id,
            original_hash,
            original,
        ) = original_row

        original_identity = (
            stored_id,
            collector,
            scope,
            source_id,
            original_hash,
        )

        if validate_record(original)[:5] != original_identity:
            raise RuntimeError("Original evidence columns disagree")

        conflict_row = connection.execute(
            """
            SELECT incoming_document, detected_at
            FROM ingestion.record_conflicts
            WHERE record_id = %s
              AND incoming_raw_sha256 = %s
            """,
            (record_id, incoming_hash),
        ).fetchone()

        if conflict_row is None:
            raise LookupError("Preserved conflicting payload is missing")

        incoming_document, detected_at = conflict_row

        expected_conflict_identity = (
            stored_id,
            collector,
            scope,
            source_id,
            incoming_hash,
        )

        if (
            validate_record(incoming_document)[:5]
            != expected_conflict_identity
        ):
            raise RuntimeError("Conflict evidence columns disagree")

        original_work = connection.execute(
            """
            SELECT work_id, status
            FROM investigation.work_items
            WHERE work_kind = 'record'
              AND record_id = %s
              AND payload_sha256 = %s
            """,
            (record_id, original_hash),
        ).fetchone()

        if original_work is None or original_work[1] != "completed":
            return {
                "status": "waiting_for_original",
                "work_id": str(work_id),
                "record_id": record_id,
            }

        decision_row = connection.execute(
            """
            SELECT
                decision_event_id,
                record_id,
                input_view_id,
                assigned_case_id,
                route
            FROM investigation.routing_decisions
            WHERE work_id = %s
            """,
            (original_work[0],),
        ).fetchone()

        if decision_row is None:
            raise RuntimeError("Completed original work has no decision")

        (
            decision_event_id,
            decision_record_id,
            input_view_id,
            case_id,
            original_route,
        ) = decision_row

        if decision_record_id != record_id:
            raise RuntimeError("Original decision refers to another record")

        retained_view = read_evidence_view(connection, input_view_id)

        if (
            retained_view["record_id"] != record_id
            or retained_view["raw_sha256"] != original_hash
        ):
            raise RuntimeError("Original decision evidence disagrees")

        owner = connection.execute(
            """
            SELECT
                m.case_id,
                m.input_view_id,
                c.status,
                c.revision
            FROM investigation.case_memberships AS m
            JOIN investigation.cases AS c
              ON c.case_id = m.case_id
            WHERE m.record_id = %s
            """,
            (record_id,),
        ).fetchone()

        previous_case_revision = None

        if case_id is None:
            if original_route != "EXCLUDED" or owner is not None:
                raise RuntimeError("Excluded record ownership disagrees")
        else:
            if original_route not in ("NEW_CASE", "EXISTING_CASE"):
                raise RuntimeError("Assigned record has an invalid route")

            if (
                owner is None
                or owner[0] != case_id
                or owner[1] != input_view_id
            ):
                raise RuntimeError(
                    "Original decision and membership disagree"
                )

            if owner[2] not in ("active", "closed"):
                raise RuntimeError("Conflict owner has an unsupported status")

            previous_case_revision = owner[3]

            snapshot_revisions = {
                case["case_id"]: case["revision"]
                for case in snapshot["cases"]
            }

            if (
                snapshot_revisions.get(str(case_id))
                != previous_case_revision
            ):
                raise RuntimeError(
                    "Conflict owner disagrees with snapshot"
                )

        assert_snapshot_current(connection, bundle)

        event_id = uuid.uuid4()
        case_revision = None

        details = {
            "schema_version": "manager_payload_conflict/1",
            "conflict_event_id": str(event_id),
            "record_id": record_id,
            "original_raw_sha256": original_hash,
            "incoming_raw_sha256": incoming_hash,
            "original_document_sha256": fingerprint(original),
            "incoming_document_sha256": fingerprint(incoming_document),
            "conflict_detected_at": detected_at.isoformat(),
            "original_decision_event_id": str(decision_event_id),
            "original_input_view_id": input_view_id,
            "original_route": original_route,
            "conflict_evidence_reference": {
                "table": "ingestion.record_conflicts",
                "record_id": record_id,
                "incoming_raw_sha256": incoming_hash,
            },
            "handling": (
                "assigned_case_flagged"
                if case_id is not None
                else "excluded_record_conflict_retained"
            ),
            "conflict_resolved": False,
            "association_reassessed": False,
            "memberships_changed": False,
            "original_evidence_replaced": False,
            "incoming_annotations_generated": False,
            "source_parser_rerun": False,
            "confirmed_incident": False,
            "uncertainties": [
                "Different payloads were received for one record identity.",
                "Neither payload is established as the authoritative version.",
                "Existing routing used the retained original evidence view.",
            ],
            "case_status_at_receipt": (
                owner[2] if case_id is not None else None
            ),
            "case_reactivated": False,
        }

        if case_id is not None:
            case_revision = increment_case_revision(
                connection,
                case_id,
                previous_case_revision,
                expected_status=owner[2],
            )

            append_case_history(
                connection,
                case_id=case_id,
                revision=case_revision,
                work_id=work_id,
                event_type="payload_conflict_observed",
                details=details,
            )

        connection.execute(
            """
            INSERT INTO investigation.conflict_events (
                conflict_event_id,
                work_id,
                record_id,
                incoming_raw_sha256,
                original_decision_event_id,
                case_id,
                case_revision,
                snapshot_revision,
                details
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                event_id,
                work_id,
                record_id,
                incoming_hash,
                decision_event_id,
                case_id,
                case_revision,
                snapshot["revision"],
                Json(details),
            ),
        )

        if case_id is not None:
            advance_routing_revision(
                connection,
                expected_revision=snapshot["revision"],
            )

        # Record case consistency within this same transaction.
        # This does not recompute the original Step 3 routing decision.
        # Excluded records have no changed case and produce no assessment.
        reassess_cases_for_work(connection, work_id)

        acknowledged = connection.execute(
            """
            UPDATE investigation.work_items
            SET status = 'completed',
                outcome = 'conflict_recorded',
                completed_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP,
                attempt_count = attempt_count + 1,
                last_error = NULL
            WHERE work_id = %s
              AND status = 'pending'
            RETURNING work_id
            """,
            (work_id,),
        ).fetchone()

        if acknowledged is None:
            raise RuntimeError("Conflict work acknowledgment failed")

        return completed_conflict_result(
            connection,
            work_id,
            repeated=False,
        )