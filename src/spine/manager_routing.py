"""Transactional application of Step 3 record-routing recommendations."""

import uuid

from psycopg.types.json import Json
from spine.manager_reassessment import reassess_cases_for_work
from spine.manager_lifecycle import reactivate_case_revision
from spine.manager_activity import record_routed_activity

from spine.association import associate_alert, fingerprint
from spine.manager_snapshot_storage import pack_snapshot
from spine.manager_snapshot import (
    advance_routing_revision,
    assert_snapshot_current,
    build_locked_snapshot,
)
from spine.manager_views import (
    capture_evidence_view,
    load_annotation_context,
)


def append_case_history(
    connection, *, case_id, revision, work_id, event_type, details
):
    """Append history and pending Step 5 work within the caller transaction."""
    connection.execute(
        """
        INSERT INTO investigation.case_history (
            history_id, case_id, case_revision,
            work_id, event_type, details
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (
            uuid.uuid4(), case_id, revision,
            work_id, event_type, Json(details),
        ),
    )

    connection.execute(
        """
        INSERT INTO investigation.pending_investigation_work (
            task_id, case_id, case_revision,
            target_component, details
        )
        VALUES (%s, %s, %s, 'cyber_investigation_state', %s)
        """,
        (
            uuid.uuid4(),
            case_id,
            revision,
            Json({
                "reason": event_type,
                "originating_work_id": str(work_id),
                "investigation_executed": False,
            }),
        ),
    )


def increment_case_revision(
    connection, case_id, expected_revision, *, expected_status="active"
):
    """Advance a revision while preserving the expected lifecycle status."""
    if expected_status not in ("active", "closed"):
        raise ValueError("Unsupported case status")

    row = connection.execute(
        """
        UPDATE investigation.cases
        SET revision = revision + 1,
            updated_at = CURRENT_TIMESTAMP
        WHERE case_id = %s
          AND revision = %s
          AND status = %s
        RETURNING revision
        """,
        (case_id, expected_revision, expected_status),
    ).fetchone()

    if row is None:
        raise RuntimeError("Case changed; routing must be recomputed")

    return row[0]


def completed_result(connection, work_id, *, repeated):
    row = connection.execute(
        """
        SELECT assigned_case_id, decision_document
        FROM investigation.routing_decisions
        WHERE work_id = %s
        """,
        (work_id,),
    ).fetchone()

    if row is None:
        raise RuntimeError("Completed record work has no routing decision")

    case_id, decision = row
    return {
        "status": "completed",
        "work_id": str(work_id),
        "case_id": str(case_id) if case_id is not None else None,
        "delivery": decision["delivery"],
        "repeated_work": repeated,
    }


def process_record_work(connection, work_id, *, context=None):
    """Route one original-record work item atomically.

    Supports an outer transaction for rollback-based integration checks.
    Otherwise, returning successfully commits this function's transaction.

    All case changes use the shared routing lock. This function does not
    process work_kind='conflict' and does not execute investigation tasks.
    """
    work_id = uuid.UUID(str(work_id))

    with connection.transaction():
        bundle = build_locked_snapshot(connection, include_closed=True)
        snapshot = bundle["snapshot"]

        work = connection.execute(
            """
            SELECT
                work_kind, record_id, payload_sha256, status,
                available_at <= clock_timestamp()
            FROM investigation.work_items
            WHERE work_id = %s
            FOR UPDATE
            """,
            (work_id,),
        ).fetchone()

        if work is None:
            raise LookupError(f"Work item not found: {work_id}")

        kind, record_id, raw_hash, status, available = work

        if kind != "record":
            raise ValueError("This processor accepts record work only")

        if status == "completed":
            return completed_result(connection, work_id, repeated=True)

        if status != "pending" or not available:
            return {
                "status": "not_ready",
                "work_id": str(work_id),
            }

        if context is None:
            context = load_annotation_context()

        view = capture_evidence_view(
            connection,
            record_id,
            expected_raw_sha256=raw_hash,
            context=context,
        )

        owner = connection.execute(
            """
            SELECT m.case_id, c.status
            FROM investigation.case_memberships AS m
            JOIN investigation.cases AS c ON c.case_id = m.case_id
            WHERE m.record_id = %s
            """,
            (record_id,),
        ).fetchone()

        if owner is not None and owner[1] not in ("active", "closed"):
            raise RuntimeError("Record owner has an unsupported case status")

        decision = associate_alert(view["document"], snapshot)

        # Verify the decision's declared inputs before persisting it.
        if (
            decision["alert_sha256"] != fingerprint(view["document"])
            or decision["snapshot_revision"] != snapshot["revision"]
            or decision["snapshot_sha256"] != fingerprint({
                "revision": snapshot["revision"],
                "cases": snapshot["cases"],
            })
        ):
            raise RuntimeError("Decision input fingerprints disagree")

        unsigned_decision = dict(decision)
        decision_hash = unsigned_decision.pop("decision_id")
        if fingerprint(unsigned_decision) != decision_hash:
            raise RuntimeError("Decision fingerprint is invalid")

        assert_snapshot_current(connection, bundle)

        case_revisions = {
            case["case_id"]: case["revision"]
            for case in snapshot["cases"]
        }
        case_statuses = {
            case["case_id"]: case["status"]
            for case in snapshot["cases"]
        }

        route = decision["decision"]
        delivery = decision["delivery"]
        case_id = None
        case_revision = None
        case_changed = False
        reactivation = None

        if route is None:
            if delivery != "excluded":
                raise RuntimeError("Unexpected null routing decision")
            stored_route = "EXCLUDED"

        elif route == "NEW_CASE":
            if owner is not None:
                raise RuntimeError("Assigned record cannot create a new case")

            case_id = uuid.uuid4()
            case_revision = 1
            stored_route = route
            case_changed = True

            connection.execute(
                """
                INSERT INTO investigation.cases (case_id)
                VALUES (%s)
                """,
                (case_id,),
            )

        elif route == "EXISTING_CASE":
            case_id = uuid.UUID(decision["case_id"])
            stored_route = route
            # Coordinate before taking a case row lock, matching Step 5's
            # per-case evidence/state serialization order.
            connection.execute('SELECT investigation.lock_cyber_investigation_case(%s)', (case_id,))

            if str(case_id) not in case_revisions:
                raise RuntimeError("Recommended case is absent from snapshot")

            if delivery == "replay":
                if owner is None or owner[0] != case_id:
                    raise RuntimeError("Replay owner disagrees with decision")
            else:
                if owner is not None:
                    raise RuntimeError("Record already has a membership")

                previous_status = case_statuses[str(case_id)]
                lifecycle = decision["case_lifecycle"]
                should_reactivate = (
                    previous_status == "closed" and delivery == "new"
                )
                if (
                    lifecycle["selected_case_previous_status"]
                    != previous_status
                    or lifecycle["reactivation_required"] != should_reactivate
                ):
                    raise RuntimeError(
                        "Association lifecycle declaration disagrees"
                    )
                if should_reactivate:
                    case_revision, reactivation = reactivate_case_revision(
                        connection,
                        case_id=case_id,
                        expected_case_revision=case_revisions[str(case_id)],
                    )
                else:
                    case_revision = increment_case_revision(
                        connection,
                        case_id,
                        case_revisions[str(case_id)],
                        expected_status=previous_status,
                    )
                case_changed = True
        else:
            raise RuntimeError(f"Unsupported routing decision: {route}")

        decision_event_id = uuid.uuid4()

        connection.execute(
            """
            INSERT INTO investigation.routing_decisions (
                decision_event_id, work_id, record_id, input_view_id,
                policy_version, snapshot_revision, snapshot_sha256,
                snapshot_document, snapshot_view_refs,
                decision_sha256, decision_document,
                route, assigned_case_id
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s
            )
            """,
            (
                decision_event_id, work_id, record_id, view["view_id"],
                decision["policy"]["version"],
                decision["snapshot_revision"],
                decision["snapshot_sha256"],
                Json(pack_snapshot(snapshot, bundle["view_refs"])), Json(bundle["view_refs"]),
                decision_hash, Json(decision), stored_route, case_id,
            ),
        )

        if case_changed:
            record_routed_activity(
                connection, case_id=case_id, case_revision=case_revision,
                decision_event_id=decision_event_id,
            )
            occurrence = decision["occurrence"]

            connection.execute(
                """
                INSERT INTO investigation.case_memberships (
                    record_id, case_id, input_view_id, decision_event_id,
                    occurrence_id, occurrence_profile,
                    representation_matching_supported, count_unit
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record_id, case_id, view["view_id"], decision_event_id,
                    occurrence["id"], occurrence["profile"],
                    occurrence["representation_matching_supported"],
                    occurrence["count_unit"],
                ),
            )

            conflict_hashes = [
                row[0]
                for row in connection.execute(
                    """
                    SELECT incoming_raw_sha256
                    FROM ingestion.record_conflicts
                    WHERE record_id = %s
                    ORDER BY incoming_raw_sha256
                    """,
                    (record_id,),
                ).fetchall()
            ]

            append_case_history(
                connection,
                case_id=case_id,
                revision=case_revision,
                work_id=work_id,
                event_type=(
                    "case_created" if route == "NEW_CASE"
                    else "case_reactivated" if reactivation is not None
                    else "representation_attached_to_closed_case"
                    if case_statuses[str(case_id)] == "closed"
                    else "alert_attached"
                ),
                details={
                    "record_id": record_id,
                    "view_id": view["view_id"],
                    "decision_event_id": str(decision_event_id),
                    "delivery": delivery,
                    "occurrence": occurrence,
                    "uncertainties": decision["uncertainties"],
                    "conflicting_case_ids": decision.get(
                        "conflicting_case_ids", []
                    ),
                    "session_totals_withheld": bool(
                        decision.get("conflicting_case_ids")
                        or decision.get("occurrence_conflicted")
                    ),
                    "known_payload_conflict_hashes": conflict_hashes,
                    "confirmed_incident": False,
                    "case_reactivated": reactivation is not None,
                    "reactivation": reactivation,
                },
            )

            relationship_groups = (
                ("possible_context", decision["possible_case_ids"]),
                ("ambiguous_candidate", decision["candidate_case_ids"]),
                (
                    "session_conflict",
                    decision.get("conflicting_case_ids", []),
                ),
            )

            for relationship_kind, related_ids in relationship_groups:
                for related_id in sorted(set(related_ids)):
                    if related_id == str(case_id):
                        continue

                    connection.execute(
                        """
                        INSERT INTO investigation.case_relationships (
                            relationship_id, case_id, related_case_id,
                            decision_event_id, relationship_kind, details
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            uuid.uuid4(), case_id, uuid.UUID(related_id),
                            decision_event_id, relationship_kind,
                            Json({
                                "record_id": record_id,
                                "basis": "association_recommendation",
                                "confirmed_incident_relationship": False,
                            }),
                        ),
                    )

            # A new contradictory session report also affects earlier cases.
            # Record the uncertainty without deleting or moving their evidence.
            for affected_id in sorted(set(
                decision.get("conflicting_case_ids", [])
            )):
                if affected_id == str(case_id):
                    continue

                affected_revision = increment_case_revision(
                    connection,
                    uuid.UUID(affected_id),
                    case_revisions[affected_id],
                    expected_status=case_statuses[affected_id],
                )

                append_case_history(
                    connection,
                    case_id=uuid.UUID(affected_id),
                    revision=affected_revision,
                    work_id=work_id,
                    event_type="session_conflict_observed",
                    details={
                        "incoming_record_id": record_id,
                        "related_case_id": str(case_id),
                        "decision_event_id": str(decision_event_id),
                        "session_totals_withheld": True,
                        "conflict_resolved": False,
                        "memberships_changed": False,
                    },
                )

            advance_routing_revision(
                connection,
                expected_revision=snapshot["revision"],
            )
            reassess_cases_for_work(connection, work_id)

        outcome = (
            "excluded" if route is None
            else "replay" if delivery == "replay"
            else "routed"
        )
        acknowledged = connection.execute(
            """
            UPDATE investigation.work_items
            SET status = 'completed',
                outcome = %s,
                completed_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP,
                attempt_count = attempt_count + 1,
                last_error = NULL
            WHERE work_id = %s
              AND status = 'pending'
            RETURNING work_id
            """,
            (outcome, work_id),
        ).fetchone()

        if acknowledged is None:
            raise RuntimeError("Work acknowledgment failed")

        return completed_result(connection, work_id, repeated=False)
