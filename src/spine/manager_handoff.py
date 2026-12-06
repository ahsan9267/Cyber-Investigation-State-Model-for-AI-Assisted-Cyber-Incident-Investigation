"""Read revision-specific investigation work without executing it."""

from copy import deepcopy
import uuid

from psycopg.pq import TransactionStatus

from spine.association import fingerprint
from spine.manager_gaps import read_gap_context
from spine.manager_reassessment import collect_evidence_inputs
from spine.manager_views import read_evidence_view
from spine.manager_snapshot_storage import read_stored_snapshot
from spine.manager_activity import read_activity


HANDOFF_VERSION = "manager_investigation_handoff/1"


def read_investigation_handoff(connection, task_id):
    """Read one pending task in a consistent, read-only transaction.

    Requires an idle autocommit connection.

    Historical evidence is selected using the membership's recorded
    addition revision, not the current case membership count.

    Current gap/conflict lookups are separate from historical inputs.
    This function neither claims work nor marks it completed.
    """
    task_id = uuid.UUID(str(task_id))

    if (
        not connection.autocommit
        or connection.info.transaction_status != TransactionStatus.IDLE
    ):
        raise RuntimeError("Use an idle autocommit connection")

    with connection.transaction():
        connection.execute(
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
        )

        task = connection.execute(
            """
            SELECT
                p.case_id, p.case_revision, p.target_component,
                p.status, p.details, p.created_at,
                c.status, c.revision
            FROM investigation.pending_investigation_work AS p
            JOIN investigation.cases AS c ON c.case_id = p.case_id
            WHERE p.task_id = %s
            """,
            (task_id,),
        ).fetchone()

        if task is None:
            raise LookupError(f"Investigation task not found: {task_id}")

        (
            case_id, task_revision, target_component,
            task_status, task_details, created_at,
            current_case_status, current_case_revision,
        ) = task

        if task_status != "pending":
            raise ValueError("This reader accepts pending tasks only")

        if task_revision > current_case_revision:
            raise RuntimeError("Task revision exceeds current case revision")

        read_at = connection.execute(
            "SELECT CURRENT_TIMESTAMP"
        ).fetchone()[0].isoformat()

        history_rows = connection.execute(
            """
            SELECT
                history_id, case_revision, work_id,
                event_type, details, created_at
            FROM investigation.case_history
            WHERE case_id = %s AND case_revision <= %s
            ORDER BY case_revision
            """,
            (case_id, task_revision),
        ).fetchall()

        if [row[1] for row in history_rows] != list(
            range(1, task_revision + 1)
        ):
            raise RuntimeError("Case revision history is incomplete")

        history = [
            {
                "history_id": str(row[0]),
                "case_revision": row[1],
                "work_id": str(row[2]) if row[2] is not None else None,
                "event_type": row[3],
                "details": deepcopy(row[4]),
                "created_at": row[5].isoformat(),
            }
            for row in history_rows
        ]

        # A membership's initial routing work identifies the case-history
        # revision at which that record was added.
        member_rows = connection.execute(
            """
            SELECT
                m.record_id, m.input_view_id,
                d.decision_event_id, d.decision_document,
                d.snapshot_document, d.snapshot_view_refs,
                h.case_revision
            FROM investigation.case_memberships AS m
            JOIN investigation.routing_decisions AS d
              ON d.decision_event_id = m.decision_event_id
            JOIN investigation.case_history AS h
              ON h.case_id = m.case_id
             AND h.work_id = d.work_id
            WHERE m.case_id = %s
              AND h.case_revision <= %s
            ORDER BY m.record_id, h.case_revision
            """,
            (case_id, task_revision),
        ).fetchall()

        if not member_rows:
            raise RuntimeError("Task revision has no retained evidence")

        evidence = []
        documents = []
        seen = set()

        for row in member_rows:
            (
                record_id, view_id, decision_id, decision,
                routing_snapshot, routing_view_refs, added_revision,
            ) = row

            routing_snapshot = read_stored_snapshot(
                connection, routing_snapshot, routing_view_refs,
                expected_snapshot_hash=decision["snapshot_sha256"],
            )

            if record_id in seen:
                raise RuntimeError("Ambiguous membership addition history")
            seen.add(record_id)

            view = read_evidence_view(connection, view_id)
            if view["record_id"] != record_id:
                raise RuntimeError("Membership and retained view disagree")

            if decision["alert_sha256"] != fingerprint(view["document"]):
                raise RuntimeError("Routing input fingerprint disagrees")

            unsigned = dict(decision)
            declared_id = unsigned.pop("decision_id")
            if fingerprint(unsigned) != declared_id:
                raise RuntimeError("Routing decision fingerprint disagrees")

            evidence.append({
                "record_id": record_id,
                "added_at_case_revision": added_revision,
                "retained_view": view,
                "routing_decision_event_id": str(decision_id),
                "routing_decision": deepcopy(decision),
                "routing_snapshot": deepcopy(routing_snapshot),
                "routing_snapshot_view_refs": deepcopy(routing_view_refs),
            })
            documents.append(view["document"])

        assessment_rows = connection.execute(
            """
            SELECT
                reassessment_id, assessment_version,
                snapshot_document, snapshot_view_refs,
                assessment_inputs, input_sha256,
                assessment_document, created_at
            FROM investigation.case_reassessments
            WHERE case_id = %s AND case_revision = %s
            ORDER BY created_at, reassessment_id
            """,
            (case_id, task_revision),
        ).fetchall()

        assessments = []

        for row in assessment_rows:
            (
                assessment_id, version, snapshot, view_refs,
                inputs, input_hash, document, assessment_created_at,
            ) = row

            snapshot = read_stored_snapshot(
                connection, snapshot, view_refs,
                expected_snapshot_hash=inputs["snapshot_sha256"],
            )

            expected_hash = fingerprint({
                "case_id": str(case_id),
                "case_revision": task_revision,
                "snapshot_document": snapshot,
                "assessment_inputs": inputs,
            })
            if expected_hash != input_hash:
                raise RuntimeError("Reassessment input fingerprint disagrees")

            if assessment_id != fingerprint({
                "input_sha256": input_hash,
                "assessment_document": document,
            }):
                raise RuntimeError("Reassessment result fingerprint disagrees")

            if view_refs != inputs["snapshot_view_refs"]:
                raise RuntimeError("Reassessment view references disagree")

            assessments.append({
                "reassessment_id": assessment_id,
                "assessment_version": version,
                "snapshot_document": deepcopy(snapshot),
                "snapshot_view_refs": deepcopy(view_refs),
                "assessment_inputs": deepcopy(inputs),
                "input_sha256": input_hash,
                "assessment_document": deepcopy(document),
                "created_at": assessment_created_at.isoformat(),
            })

        relationship_rows = connection.execute(
            """
            SELECT
                r.relationship_id, r.case_id, r.related_case_id,
                r.decision_event_id, r.relationship_kind, r.details
            FROM investigation.case_relationships AS r
            JOIN investigation.routing_decisions AS d
              ON d.decision_event_id = r.decision_event_id
            WHERE (r.case_id = %s OR r.related_case_id = %s)
              AND EXISTS (
                  SELECT 1
                  FROM investigation.case_history AS h
                  WHERE h.case_id = %s
                    AND h.work_id = d.work_id
                    AND h.case_revision <= %s
              )
            ORDER BY r.relationship_id
            """,
            (case_id, case_id, case_id, task_revision),
        ).fetchall()

        relationships = [
            {
                "relationship_id": str(row[0]),
                "case_id": str(row[1]),
                "related_case_id": str(row[2]),
                "decision_event_id": str(row[3]),
                "relationship_kind": row[4],
                "details": deepcopy(row[5]),
            }
            for row in relationship_rows
        ]

        current_evidence = collect_evidence_inputs(connection, documents)
        current_gaps = read_gap_context(connection, documents)

        return {
            "schema_version": HANDOFF_VERSION,
            "current_investigation_activity": {
                key: value for key, value in read_activity(connection, case_id).items()
                if key not in ("events", "next_after_revision")
            },
            "read_at": read_at,
            "task": {
                "task_id": str(task_id),
                "case_id": str(case_id),
                "case_revision": task_revision,
                "target_component": target_component,
                "status": task_status,
                "details": deepcopy(task_details),
                "created_at": created_at.isoformat(),
            },
            "current_case": {
                "status": current_case_status,
                "revision": current_case_revision,
                "has_newer_revision": current_case_revision > task_revision,
            },
            "historical_context": {
                "case_revision": task_revision,
                "evidence": evidence,
                "history": history,
                "relationships_recorded_by_revision": relationships,
                "reassessments": assessments,
                "reassessment_available": bool(assessments),
            },
            "current_supplementary_context": {
                "basis": "read_time_database_snapshot",
                "record_scope": "members_present_at_task_revision",
                "payload_conflicts": current_evidence["payload_conflicts"],
                "possible_gap_context": current_gaps,
                "persisted_as_historical_task_input": False,
            },
            "execution": {
                "task_claimed": False,
                "task_acknowledged": False,
                "investigation_executed": False,
            },
            "limitations": [
                "Missing historical reassessment is not a successful assessment.",
                "Current supplementary context may postdate task creation.",
                "A future executing component must retain its exact consumed inputs.",
                "Case grouping and relationships are not confirmed findings.",
                "This reader relies on the current append-only membership model.",
            ],
        }
