"""Retain case-consistency assessments without changing case membership."""

from copy import deepcopy
from itertools import combinations
import uuid

from psycopg.types.json import Json

from spine.association import (
    POLICY,
    fingerprint,
    has_assignment_support,
    relations,
    session_conflict,
    timestamp,
)

from spine.manager_snapshot import (
    assert_snapshot_current,
    build_locked_snapshot,
)
from spine.manager_views import require_transaction
from spine.manager_snapshot_storage import pack_snapshot
from spine.occurrences import describe_occurrence
from spine.association_profiles import constrain_episode_rules
from spine.storage import validate_record


ASSESSMENT_VERSION = "manager_case_consistency/3"


def collect_evidence_inputs(connection, alerts):
    """Retain original documents and all currently visible payload conflicts."""
    originals = []
    conflicts = []

    for alert in sorted(alerts, key=lambda item: item["record_id"]):
        record_id = alert["record_id"]

        row = connection.execute(
            """
            SELECT
                record_id, collector, source_scope, source_record_id,
                raw_sha256, document
            FROM ingestion.records
            WHERE record_id = %s
            """,
            (record_id,),
        ).fetchone()

        if row is None:
            raise LookupError(f"Original evidence missing: {record_id}")

        stored_id, collector, scope, source_id, raw_hash, original = row
        identity = (stored_id, collector, scope, source_id, raw_hash)

        if validate_record(original)[:5] != identity:
            raise RuntimeError("Original evidence columns disagree")

        if (
            validate_record(alert)[:5] != identity
            or alert["raw"] != original["raw"]
        ):
            raise RuntimeError("Retained view disagrees with original evidence")

        originals.append({
            "record_id": record_id,
            "raw_sha256": raw_hash,
            "document": deepcopy(original),
        })

        conflict_rows = connection.execute(
            """
            SELECT incoming_raw_sha256, incoming_document, detected_at
            FROM ingestion.record_conflicts
            WHERE record_id = %s
            ORDER BY incoming_raw_sha256
            """,
            (record_id,),
        ).fetchall()

        for incoming_hash, document, detected_at in conflict_rows:
            expected = (
                stored_id, collector, scope, source_id, incoming_hash
            )
            if validate_record(document)[:5] != expected:
                raise RuntimeError("Preserved conflict columns disagree")

            conflicts.append({
                "record_id": record_id,
                "incoming_raw_sha256": incoming_hash,
                "detected_at": detected_at.isoformat(),
                "document": deepcopy(document),
            })

    return {
        "stored_originals": originals,
        "payload_conflicts": conflicts,
    }


def evaluate_case(case, snapshot, evidence_inputs):
    """Describe checked relationships and uncertainties; do not reroute."""
    alerts = sorted(case["alerts"], key=lambda item: item["record_id"])
    times = [timestamp(alert) for alert in alerts]
    complete_times = all(value is not None for value in times)
    case_span = max(times) - min(times) if complete_times else None

    pair_checks = []

    for left, right in combinations(alerts, 2):
        left_time = timestamp(left)
        right_time = timestamp(right)
        gap = (
            abs(left_time - right_time)
            if left_time is not None and right_time is not None
            else None
        )

        # Reassessment describes retained members, while association evaluates
        # one incoming record. Exclude that record from its existing context
        # so native event IDs and terminal successes are counted exactly once.
        # Apply whole-episode limits, SID/success boundaries and competing
        # service names before claiming that a pair has assignment support.
        rules = constrain_episode_rules(
            relations(left, right),
            left,
            [alert for alert in alerts if alert["record_id"] != left["record_id"]],
        )
        conflict = session_conflict(left, right)
        time_eligible = (
            complete_times
            and gap is not None
            and gap <= POLICY["gap_seconds"]
            and case_span <= POLICY["maximum_case_span_seconds"]
        )

        pair_checks.append({
            "left_record_id": left["record_id"],
            "right_record_id": right["record_id"],
            "relationship_rules": rules,
            "gap_seconds": gap,
            "time_eligible": time_eligible,
            "session_conflict": conflict,
            "pair_has_assignment_support": (
                not conflict
                and time_eligible
                and has_assignment_support(rules)
            ),
        })

    # Check the target case against other active cases for contradictory
    # terminal-session reports. This does not merge or reassign cases.
    external_session_conflicts = []

    for other_case in sorted(
        snapshot["cases"], key=lambda item: item["case_id"]
    ):
        if other_case["case_id"] == case["case_id"]:
            continue

        for left in alerts:
            for right in sorted(
                other_case["alerts"], key=lambda item: item["record_id"]
            ):
                if session_conflict(left, right):
                    external_session_conflicts.append({
                        "record_id": left["record_id"],
                        "other_case_id": other_case["case_id"],
                        "other_record_id": right["record_id"],
                    })

    occurrence_rows = [
        {
            "record_id": alert["record_id"],
            "description": describe_occurrence(alert),
        }
        for alert in alerts
    ]

    supported_groups = {
        row["description"]["id"]
        for row in occurrence_rows
        if row["description"]["representation_matching_supported"]
    }
    unsupported_representations = sum(
        not row["description"]["representation_matching_supported"]
        for row in occurrence_rows
    )

    internal_conflict = any(
        pair["session_conflict"] for pair in pair_checks
    )
    payload_conflict = bool(evidence_inputs["payload_conflicts"])
    unresolved_conflict = bool(
        internal_conflict
        or external_session_conflicts
        or payload_conflict
    )

    uncertainties = [
        "Operational grouping does not establish confirmed incident membership.",
        "Telemetry completeness and possible-gap history are not assessed here.",
        "Conflicting payloads are retained; no authoritative version is selected.",
        "Pairwise checks do not prove that the case as a whole is correctly grouped.",
        "Absence of a supported pair does not by itself invalidate a membership.",
        "Underlying activity counts cannot be inferred from representation counts.",
    ]

    if not complete_times:
        uncertainties.append(
            "At least one retained alert lacks a usable event timestamp."
        )
    if case_span is not None and case_span > POLICY["maximum_case_span_seconds"]:
        uncertainties.append(
            "The retained case span exceeds the current association time limit."
        )
    if len(alerts) == 1:
        uncertainties.append(
            "A single-member case has no internal pair to compare."
        )
    if unsupported_representations:
        uncertainties.append(
            "Some representations lack supported cross-record occurrence identity."
        )
    if unresolved_conflict:
        uncertainties.append(
            "Detected conflicts remain unresolved; withhold activity/session totals."
        )

    return {
        "schema_version": ASSESSMENT_VERSION,
        "assessment_kind": "case_consistency",
        "case_id": case["case_id"],
        "case_revision": case["revision"],
        "case_status": case["status"],
        "status": (
            "unresolved_conflicts"
            if unresolved_conflict
            else "no_conflicts_detected_by_checked_rules"
        ),
        "case_span_seconds": case_span,
        "all_event_times_available": complete_times,
        "pair_checks": pair_checks,
        "external_session_conflicts": external_session_conflicts,
        "payload_conflict_references": [
            {
                "record_id": item["record_id"],
                "incoming_raw_sha256": item["incoming_raw_sha256"],
            }
            for item in evidence_inputs["payload_conflicts"]
        ],
        "occurrence_descriptions": occurrence_rows,
        "counts": {
            "evidence_representations": len(alerts),
            "supported_occurrence_identity_groups": len(supported_groups),
            "unsupported_occurrence_representations": unsupported_representations,
            "confirmed_underlying_activities": None,
            "session_totals": None,
            "totals_withheld_due_to_conflicts": unresolved_conflict,
        },
        "memberships_changed": False,
        "routing_recomputed": False,
        "conflicts_resolved": False,
        "confirmed_incident": False,
        "annotation_basis": "retained_membership_views",
        "episode_constraints_applied": True,
        "association_policy_version": POLICY["version"],
        "source_parsers_rerun": False,
        "uncertainties": uncertainties,
    }


def reassess_cases_for_work(connection, work_id):
    """Assess cases changed by this work inside its existing transaction.

    Does not commit, advance case revisions, alter memberships, or
    acknowledge work. The caller owns the atomic transaction boundary.
    """
    require_transaction(connection)
    work_id = uuid.UUID(str(work_id))

    history_rows = connection.execute(
        """
        SELECT case_id, case_revision
        FROM investigation.case_history
        WHERE work_id = %s
        ORDER BY case_id, case_revision
        """,
        (work_id,),
    ).fetchall()

    if not history_rows:
        return []
    
    bundle = build_locked_snapshot(connection, include_closed=True)
    snapshot = bundle["snapshot"]
    cases_by_id = {
        case["case_id"]: case for case in snapshot["cases"]
    }
    snapshot_hash = fingerprint({
        "revision": snapshot["revision"],
        "cases": snapshot["cases"],
    })
    retained_ids = []

    for case_id, case_revision in history_rows:
        case = cases_by_id.get(str(case_id))

        if case is None or case["revision"] != case_revision:
            raise RuntimeError(
                "Reassessment requires the current retained case revision"
            )

        evidence_inputs = collect_evidence_inputs(
            connection, case["alerts"]
        )
        inputs = {
            "assessment_version": ASSESSMENT_VERSION,
            "originating_work_id": str(work_id),
            "association_policy": deepcopy(POLICY),
            "snapshot_sha256": snapshot_hash,
            "snapshot_view_refs": deepcopy(bundle["view_refs"]),
            **evidence_inputs,
        }

        input_hash = fingerprint({
            "case_id": str(case_id),
            "case_revision": case_revision,
            "snapshot_document": snapshot,
            "assessment_inputs": inputs,
        })

        assessment = evaluate_case(case, snapshot, evidence_inputs)
        stored_snapshot = pack_snapshot(snapshot, bundle["view_refs"])
        reassessment_id = fingerprint({
            "input_sha256": input_hash,
            "assessment_document": assessment,
        })

        connection.execute(
            """
            INSERT INTO investigation.case_reassessments (
                reassessment_id, case_id, case_revision,
                assessment_version, assessment_kind,
                snapshot_revision, snapshot_sha256,
                snapshot_document, snapshot_view_refs,
                assessment_inputs, input_sha256,
                assessment_document
            )
            VALUES (
                %s, %s, %s, %s, 'case_consistency',
                %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (reassessment_id) DO NOTHING
            """,
            (
                reassessment_id, case_id, case_revision,
                ASSESSMENT_VERSION,
                snapshot["revision"], snapshot_hash,
                Json(stored_snapshot), Json(bundle["view_refs"]),
                Json(inputs), input_hash, Json(assessment),
            ),
        )

        saved = connection.execute(
            """
            SELECT
                case_id, case_revision, assessment_version,
                assessment_kind, snapshot_revision, snapshot_sha256,
                snapshot_document, snapshot_view_refs,
                assessment_inputs, input_sha256, assessment_document
            FROM investigation.case_reassessments
            WHERE reassessment_id = %s
            """,
            (reassessment_id,),
        ).fetchone()

        # Accept the exact new representation or an identical legacy row
        # already retained under this unchanged semantic reassessment ID.
        if saved is not None and saved[6] == stored_snapshot:
            saved = (*saved[:6], snapshot, *saved[7:])

        expected = (
            case_id, case_revision, ASSESSMENT_VERSION,
            "case_consistency", snapshot["revision"], snapshot_hash,
            snapshot, bundle["view_refs"],
            inputs, input_hash, assessment,
        )
        if saved != expected:
            raise RuntimeError("Retained reassessment differs from its inputs")

        retained_ids.append(reassessment_id)

    assert_snapshot_current(connection, bundle)
    return retained_ids
