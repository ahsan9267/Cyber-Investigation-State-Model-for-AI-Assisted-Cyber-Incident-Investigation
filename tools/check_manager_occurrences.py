"""Check persistent routing of supported occurrence representations."""

import getpass
from pathlib import Path
import sys
import uuid

# Reuse the existing Step 3 fixture builder.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_association_occurrences import sample

from spine.manager_database import connect_manager_database
from spine.manager_routing import process_record_work
from spine.manager_views import load_annotation_context
from spine.manager_work import discover_work
from spine.occurrences import describe_occurrence
from spine.storage import store_record

from check_manager_restart import counts, expect, revision


def run_checks(connection):
    baseline = counts(connection)
    baseline_revision = revision(connection)
    token = uuid.uuid4().hex
    session_a = f"manager-A-{token}"
    session_b = f"manager-B-{token}"
    context = load_annotation_context()

    a = sample(f"{token}-a", session=session_a)
    b = sample(f"{token}-b", session=session_a, location="syslog")
    c = sample(f"{token}-c", session=session_a, location="auth.log")
    other = sample(f"{token}-other", session=session_b)
    contradiction = sample(
        f"{token}-success",
        session=session_a,
        outcome="success",
    )
    late_duplicate = sample(
        f"{token}-late",
        session=session_a,
        location="syslog",
    )

    expect(
        "three original representations have distinct record IDs",
        len({record["record_id"] for record in (a, b, c)}),
        3,
    )
    expect(
        "three representations share the supported occurrence ID",
        len({describe_occurrence(record)["id"] for record in (a, b, c)}),
        1,
    )

    def route(record):
        store_record(connection, record)
        discover_work(
            connection,
            source_scope=record["provenance"]["source_scope"],
        )
        work_id = connection.execute(
            """
            SELECT work_id
            FROM investigation.work_items
            WHERE work_kind = 'record'
              AND record_id = %s
              AND payload_sha256 = %s
            """,
            (record["record_id"], record["raw"]["sha256"]),
        ).fetchone()[0]

        result = process_record_work(
            connection, work_id, context=context
        )
        decision = connection.execute(
            """
            SELECT decision_document
            FROM investigation.routing_decisions
            WHERE work_id = %s
            """,
            (work_id,),
        ).fetchone()[0]
        return result, decision

    def latest_assessment(case_id):
        rows = connection.execute(
            """
            SELECT a.assessment_document
            FROM investigation.case_reassessments AS a
            JOIN investigation.cases AS c
              ON c.case_id = a.case_id
             AND c.revision = a.case_revision
            WHERE a.case_id = %s
            """,
            (uuid.UUID(case_id),),
        ).fetchall()
        expect("current case revision has one assessment", len(rows), 1)
        return rows[0][0]

    with connection.transaction(force_rollback=True):
        first, _ = route(a)
        second, second_decision = route(b)
        third, third_decision = route(c)
        owner = first["case_id"]

        expect(
            "all three representations retain one case owner",
            [first["case_id"], second["case_id"], third["case_id"]],
            [owner, owner, owner],
        )
        expect(
            "second representation recognized as duplicate",
            second_decision["delivery"],
            "duplicate_representation",
        )
        expect(
            "third representation references both earlier records",
            third_decision["duplicate_of_alert_ids"],
            sorted([a["record_id"], b["record_id"]]),
        )
        expect(
            "all three memberships remain stored",
            connection.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT occurrence_id)
                FROM investigation.case_memberships
                WHERE case_id = %s
                """,
                (uuid.UUID(owner),),
            ).fetchone(),
            (3, 1),
        )

        assessed = latest_assessment(owner)
        expect(
            "representation count remains three",
            assessed["counts"]["evidence_representations"],
            3,
        )
        expect(
            "supported occurrence group count is one",
            assessed["counts"]["supported_occurrence_identity_groups"],
            1,
        )
        expect(
            "source-reported attempts retained per representation",
            [
                item["description"]["source_reported_failed_attempts"]
                for item in assessed["occurrence_descriptions"]
            ],
            [3, 3, 3],
        )
        expect(
            "source-reported values are not summed into a session total",
            assessed["counts"]["session_totals"],
            None,
        )

        other_result, other_decision = route(other)
        expect(
            "different authentication session receives another case",
            other_result["case_id"] != owner,
            True,
        )
        expect(
            "authentication context remains a possible relationship",
            owner in other_decision["possible_case_ids"],
            True,
        )

        conflicting_result, conflicting_decision = route(contradiction)
        conflicting_owner = conflicting_result["case_id"]

        expect(
            "contradictory report creates a separate case",
            conflicting_owner not in (owner, other_result["case_id"]),
            True,
        )
        expect(
            "contradictory session reason retained",
            conflicting_decision["reason"],
            "conflicting_session_context",
        )
        expect(
            "contradiction identifies the earlier occurrence owner",
            owner in conflicting_decision["conflicting_case_ids"],
            True,
        )

        for case_id in (owner, conflicting_owner):
            report = latest_assessment(case_id)
            expect(
                "both affected cases retain unresolved conflict",
                report["status"],
                "unresolved_conflicts",
            )
            expect(
                "both affected cases withhold totals",
                report["counts"]["totals_withheld_due_to_conflicts"],
                True,
            )

        late_result, late_decision = route(late_duplicate)
        expect(
            "duplicate after contradiction keeps established owner",
            late_result["case_id"],
            owner,
        )
        expect(
            "late representation still recognized as duplicate",
            late_decision["delivery"],
            "duplicate_representation",
        )
        expect(
            "duplicate does not hide the known contradiction",
            late_decision["occurrence_conflicted"],
            True,
        )
        expect(
            "duplicate retains contradictory case reference",
            conflicting_owner in late_decision["conflicting_case_ids"],
            True,
        )
        expect(
            "four representations still share one occurrence identity",
            connection.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT occurrence_id)
                FROM investigation.case_memberships
                WHERE case_id = %s
                """,
                (uuid.UUID(owner),),
            ).fetchone(),
            (4, 1),
        )

        expect(
            "failure owner has five recorded revisions",
            connection.execute(
                "SELECT revision FROM investigation.cases WHERE case_id = %s",
                (uuid.UUID(owner),),
            ).fetchone()[0],
            5,
        )
        expect(
            "contradictory owner receives a later conflict-history revision",
            connection.execute(
                "SELECT revision FROM investigation.cases WHERE case_id = %s",
                (uuid.UUID(conflicting_owner),),
            ).fetchone()[0],
            2,
        )
        expect(
            "session-conflict relationship is persisted",
            connection.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM investigation.case_relationships
                    WHERE case_id = %s
                      AND related_case_id = %s
                      AND relationship_kind = 'session_conflict'
                )
                """,
                (uuid.UUID(owner), uuid.UUID(conflicting_owner)),
            ).fetchone()[0],
            True,
        )

        before_replay = counts(connection)
        before_replay_revision = revision(connection)
        replay, _ = route(late_duplicate)
        expect(
            "replayed delivery recognized as completed work",
            replay["repeated_work"],
            True,
        )
        expect(
            "replay creates no additional database rows",
            counts(connection),
            before_replay,
        )
        expect(
            "replay does not change routing revision",
            revision(connection),
            before_replay_revision,
        )

        for record in (a, b, c, other, contradiction, late_duplicate):
            expect(
                "original representation preserved",
                connection.execute(
                    """
                    SELECT document FROM ingestion.records
                    WHERE record_id = %s
                    """,
                    (record["record_id"],),
                ).fetchone()[0],
                record,
            )

    expect("all temporary rows rolled back", counts(connection), baseline)
    expect(
        "global routing revision restored",
        revision(connection),
        baseline_revision,
    )


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        expect(
            "connected to development database",
            connection.execute(
                "SELECT current_database()"
            ).fetchone()[0],
            "spine_step4_dev",
        )
        run_checks(connection)

    print("SUCCESS: manager occurrence integration checks passed")
    print("Temporary fixtures rolled back; existing evidence preserved.")
    print("These checks cover the AIT Dovecot profile, not general deduplication.")


if __name__ == "__main__":
    main()