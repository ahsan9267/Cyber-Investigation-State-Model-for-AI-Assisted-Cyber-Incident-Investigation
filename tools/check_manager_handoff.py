"""Read-only handoff checks using locally retained Step 4 fixtures."""

import getpass

from spine.manager_database import connect_manager_database
from spine.manager_handoff import read_investigation_handoff

from check_manager_restart import counts, expect, revision


# Scopes printed by the successful checks on Ahsan's development database.
RESTART_SCOPE = (
    "step4-restart-check/66c30a94-1fa9-448d-8329-0dca7e01dbaa"
)
CONCURRENCY_SCOPE = (
    "step4-concurrency-check/056ae8e9-52d0-48a1-a461-986754e8ac50"
)


def task_states(connection):
    return connection.execute(
        """
        SELECT task_id, status, details, updated_at
        FROM investigation.pending_investigation_work
        ORDER BY task_id
        """
    ).fetchall()


def find_fixture(connection, scope, expected_members):
    """Locate a known fixture without relying on another database's UUIDs."""
    members = connection.execute(
        """
        SELECT m.case_id, m.record_id
        FROM investigation.case_memberships AS m
        JOIN ingestion.records AS r ON r.record_id = m.record_id
        WHERE r.source_scope = %s
        ORDER BY m.record_id
        """,
        (scope,),
    ).fetchall()

    expect(
        f"{scope}: expected fixture memberships",
        len(members),
        expected_members,
    )

    case_ids = {row[0] for row in members}
    expect(f"{scope}: one case owner", len(case_ids), 1)
    case_id = next(iter(case_ids))

    all_members = {
        row[0]
        for row in connection.execute(
            """
            SELECT record_id
            FROM investigation.case_memberships
            WHERE case_id = %s
            """,
            (case_id,),
        ).fetchall()
    }
    expect(
        f"{scope}: case contains only its fixture records",
        all_members,
        {row[1] for row in members},
    )

    current_revision = connection.execute(
        "SELECT revision FROM investigation.cases WHERE case_id = %s",
        (case_id,),
    ).fetchone()[0]
    expect(
        f"{scope}: expected current revision",
        current_revision,
        expected_members,
    )

    tasks = connection.execute(
        """
        SELECT task_id, case_revision
        FROM investigation.pending_investigation_work
        WHERE case_id = %s
          AND target_component = 'cyber_investigation_state'
        ORDER BY case_revision, task_id
        """,
        (case_id,),
    ).fetchall()

    expect(
        f"{scope}: one task for each fixture revision",
        [row[1] for row in tasks],
        list(range(1, expected_members + 1)),
    )

    return case_id, tasks, all_members


def run_checks(connection):
    before_counts = counts(connection)
    before_revision = revision(connection)
    before_tasks = task_states(connection)
    handoffs = {}
    revision_pairs = []

    for scope, member_count in (
        (RESTART_SCOPE, 1),
        (CONCURRENCY_SCOPE, 2),
    ):
        case_id, tasks, member_ids = find_fixture(
            connection, scope, member_count
        )

        if member_count == 2:
            revision_pairs.append((str(tasks[0][0]), str(tasks[1][0])))

        for task_id, task_revision in tasks:
            task_text = str(task_id)
            print(f"\nChecking task: {task_text}")

            handoff = read_investigation_handoff(connection, task_id)
            handoffs[task_text] = handoff

            task = handoff["task"]
            historical = handoff["historical_context"]
            evidence = historical["evidence"]
            evidence_ids = {item["record_id"] for item in evidence}

            expect("correct task returned", task["task_id"], task_text)
            expect("correct case returned", task["case_id"], str(case_id))
            expect(
                "correct task revision returned",
                task["case_revision"],
                task_revision,
            )
            expect("task remains pending", task["status"], "pending")
            expect(
                "target is future Step 5 component",
                task["target_component"],
                "cyber_investigation_state",
            )
            expect(
                "historical evidence count matches fixture revision",
                len(evidence),
                task_revision,
            )
            expect(
                "historical evidence references are unique",
                len(evidence_ids),
                len(evidence),
            )
            expect(
                "historical evidence belongs to this fixture",
                evidence_ids <= member_ids,
                True,
            )
            if task_revision == member_count:
                expect(
                    "latest handoff contains all fixture evidence",
                    evidence_ids,
                    member_ids,
                )

            expect(
                "historical reassessment is available",
                historical["reassessment_available"],
                True,
            )
            expect(
                "one reassessment retained for this task revision",
                len(historical["reassessments"]),
                1,
            )
            expect(
                "newer case revision identified correctly",
                handoff["current_case"]["has_newer_revision"],
                task_revision < member_count,
            )
            expect(
                "no evidence added after the task revision",
                all(
                    item["added_at_case_revision"] <= task_revision
                    for item in evidence
                ),
                True,
            )
            expect(
                "history contains the expected fixture revisions",
                [item["case_revision"] for item in historical["history"]],
                list(range(1, task_revision + 1)),
            )
            expect(
                "all views retain full annotation configuration",
                all(
                    "host_config"
                    in item["retained_view"]["annotation_context"]
                    and "user_config"
                    in item["retained_view"]["annotation_context"]
                    for item in evidence
                ),
                True,
            )
            expect(
                "reader does not claim or execute investigation",
                handoff["execution"],
                {
                    "task_claimed": False,
                    "task_acknowledged": False,
                    "investigation_executed": False,
                },
            )

            supplementary = handoff["current_supplementary_context"]
            expect(
                "current context is labelled separately",
                supplementary["basis"],
                "read_time_database_snapshot",
            )
            expect(
                "current context is not historical task input",
                supplementary["persisted_as_historical_task_input"],
                False,
            )

            gap_context = supplementary["possible_gap_context"]
            expect(
                "gap lookup covers historical evidence IDs",
                gap_context["record_ids"],
                sorted(evidence_ids),
            )
            expect(
                "gap context makes no completeness claim",
                gap_context["telemetry_completeness_established"],
                False,
            )

    expect("all three local fixture tasks checked", len(handoffs), 3)

    for earlier_id, later_id in revision_pairs:
        earlier = handoffs[earlier_id]
        later = handoffs[later_id]

        expect(
            "revision pair belongs to the same case",
            earlier["task"]["case_id"],
            later["task"]["case_id"],
        )
        earlier_records = {
            item["record_id"]
            for item in earlier["historical_context"]["evidence"]
        }
        later_records = {
            item["record_id"]
            for item in later["historical_context"]["evidence"]
        }
        expect(
            "revision two preserves revision-one evidence",
            earlier_records < later_records,
            True,
        )
        expect(
            "later alert is absent from revision-one handoff",
            len(later_records - earlier_records),
            1,
        )

    expect(
        "handoff reads add no database rows",
        counts(connection),
        before_counts,
    )
    expect(
        "handoff reads do not change routing revision",
        revision(connection),
        before_revision,
    )
    expect(
        "all task states and details remain unchanged",
        task_states(connection),
        before_tasks,
    )


def main():
    password = getpass.getpass("spine_app password: ")

    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        expect(
            "connected to development database",
            connection.execute("SELECT current_database()").fetchone()[0],
            "spine_step4_dev",
        )
        run_checks(connection)

    print("\nSUCCESS: historical investigation handoff checks passed")
    print("Existing tasks remain pending; no investigation was executed.")
    print(
        "Legacy tasks without reassessments were not tested: "
        "these local fixtures all have reassessments."
    )


if __name__ == "__main__":
    main()