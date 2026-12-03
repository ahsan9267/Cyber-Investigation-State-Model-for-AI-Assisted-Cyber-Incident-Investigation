"""Rollback-only checks for closed-case routing boundaries."""

from datetime import datetime, timezone
import getpass
import json
import uuid

from check_manager_reactivation import (
    case_state,
    counts,
    expect,
    revision,
)
from spine.envelope import build_envelope
from spine.manager_conflicts import process_conflict_work
from spine.manager_database import connect_manager_database
from spine.manager_lifecycle import close_case
from spine.manager_routing import process_record_work
from spine.manager_views import load_annotation_context
from spine.manager_work import discover_work
from spine.storage import store_record


def run_checks(connection):
    baseline = counts(connection)
    baseline_revision = revision(connection)
    scope = f"step4-closed-boundaries/{uuid.uuid4()}"
    guid = str(uuid.uuid4())
    context = load_annotation_context()
    observed = datetime.now(timezone.utc).isoformat()

    def sample(source_id, hour, *, kind="alert", value="original"):
        record = build_envelope(
            raw_text=json.dumps({
                "fixture": source_id,
                "value": value,
            }),
            source="sysmon",
            collector="manager_closed_boundary_check",
            record_kind=kind,
            source_scope=scope,
            source_record_id=source_id,
            observed_time=observed,
        )
        record["host"]["name"] = scope
        record["event"]["provider"] = "sysmon"
        record["event_time"] = {
            "utc": f"2026-10-11T{hour:02d}:00:00Z"
        }
        record["attributes"]["process"] = {
            "guid": guid,
            "image": r"C:\Lab\fixture.exe",
        }
        return record

    def work_id(record, kind):
        discover_work(connection, source_scope=scope)
        row = connection.execute(
            """
            SELECT work_id
            FROM investigation.work_items
            WHERE work_kind = %s
              AND record_id = %s
              AND payload_sha256 = %s
            """,
            (kind, record["record_id"], record["raw"]["sha256"]),
        ).fetchone()
        if row is None:
            raise AssertionError("Expected fixture work was not queued")
        return row[0]

    with connection.transaction(force_rollback=True):
        original = sample("original", 12)
        expect(
            "original inserted",
            store_record(connection, original),
            "inserted",
        )
        first = process_record_work(
            connection, work_id(original, "record"), context=context
        )
        case_id = uuid.UUID(str(first["case_id"]))

        close_case(
            connection,
            request_id=uuid.uuid4(),
            case_id=case_id,
            expected_case_revision=1,
            caller_label="closed boundary test",
            reason="Synthetic lifecycle boundary validation",
        )
        closed_at = case_state(connection, case_id)[2]
        expect(
            "fixture case closed",
            case_state(connection, case_id)[:2],
            ("closed", 2),
        )

        changed = sample("original", 12, value="changed payload")
        expect(
            "changed payload keeps record identity",
            changed["record_id"],
            original["record_id"],
        )
        expect(
            "changed payload preserved as conflict",
            store_record(connection, changed),
            "conflict",
        )

        conflict_work = work_id(changed, "conflict")
        before_conflict_revision = revision(connection)
        process_conflict_work(connection, conflict_work)

        expect(
            "payload conflict leaves case closed",
            case_state(connection, case_id),
            ("closed", 3, closed_at),
        )
        expect(
            "conflict advances global revision once",
            revision(connection),
            before_conflict_revision + 1,
        )
        expect(
            "conflict acknowledged",
            connection.execute(
                """
                SELECT status, outcome
                FROM investigation.work_items
                WHERE work_id = %s
                """,
                (conflict_work,),
            ).fetchone(),
            ("completed", "conflict_recorded"),
        )
        expect(
            "closed-case conflict receives reassessment",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.case_reassessments
                WHERE case_id = %s AND case_revision = 3
                """,
                (case_id,),
            ).fetchone()[0],
            1,
        )

        before_repeat = counts(connection)
        repeat_revision = revision(connection)
        process_conflict_work(connection, conflict_work)
        expect("conflict replay adds no rows", counts(connection), before_repeat)
        expect("conflict replay adds no revision", revision(connection), repeat_revision)

        telemetry = sample("telemetry", 12, kind="telemetry")
        expect(
            "telemetry inserted",
            store_record(connection, telemetry),
            "inserted",
        )
        telemetry_work = work_id(telemetry, "record")
        before_telemetry_revision = revision(connection)
        process_record_work(
            connection, telemetry_work, context=context
        )
        expect(
            "telemetry excluded",
            connection.execute(
                """
                SELECT status, outcome
                FROM investigation.work_items
                WHERE work_id = %s
                """,
                (telemetry_work,),
            ).fetchone(),
            ("completed", "excluded"),
        )
        expect(
            "telemetry leaves closed case unchanged",
            case_state(connection, case_id),
            ("closed", 3, closed_at),
        )
        expect(
            "telemetry preserves routing revision",
            revision(connection),
            before_telemetry_revision,
        )

        distant = sample("outside-window", 15)
        expect(
            "distant alert inserted",
            store_record(connection, distant),
            "inserted",
        )
        distant_result = process_record_work(
            connection, work_id(distant, "record"), context=context
        )
        expect(
            "outside-window alert receives a separate case",
            str(distant_result["case_id"]) != str(case_id),
            True,
        )
        expect(
            "outside-window alert leaves original case closed",
            case_state(connection, case_id),
            ("closed", 3, closed_at),
        )
        expect(
            "original membership remains unchanged",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.case_memberships
                WHERE case_id = %s
                """,
                (case_id,),
            ).fetchone()[0],
            1,
        )
        expect(
            "original evidence remains unchanged",
            connection.execute(
                """
                SELECT document FROM ingestion.records
                WHERE record_id = %s
                """,
                (original["record_id"],),
            ).fetchone()[0],
            original,
        )
        expect(
            "incoming conflict evidence retained",
            connection.execute(
                """
                SELECT incoming_document
                FROM ingestion.record_conflicts
                WHERE record_id = %s AND incoming_raw_sha256 = %s
                """,
                (original["record_id"], changed["raw"]["sha256"]),
            ).fetchone()[0],
            changed,
        )
        connection.execute("SET CONSTRAINTS ALL IMMEDIATE")
        print("PASS: lifecycle constraints valid")

    expect("all temporary rows rolled back", counts(connection), baseline)
    expect("routing revision restored", revision(connection), baseline_revision)


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(
        dbname="spine_step4_dev", password=password
    ) as connection:
        expect(
            "connected to development database",
            connection.execute("SELECT current_database()").fetchone()[0],
            "spine_step4_dev",
        )
        run_checks(connection)

    print("SUCCESS: closed-case boundary checks passed")
    print("All fixtures rolled back; no live cases changed.")


if __name__ == "__main__":
    main()