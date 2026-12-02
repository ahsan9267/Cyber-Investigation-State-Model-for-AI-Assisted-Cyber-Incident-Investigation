"""Rollback-only duplicate and ambiguity checks for closed cases."""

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
from spine.manager_database import connect_manager_database
from spine.manager_lifecycle import close_case
from spine.manager_routing import process_record_work
from spine.manager_views import load_annotation_context
from spine.occurrences import AIT_SCOPE, describe_occurrence
from spine.storage import store_record


def run_checks(connection):
    baseline = counts(connection)
    baseline_revision = revision(connection)
    token = str(uuid.uuid4())
    context = load_annotation_context()
    observed = datetime.now(timezone.utc).isoformat()

    def envelope(source_id, *, scope, source, payload):
        record = build_envelope(
            raw_text=json.dumps(payload),
            source=source,
            collector=f"closed_association_check/{token}",
            record_kind="alert",
            source_scope=scope,
            source_record_id=source_id,
            observed_time=observed,
        )
        record["host"]["name"] = token
        record["event_time"] = {"utc": "2026-10-11T12:00:00Z"}
        return record

    def route(record):
        expect(
            "fixture inserted",
            store_record(connection, record),
            "inserted",
        )
        # Queue only this fixture. Discovery ordering is tested separately.
        work = uuid.uuid4()
        connection.execute(
            """
            INSERT INTO investigation.work_items (
                work_id, work_kind, record_id, payload_sha256
            )
            VALUES (%s, 'record', %s, %s)
            """,
            (work, record["record_id"], record["raw"]["sha256"]),
        )
        return process_record_work(
            connection, work, context=context
        )

    def close(case_id):
        state = case_state(connection, case_id)
        close_case(
            connection,
            request_id=uuid.uuid4(),
            case_id=case_id,
            expected_case_revision=state[1],
            caller_label="closed association test",
            reason="Synthetic duplicate and ambiguity validation",
        )
        return case_state(connection, case_id)

    def auth_record(source_id):
        record = envelope(
            source_id,
            scope=AIT_SCOPE,
            source="wazuh",
            payload={
                "wrapper_id": source_id,
                "full_log": f"Synthetic Dovecot failure {token}",
            },
        )
        record["provenance"]["dataset_adapter"] = "ait_dataset/0.1.0"
        record["agent"]["id"] = token
        record["event"]["provider"] = "dovecot"
        record["attributes"]["authentication"] = {
            "session_id": token,
            "service": "imap",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "authentication_method": "PLAIN",
            "target": {"name": f"fixture-{token}"},
            "outcome": "failure",
            "reported_failed_attempts": 2,
            "count_unit": "source_session_message",
        }
        return record

    def process_record(source_id, guid, parent=None):
        record = envelope(
            source_id,
            scope=f"step4-closed-ambiguity/{token}",
            source="sysmon",
            payload={"fixture": source_id},
        )
        record["event"]["provider"] = "sysmon"
        record["attributes"]["process"] = {
            "guid": guid,
            "image": r"C:\Lab\fixture.exe",
        }
        if parent is not None:
            record["attributes"]["process"]["parent"] = {"guid": parent}
        return record

    with connection.transaction(force_rollback=True):
        first = auth_record("representation-one")
        duplicate = auth_record("representation-two")
        first_occurrence = describe_occurrence(first)
        duplicate_occurrence = describe_occurrence(duplicate)

        expect(
            "fixture supports representation matching",
            first_occurrence["representation_matching_supported"],
            True,
        )
        expect(
            "distinct records describe the same occurrence",
            duplicate_occurrence["id"],
            first_occurrence["id"],
        )
        expect(
            "representation record identities remain distinct",
            first["record_id"] != duplicate["record_id"],
            True,
        )

        first_result = route(first)
        duplicate_case = uuid.UUID(str(first_result["case_id"]))
        closed = close(duplicate_case)
        before_duplicate_revision = revision(connection)

        duplicate_result = route(duplicate)
        expect(
            "late duplicate retains the original case",
            str(duplicate_result["case_id"]),
            str(duplicate_case),
        )
        expect(
            "late duplicate leaves the case closed",
            case_state(connection, duplicate_case),
            ("closed", closed[1] + 1, closed[2]),
        )
        expect(
            "duplicate attachment advances global revision once",
            revision(connection),
            before_duplicate_revision + 1,
        )
        expect(
            "closed duplicate attachment has explicit history",
            connection.execute(
                """
                SELECT event_type
                FROM investigation.case_history
                WHERE case_id = %s AND case_revision = %s
                """,
                (duplicate_case, closed[1] + 1),
            ).fetchone()[0],
            "representation_attached_to_closed_case",
        )
        expect(
            "both representations retained under one occurrence",
            connection.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT occurrence_id)
                FROM investigation.case_memberships
                WHERE case_id = %s
                """,
                (duplicate_case,),
            ).fetchone(),
            (2, 1),
        )

        parent_guid = str(uuid.uuid4())
        child_one = process_record(
            "child-one", str(uuid.uuid4()), parent_guid
        )
        child_two = process_record(
            "child-two", str(uuid.uuid4()), parent_guid
        )
        closed_result = route(child_one)
        closed_case = uuid.UUID(str(closed_result["case_id"]))
        closed_state = close(closed_case)

        active_result = route(child_two)
        active_case = uuid.UUID(str(active_result["case_id"]))
        expect(
            "siblings remain separate cases",
            active_case != closed_case,
            True,
        )
        active_state = case_state(connection, active_case)

        parent_result = route(
            process_record("parent", parent_guid)
        )
        parent_case = uuid.UUID(str(parent_result["case_id"]))
        expect(
            "ambiguous parent receives a new case",
            parent_case not in {closed_case, active_case},
            True,
        )
        expect(
            "ambiguity leaves the closed case unchanged",
            case_state(connection, closed_case),
            closed_state,
        )
        expect(
            "ambiguity leaves the active case unchanged",
            case_state(connection, active_case),
            active_state,
        )

        for record in (first, duplicate):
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

    print("SUCCESS: closed-case association checks passed")
    print("All fixtures rolled back; no live cases changed.")


if __name__ == "__main__":
    main()