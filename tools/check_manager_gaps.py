"""Rollback-based checks for preserved possible-gap context."""

from datetime import datetime, timezone
import getpass
import hashlib
import uuid

from psycopg.types.json import Json

from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.manager_gaps import read_gap_context
from spine.storage import store_record

from check_manager_restart import expect


TABLES = (
    "ingestion.records",
    "ingestion.record_conflicts",
    "ingestion.file_generations",
    "ingestion.file_outcomes",
    "ingestion.file_generation_events",
    "ingestion.eventlog_generations",
    "ingestion.eventlog_outcomes",
    "ingestion.eventlog_generation_events",
)


def counts(connection):
    return {
        table: connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]
        for table in TABLES
    }


def run_checks(connection):
    baseline = counts(connection)
    token = str(uuid.uuid4())
    scope = f"step4-gap-check/{token}"
    unrelated_scope = f"step4-gap-unrelated/{token}"

    record = build_envelope(
        raw_text="<Event>gap-check</Event>",
        source="sysmon",
        collector="manager_gap_check",
        record_kind="telemetry",
        source_scope=scope,
        source_record_id="gap-fixture",
        observed_time=datetime.now(timezone.utc).isoformat(),
    )

    def add_file_generation(source_scope, path_suffix):
        generation_id = uuid.uuid4()
        connection.execute(
            """
            INSERT INTO ingestion.file_generations (
                generation_id, input_format, source_scope, file_path,
                device_id, native_file_id, first_line_sha256
            )
            VALUES (%s, 'eve', %s, %s, %s, %s, %s)
            """,
            (
                generation_id,
                source_scope,
                f"C:/SPINE-test/{token}/{path_suffix}.json",
                token,
                str(generation_id),
                hashlib.sha256(b"fixture").hexdigest(),
            ),
        )
        return generation_id

    def add_file_event(generation_id, possible_gap=True):
        event_id = uuid.uuid4()
        connection.execute(
            """
            INSERT INTO ingestion.file_generation_events (
                event_id, generation_id, event_type,
                checkpoint_offset, observed_size,
                possible_evidence_gap, details
            )
            VALUES (%s, %s, 'file_missing', 0, NULL, %s, %s)
            """,
            (
                event_id,
                generation_id,
                possible_gap,
                Json({"fixture": "preserved\x00"}),
            ),
        )
        return event_id

    def add_eventlog_generation():
        generation_id = uuid.uuid4()
        connection.execute(
            """
            INSERT INTO ingestion.eventlog_generations (
                generation_id, source_scope, channel, computer
            )
            VALUES (%s, %s, %s, %s)
            """,
            (
                generation_id,
                scope,
                "Microsoft-Windows-Sysmon/Operational",
                f"gap-test-{token}",
            ),
        )
        return generation_id

    with connection.transaction(force_rollback=True):
        store_record(connection, record)

        empty = read_gap_context(connection, [record])
        expect("initial gap lookup is empty", empty["possible_gap_event_count"], 0)
        expect(
            "empty history does not establish completeness",
            empty["telemetry_completeness_established"],
            False,
        )

        linked_file = add_file_generation(scope, "linked")
        scope_only_file = add_file_generation(scope, "scope-only")
        unrelated_file = add_file_generation(unrelated_scope, "unrelated")
        eventlog = add_eventlog_generation()

        # Synthetic outcome rows exercise generation-to-record linkage.
        raw_bytes = b"fixture\n"
        connection.execute(
            """
            INSERT INTO ingestion.file_outcomes (
                generation_id, byte_offset, byte_length,
                line_number, disposition, record_id, raw_bytes
            )
            VALUES (%s, 0, %s, 1, 'inserted', %s, %s)
            """,
            (
                linked_file,
                len(raw_bytes),
                record["record_id"],
                raw_bytes,
            ),
        )

        raw_xml = "<Event>gap-check</Event>"
        connection.execute(
            """
            INSERT INTO ingestion.eventlog_outcomes (
                generation_id, event_record_id, disposition,
                record_id, raw_xml, raw_sha256, bookmark_xml
            )
            VALUES (%s, 1, 'inserted', %s, %s, %s, %s)
            """,
            (
                eventlog,
                record["record_id"],
                raw_xml,
                hashlib.sha256(raw_xml.encode("utf-8")).hexdigest(),
                "<BookmarkList />",
            ),
        )

        linked_event = add_file_event(linked_file)
        scope_event = add_file_event(scope_only_file)
        add_file_event(unrelated_file)
        add_file_event(linked_file, possible_gap=False)

        eventlog_event = uuid.uuid4()
        connection.execute(
            """
            INSERT INTO ingestion.eventlog_generation_events (
                event_id, generation_id, event_type,
                possible_evidence_gap, details
            )
            VALUES (%s, %s, 'checkpoint_unavailable', TRUE, %s)
            """,
            (
                eventlog_event,
                eventlog,
                Json({"fixture": "eventlog\x00"}),
            ),
        )

        before_read = counts(connection)
        context = read_gap_context(connection, [record])

        expect("lookup performs no inserts", counts(connection), before_read)
        expect(
            "only matching-scope possible-gap events included",
            context["possible_gap_event_count"],
            3,
        )

        files = {
            item["event_id"]: item
            for item in context["file_generation_events"]
        }
        expect(
            "linked file event identifies record generation",
            files[str(linked_event)]["relevance_basis"],
            "source_scope_and_record_generation",
        )
        expect(
            "linked record reference retained",
            files[str(linked_event)]["linked_case_record_ids"],
            [record["record_id"]],
        )
        expect(
            "unlinked event remains scope-only context",
            files[str(scope_event)]["relevance_basis"],
            "source_scope_only",
        )
        expect(
            "scope-only event invents no record link",
            files[str(scope_event)]["linked_case_record_ids"],
            [],
        )
        expect(
            "file event null character preserved",
            files[str(linked_event)]["details"]["fixture"],
            "preserved\x00",
        )

        log_event = context["eventlog_generation_events"][0]
        expect(
            "event-log generation link retained",
            log_event["linked_case_record_ids"],
            [record["record_id"]],
        )
        expect(
            "event-log null character preserved",
            log_event["details"]["fixture"],
            "eventlog\x00",
        )
        expect(
            "generation link does not establish record impact",
            log_event["specific_record_impact_established"],
            False,
        )

        # Retire the linked generations and add current replacements.
        connection.execute(
            """
            UPDATE ingestion.file_generations
            SET retired_at = CURRENT_TIMESTAMP,
                retirement_reason = 'fixture replacement'
            WHERE generation_id = %s
            """,
            (linked_file,),
        )
        add_file_generation(scope, "linked")

        connection.execute(
            """
            UPDATE ingestion.eventlog_generations
            SET retired_at = CURRENT_TIMESTAMP,
                retirement_reason = 'fixture replacement'
            WHERE generation_id = %s
            """,
            (eventlog,),
        )
        add_eventlog_generation()

        after_replacement = read_gap_context(connection, [record])
        expect(
            "generation replacement does not erase historical gap context",
            after_replacement,
            context,
        )
        expect(
            "current health is not used to clear history",
            after_replacement["current_health_used_to_clear_history"],
            False,
        )

        # A later ledger event must appear on a fresh lookup.
        later_event = add_file_event(scope_only_file)
        refreshed = read_gap_context(connection, [record])
        expect(
            "fresh lookup includes later gap event",
            refreshed["possible_gap_event_count"],
            4,
        )
        expect(
            "later event reference retained",
            str(later_event) in {
                item["event_id"]
                for item in refreshed["file_generation_events"]
            },
            True,
        )
        expect(
            "earlier returned context remains unchanged",
            context["possible_gap_event_count"],
            3,
        )

        originals = connection.execute(
            "SELECT document FROM ingestion.records WHERE record_id = %s",
            (record["record_id"],),
        ).fetchone()[0]
        expect("original evidence remains unchanged", originals, record)

    expect("all temporary ledger rows rolled back", counts(connection), baseline)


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

    print("SUCCESS: possible-gap context database checks passed")
    print("Synthetic ledger fixtures rolled back.")
    print("This does not establish actual collector health or telemetry completeness.")


if __name__ == "__main__":
    main()