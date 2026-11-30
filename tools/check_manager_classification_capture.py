"""Rollback checks for metadata capture during ingestion."""

from datetime import datetime, timezone
import getpass
import json
import uuid
from unittest.mock import patch

from spine.envelope import build_envelope
from spine.manager_database import connect_manager_database
from spine.storage import store_record

from check_manager_restart import expect, revision


def run_checks(connection):
    scope = f"step4-classification-capture/{uuid.uuid4()}"
    observed = datetime.now(timezone.utc).isoformat()
    before_revision = revision(connection)

    def sample(identity, kind, value):
        record = build_envelope(
            raw_text=json.dumps({"value": value}),
            source="capture_check",
            collector="capture_check",
            record_kind=kind,
            source_scope=scope,
            source_record_id=identity,
            observed_time=observed,
        )
        record["attributes"]["preserved_null"] = "\0"
        return record

    def count(table):
        # Table names below are fixed test constants.
        return connection.execute(
            f"SELECT COUNT(*) FROM {table} WHERE source_scope = %s",
            (scope,),
        ).fetchone()[0]

    with connection.transaction(force_rollback=True):
        alert = sample("alert", "alert", "\0")
        telemetry = sample("telemetry", "telemetry", "original")

        expect("alert inserted", store_record(connection, alert), "inserted")
        expect("telemetry inserted", store_record(connection, telemetry), "inserted")

        rows = connection.execute(
            """
            SELECT
                m.record_id,
                m.is_alert,
                m.raw_sha256 = r.raw_sha256,
                m.source_scope = r.source_scope,
                m.stored_at = r.stored_at
            FROM investigation.record_scheduling_metadata AS m
            JOIN ingestion.records AS r ON r.record_id = m.record_id
            WHERE m.source_scope = %s
            """,
            (scope,),
        ).fetchall()

        expect(
            "metadata matches original records and arrival times",
            {row[0]: row[1:] for row in rows},
            {
                alert["record_id"]: (True, True, True, True),
                telemetry["record_id"]: (False, True, True, True),
            },
        )

        expect("replayed alert recognized", store_record(connection, alert), "replay")
        expect(
            "replay adds no metadata",
            count("investigation.record_scheduling_metadata"),
            2,
        )

        changed = sample("telemetry", "alert", "changed")
        expect("changed payload preserved as conflict", store_record(connection, changed), "conflict")
        expect(
            "conflict keeps original classification",
            connection.execute(
                """
                SELECT is_alert
                FROM investigation.record_scheduling_metadata
                WHERE record_id = %s
                """,
                (telemetry["record_id"],),
            ).fetchone()[0],
            False,
        )

        failed = sample("failed", "alert", "temporary")

        with patch(
            "spine.manager_classification.capture_scheduling_metadata",
            side_effect=RuntimeError("Injected metadata failure"),
        ):
            try:
                store_record(connection, failed)
            except RuntimeError as error:
                if str(error) != "Injected metadata failure":
                    raise
            else:
                raise AssertionError("Expected metadata failure")

        expect(
            "metadata failure rolls back original insertion",
            connection.execute(
                "SELECT COUNT(*) FROM ingestion.records WHERE record_id = %s",
                (failed["record_id"],),
            ).fetchone()[0],
            0,
        )

        for original in (alert, telemetry):
            saved = connection.execute(
                "SELECT document::text FROM ingestion.records WHERE record_id = %s",
                (original["record_id"],),
            ).fetchone()[0]
            expect("original evidence preserved", json.loads(saved), original)

        expect("capture preserves routing revision", revision(connection), before_revision)

    expect("temporary records rolled back", count("ingestion.records"), 0)
    expect(
        "temporary metadata rolled back",
        count("investigation.record_scheduling_metadata"),
        0,
    )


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

    print("SUCCESS: ingestion metadata capture checks passed")
    print("All fixtures rolled back.")


if __name__ == "__main__":
    main()