"""Rollback checks for null-safe scheduling classification."""

from datetime import datetime, timezone
import getpass
import json
import uuid

from spine.envelope import build_envelope
from spine.manager_classification import classify_record_batch
from spine.manager_database import connect_manager_database
from spine.storage import store_record
from psycopg.types.json import Json
from spine.storage import validate_record

from check_manager_restart import expect, revision


def metadata_count(connection, scope):
    return connection.execute(
        """
        SELECT COUNT(*)
        FROM investigation.record_scheduling_metadata
        WHERE source_scope = %s
        """,
        (scope,),
    ).fetchone()[0]


def run_checks(connection):
    scope = f"step4-classification-check/{uuid.uuid4()}"
    observed = datetime.now(timezone.utc).isoformat()
    before_revision = revision(connection)

    def sample(identity, kind):
        record = build_envelope(
            raw_text=json.dumps({"test": identity, "value": "\0"}),
            source="classification_check",
            collector="classification_check",
            record_kind=kind,
            source_scope=scope,
            source_record_id=identity,
            observed_time=observed,
        )
        record["attributes"]["source_payload"] = {
            "value": "\0",
            # Nested fields must not determine the top-level classification.
            "record_kind": "alert",
        }
        return record

    records = [
        sample("alert", "alert"),
        sample("telemetry", "telemetry"),
    ]

    with connection.transaction(force_rollback=True):
        # Simulate historical records stored before metadata capture existed.
        for record in records:
            validate_record(record)
            inserted = connection.execute(
                """
                INSERT INTO ingestion.records (
                    record_id, collector, source_scope, source_record_id,
                    raw_sha256, document
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING record_id
                """,
                (
                    record["record_id"],
                    record["collector"],
                    scope,
                    record["provenance"]["source_record_id"],
                    record["raw"]["sha256"],
                    Json(record),
                ),
            ).fetchone()[0]
            expect("historical fixture inserted", inserted, record["record_id"])

        with connection.transaction(force_rollback=True):
            result = classify_record_batch(
                connection, batch_size=10, source_scope=scope
            )
            expect("both records classified", result["metadata_created"], 2)
            expect("one admitted alert identified", result["alerts_classified"], 1)
            expect("metadata visible inside transaction", metadata_count(connection, scope), 2)

        expect("classification rollback removes metadata", metadata_count(connection, scope), 0)

        result = classify_record_batch(
            connection, batch_size=1, source_scope=scope
        )
        expect("classification respects batch limit", result["metadata_created"], 1)

        result = classify_record_batch(
            connection,
            batch_size=1,
            source_scope=scope,
            after_record_id=result["next_after_record_id"],
        )
        expect("backfill cursor reaches remaining record", result["metadata_created"], 1)

        rows = connection.execute(
            """
            SELECT record_id, is_alert
            FROM investigation.record_scheduling_metadata
            WHERE source_scope = %s
            """,
            (scope,),
        ).fetchall()

        expect(
            "classification uses top-level record_kind",
            dict(rows),
            {
                records[0]["record_id"]: True,
                records[1]["record_id"]: False,
            },
        )

        result = classify_record_batch(
            connection,
            batch_size=10,
            source_scope=scope,
            newest_first=True,
        )
        expect("repeat classification adds nothing", result["metadata_created"], 0)

        for record in records:
            retained = connection.execute(
                """
                SELECT document::text
                FROM ingestion.records
                WHERE record_id = %s
                """,
                (record["record_id"],),
            ).fetchone()[0]
            expect("original evidence and null characters preserved", json.loads(retained), record)

        expect(
            "classification queues no work",
            connection.execute(
                """
                SELECT COUNT(*)
                FROM investigation.work_items AS w
                JOIN ingestion.records AS r ON r.record_id = w.record_id
                WHERE r.source_scope = %s
                """,
                (scope,),
            ).fetchone()[0],
            0,
        )
        expect("classification preserves routing revision", revision(connection), before_revision)

    expect("temporary metadata rolled back", metadata_count(connection, scope), 0)
    expect(
        "temporary evidence rolled back",
        connection.execute(
            "SELECT COUNT(*) FROM ingestion.records WHERE source_scope = %s",
            (scope,),
        ).fetchone()[0],
        0,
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

    print("SUCCESS: scheduling classification checks passed")
    print("All fixtures rolled back; no live scheduling changes made.")


if __name__ == "__main__":
    main()