"""Backfill scheduling metadata for preserved ingestion records."""

import argparse
import getpass
import json
from time import perf_counter

from spine.manager_classification import classify_record_batch
from spine.manager_database import connect_manager_database


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dbname", required=True)
    parser.add_argument("--passfile")
    parser.add_argument("--source-scope")
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument(
        "--all",
        action="store_true",
        help="Continue until no unclassified records are observed.",
    )
    args = parser.parse_args()

    if not 1 <= args.batch_size <= 1000:
        parser.error("--batch-size must be between 1 and 1000")

    if args.source_scope is not None and (
        not args.source_scope.strip()
        or args.source_scope != args.source_scope.strip()
    ):
        parser.error("--source-scope must be nonempty, trimmed text")

    password = (
        None
        if args.passfile is not None
        else getpass.getpass("spine_app password: ")
    )

    started = perf_counter()
    batches = 0
    examined = 0
    created = 0
    cursor = None

    try:
        with connect_manager_database(
            dbname=args.dbname,
            password=password,
            passfile=args.passfile,
        ) as connection:
            actual_database = connection.execute(
                "SELECT current_database()"
            ).fetchone()[0]

            if actual_database != args.dbname:
                raise RuntimeError("Connected database differs from request")

            while True:
                result = classify_record_batch(
                    connection,
                    batch_size=args.batch_size,
                    source_scope=args.source_scope,
                    after_record_id=cursor,
                )

                batches += 1
                examined += result["records_examined"]
                created += result["metadata_created"]
                cursor = result["next_after_record_id"]

                if batches == 1 or batches % 25 == 0:
                    print(json.dumps({
                        "event": "classification_progress",
                        "database": actual_database,
                        "batches": batches,
                        "records_examined": examined,
                        "metadata_created": created,
                        "seconds": round(perf_counter() - started, 3),
                    }), flush=True)

                if not args.all or result["records_examined"] == 0:
                    remaining = connection.execute(
                        """
                        SELECT r.record_id
                        FROM ingestion.records AS r
                        WHERE (%s::text IS NULL OR r.source_scope = %s)
                          AND NOT EXISTS (
                              SELECT 1
                              FROM investigation.record_scheduling_metadata AS m
                              WHERE m.record_id = r.record_id
                          )
                        LIMIT 1
                        """,
                        (args.source_scope, args.source_scope),
                    ).fetchone()

                    # Concurrent insertions can have IDs below the cursor.
                    # Start another pass if such records remain.
                    if args.all and remaining is not None:
                        cursor = None
                        continue

                    print(json.dumps({
                        "event": "classification_finished",
                        "database": actual_database,
                        "batches": batches,
                        "records_examined": examined,
                        "metadata_created": created,
                        "unclassified_records_observed":
                            remaining is not None,
                        "seconds": round(perf_counter() - started, 3),
                        "original_evidence_changed": False,
                        "manager_work_queued": False,
                    }), flush=True)
                    return 0

    except KeyboardInterrupt:
        print(
            "Stopped. Completed metadata batches remain committed; "
            "rerunning resumes records still missing metadata.",
            flush=True,
        )
        return 130


if __name__ == "__main__":
    raise SystemExit(main())