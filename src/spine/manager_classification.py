"""Derive scheduling metadata without changing stored evidence."""

import json
import re

from spine.storage import validate_record
from spine.wazuh import _reject_constant, _unique_keys


_RECORD_ID = re.compile(r"[0-9a-f]{64}")



def capture_scheduling_metadata(
    connection, *, record_id, raw_sha256, is_alert
):
    """Capture metadata inside the original record's transaction."""
    from spine.manager_views import require_transaction

    require_transaction(connection)

    if type(is_alert) is not bool:
        raise ValueError("is_alert must be a boolean")

    connection.execute(
        """
        INSERT INTO investigation.record_scheduling_metadata (
            record_id, raw_sha256, source_scope, stored_at, is_alert
        )
        SELECT record_id, raw_sha256, source_scope, stored_at, %s
        FROM ingestion.records
        WHERE record_id = %s AND raw_sha256 = %s
        ON CONFLICT (record_id) DO NOTHING
        """,
        (is_alert, record_id, raw_sha256),
    )

    retained = connection.execute(
        """
        SELECT
            m.raw_sha256,
            m.is_alert,
            r.raw_sha256,
            m.source_scope = r.source_scope,
            m.stored_at = r.stored_at
        FROM investigation.record_scheduling_metadata AS m
        JOIN ingestion.records AS r ON r.record_id = m.record_id
        WHERE m.record_id = %s
        """,
        (record_id,),
    ).fetchone()

    if retained != (raw_sha256, is_alert, raw_sha256, True, True):
        raise RuntimeError("Captured scheduling metadata is inconsistent")


def classify_record_batch(
    connection,
    *,
    batch_size=100,
    source_scope=None,
    newest_first=False,
    after_record_id=None,
):
    """Classify a bounded batch of original records.

    Documents are parsed in Python, preserving null characters.

    Default ordering supports historical backfill by record ID.
    Pass the returned next_after_record_id to continue that backfill.
    Newest-first mode supports catching up with recent arrivals.

    A completed backfill pass does not establish telemetry completeness:
    concurrently inserted records can require a subsequent pass.

    Metadata insertion participates in the caller's outer transaction.
    No work is queued and no routing revision is changed.
    """
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError("batch_size must be between 1 and 1000")

    if type(newest_first) is not bool:
        raise ValueError("newest_first must be a boolean")

    if source_scope is not None and (
        not isinstance(source_scope, str)
        or not source_scope.strip()
        or source_scope != source_scope.strip()
    ):
        raise ValueError("source_scope must be nonempty, trimmed text")

    if after_record_id is not None and (
        not isinstance(after_record_id, str)
        or _RECORD_ID.fullmatch(after_record_id) is None
    ):
        raise ValueError("after_record_id must be a record ID")

    if newest_first and after_record_id is not None:
        raise ValueError("Newest-first mode does not use a record-ID cursor")

    conditions = [
        """
        NOT EXISTS (
            SELECT 1
            FROM investigation.record_scheduling_metadata AS m
            WHERE m.record_id = r.record_id
        )
        """
    ]
    parameters = []

    if source_scope is not None:
        conditions.append("r.source_scope = %s")
        parameters.append(source_scope)

    if after_record_id is not None:
        conditions.append("r.record_id > %s")
        parameters.append(after_record_id)

    ordering = (
        "r.stored_at DESC, r.record_id DESC"
        if newest_first
        else "r.record_id"
    )

    # SQL fragments above are fixed program text; values remain parameters.
    query = """
        SELECT
            r.record_id,
            r.collector,
            r.source_scope,
            r.source_record_id,
            r.raw_sha256,
            r.stored_at,
            r.document::text
        FROM ingestion.records AS r
        WHERE {}
        ORDER BY {}
        LIMIT %s
    """.format(" AND ".join(conditions), ordering)

    parameters.append(batch_size)

    result = {
        "records_examined": 0,
        "metadata_created": 0,
        "alerts_classified": 0,
        "next_after_record_id": None,
    }

    with connection.transaction():
        rows = connection.execute(query, tuple(parameters)).fetchall()

        for (
            record_id,
            collector,
            scope,
            source_id,
            raw_hash,
            stored_at,
            document_text,
        ) in rows:
            record = json.loads(
                document_text,
                parse_constant=_reject_constant,
                object_pairs_hook=_unique_keys,
            )

            identity = validate_record(record)
            if identity[:5] != (
                record_id, collector, scope, source_id, raw_hash
            ):
                raise ValueError(
                    "Stored envelope does not match its database identity"
                )

            kind = record.get("record_kind")
            if not isinstance(kind, str) or not kind.strip():
                raise ValueError("Stored record_kind is missing or invalid")

            is_alert = kind == "alert"

            inserted = connection.execute(
                """
                INSERT INTO investigation.record_scheduling_metadata (
                    record_id,
                    raw_sha256,
                    source_scope,
                    stored_at,
                    is_alert
                )
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (record_id) DO NOTHING
                RETURNING record_id
                """,
                (record_id, raw_hash, scope, stored_at, is_alert),
            ).fetchone()

            # Concurrent classifiers may insert the same metadata.
            # Verify the retained row rather than overwriting it.
            retained = connection.execute(
                """
                SELECT raw_sha256, source_scope, stored_at, is_alert
                FROM investigation.record_scheduling_metadata
                WHERE record_id = %s
                """,
                (record_id,),
            ).fetchone()

            if retained != (raw_hash, scope, stored_at, is_alert):
                raise RuntimeError("Scheduling metadata is inconsistent")

            result["records_examined"] += 1
            if inserted is not None:
                result["metadata_created"] += 1
                result["alerts_classified"] += int(is_alert)

        if rows and not newest_first:
            result["next_after_record_id"] = rows[-1][0]

    return result