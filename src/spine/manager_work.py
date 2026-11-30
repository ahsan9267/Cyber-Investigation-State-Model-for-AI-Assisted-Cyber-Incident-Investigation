"""Discover stored evidence that needs Investigation Manager processing."""

import uuid


def discover_work(
    connection,
    *,
    batch_size=100,
    source_scope=None,
    fair_scheduling=False,
    alert_allocation=False,
):
    """Queue previously undiscovered records and preserved conflicts.

    Each category is limited to batch_size entries per call.

    Discovery revisits the stored evidence using a missing-work lookup.
    It does not advance ingestion checkpoints or use a timestamp cursor.

    source_scope optionally restricts discovery, primarily for isolated
    tests. With None, all source scopes are eligible.

    This function supports an outer transaction. Without one, its own
    transaction commits the newly queued work.
    """
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError("batch_size must be between 1 and 1000")

    if source_scope is not None and (
        not isinstance(source_scope, str)
        or not source_scope.strip()
        or source_scope != source_scope.strip()
    ):
        raise ValueError("source_scope must be nonempty, trimmed text")

    if type(fair_scheduling) is not bool:
        raise ValueError("fair_scheduling must be a boolean")
    if type(alert_allocation) is not bool:
        raise ValueError("alert_allocation must be a boolean")
    if alert_allocation:
        if not fair_scheduling:
            raise ValueError("Alert allocation requires fair scheduling")
        from spine.manager_alert_scheduling import (
            discover_alert_allocated_work,
        )
        return discover_alert_allocated_work(
            connection,
            batch_size=batch_size,
            source_scope=source_scope,
        )
    if fair_scheduling:
        from spine.manager_scheduling import discover_fair_work
        return discover_fair_work(
            connection, batch_size=batch_size, source_scope=source_scope
        )

    counts = {
        "records_queued": 0,
        "conflicts_queued": 0,
    }

    with connection.transaction():
        records = connection.execute(
            """
            SELECT r.record_id, r.raw_sha256
            FROM ingestion.records AS r
            WHERE (
                %s::text IS NULL
                OR r.source_scope = %s
            )
            AND NOT EXISTS (
                SELECT 1
                FROM investigation.work_items AS w
                WHERE w.work_kind = 'record'
                  AND w.record_id = r.record_id
                  AND w.payload_sha256 = r.raw_sha256
            )
            ORDER BY r.record_id
            LIMIT %s
            """,
            (source_scope, source_scope, batch_size),
        ).fetchall()

        conflicts = connection.execute(
            """
            SELECT c.record_id, c.incoming_raw_sha256
            FROM ingestion.record_conflicts AS c
            JOIN ingestion.records AS r
              ON r.record_id = c.record_id
            WHERE (
                %s::text IS NULL
                OR r.source_scope = %s
            )
            AND NOT EXISTS (
                SELECT 1
                FROM investigation.work_items AS w
                WHERE w.work_kind = 'conflict'
                  AND w.record_id = c.record_id
                  AND w.payload_sha256 = c.incoming_raw_sha256
            )
            ORDER BY c.record_id, c.incoming_raw_sha256
            LIMIT %s
            """,
            (source_scope, source_scope, batch_size),
        ).fetchall()

        for kind, rows, count_key in (
            ("record", records, "records_queued"),
            ("conflict", conflicts, "conflicts_queued"),
        ):
            for record_id, payload_hash in rows:
                inserted = connection.execute(
                    """
                    INSERT INTO investigation.work_items (
                        work_id,
                        work_kind,
                        record_id,
                        payload_sha256
                    )
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (
                        work_kind, record_id, payload_sha256
                    ) DO NOTHING
                    RETURNING work_id
                    """,
                    (
                        uuid.uuid4(),
                        kind,
                        record_id,
                        payload_hash,
                    ),
                ).fetchone()

                if inserted is not None:
                    counts[count_key] += 1

    return counts