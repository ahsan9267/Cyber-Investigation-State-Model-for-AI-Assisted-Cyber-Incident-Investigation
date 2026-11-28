"""Opt-in, transactional oldest/newest scheduling (SQL migration 014).

Arrival means the database's stored_at/detected_at timestamp, not event time
or guaranteed commit order. No timestamp cursor is advanced. Scheduling is
per requested scope; the empty key denotes an all-scopes invocation.
"""

import uuid

from psycopg import sql

from spine.manager_views import require_transaction


_COLUMNS = {
    "record": "records_newest_next",
    "conflict": "conflicts_newest_next",
    "worker": "worker_newest_next",
}


def lock_schedule(connection, source_scope):
    """Acquire routing -> scheduling locks, retained by the caller transaction."""
    require_transaction(connection)
    if source_scope is not None and (
        not isinstance(source_scope, str)
        or not source_scope.strip()
        or source_scope != source_scope.strip()
    ):
        raise ValueError("source_scope must be nonempty, trimmed text")
    key = "" if source_scope is None else source_scope
    row = connection.execute(
        "SELECT revision FROM investigation.routing_state "
        "WHERE singleton_id = 1 FOR UPDATE"
    ).fetchone()
    if row is None:
        raise RuntimeError("Routing coordination row is missing")
    connection.execute(
        "INSERT INTO investigation.manager_scheduling_state (scope_key) "
        "VALUES (%s) ON CONFLICT (scope_key) DO NOTHING", (key,)
    )
    row = connection.execute(
        "SELECT records_newest_next, conflicts_newest_next, worker_newest_next "
        "FROM investigation.manager_scheduling_state "
        "WHERE scope_key = %s FOR UPDATE", (key,)
    ).fetchone()
    if row is None:
        raise RuntimeError("Manager scheduling row is missing")
    return key, dict(zip(_COLUMNS, row))


def advance_turn(connection, key, category, newest):
    """Called only after an actual insertion/selection, under lock_schedule."""
    require_transaction(connection)
    if category not in _COLUMNS or type(newest) is not bool:
        raise ValueError("Invalid scheduling turn")
    column = sql.Identifier(_COLUMNS[category])
    row = connection.execute(
        sql.SQL(
            "UPDATE investigation.manager_scheduling_state "
            "SET {column} = %s, updated_at = CURRENT_TIMESTAMP "
            "WHERE scope_key = %s AND {column} = %s RETURNING scope_key"
        ).format(column=column),
        (not newest, key, newest),
    ).fetchone()
    if row is None:
        raise RuntimeError("Scheduling turn changed unexpectedly")


def discover_fair_work(connection, *, batch_size, source_scope):
    """Alternate timestamp extremes, bounded separately for each category.

    Called after discover_work validates arguments. Work insertion and turn
    advancement commit/roll back together. Originals and conflicts retain
    their existing independent delivery identities and category limits.
    """
    counts = {"records_queued": 0, "conflicts_queued": 0}
    with connection.transaction():
        key, turns = lock_schedule(connection, source_scope)
        for kind, count_key in (
            ("record", "records_queued"), ("conflict", "conflicts_queued")
        ):
            for _ in range(batch_size):
                newest = turns[kind]
                direction = sql.SQL("DESC" if newest else "ASC")
                if kind == "record":
                    query = sql.SQL("""
                        SELECT r.record_id, r.raw_sha256
                        FROM ingestion.records AS r
                        WHERE (%s::text IS NULL OR r.source_scope = %s)
                          AND NOT EXISTS (
                            SELECT 1 FROM investigation.work_items AS w
                            WHERE w.work_kind = 'record'
                              AND w.record_id = r.record_id
                              AND w.payload_sha256 = r.raw_sha256
                          )
                        ORDER BY r.stored_at {direction}, r.record_id {direction}
                        LIMIT 1
                    """).format(direction=direction)
                else:
                    query = sql.SQL("""
                        SELECT c.record_id, c.incoming_raw_sha256
                        FROM ingestion.record_conflicts AS c
                        JOIN ingestion.records AS r ON r.record_id = c.record_id
                        WHERE (%s::text IS NULL OR r.source_scope = %s)
                          AND NOT EXISTS (
                            SELECT 1 FROM investigation.work_items AS w
                            WHERE w.work_kind = 'conflict'
                              AND w.record_id = c.record_id
                              AND w.payload_sha256 = c.incoming_raw_sha256
                          )
                        ORDER BY c.detected_at {direction},
                                 c.record_id {direction},
                                 c.incoming_raw_sha256 {direction}
                        LIMIT 1
                    """).format(direction=direction)
                row = connection.execute(query, (source_scope, source_scope)).fetchone()
                if row is None:
                    break
                inserted = connection.execute(
                    """
                    INSERT INTO investigation.work_items
                        (work_id, work_kind, record_id, payload_sha256)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (work_kind, record_id, payload_sha256) DO NOTHING
                    RETURNING work_id
                    """, (uuid.uuid4(), kind, row[0], row[1])
                ).fetchone()
                if inserted is not None:
                    advance_turn(connection, key, kind, newest)
                    turns[kind] = not newest
                    counts[count_key] += 1
    return counts


def select_fair_work(connection, *, source_scope):
    """Select one eligible item using per-record primary-key lookups.

    Scheduling advancement and the selected work remain inside the
    caller's transaction. Retry and dependency rules are unchanged.
    """
    key, turns = lock_schedule(connection, source_scope)
    newest = turns["worker"]
    direction = sql.SQL("DESC" if newest else "ASC")

    work = connection.execute(
        sql.SQL("""
            SELECT w.work_id, w.work_kind, w.attempt_count
            FROM investigation.work_items AS w

            CROSS JOIN LATERAL (
                SELECT source.stored_at, source.raw_sha256
                FROM ingestion.records AS source
                WHERE source.record_id = w.record_id
                  AND (
                      %s::text IS NULL
                      OR source.source_scope = %s
                  )
                LIMIT 1
            ) AS r

            LEFT JOIN ingestion.record_conflicts AS c
              ON w.work_kind = 'conflict'
             AND c.record_id = w.record_id
             AND c.incoming_raw_sha256 = w.payload_sha256

            WHERE w.status = 'pending'
              AND w.available_at <= clock_timestamp()
              AND (
                  w.work_kind = 'record'
                  OR (
                      w.work_kind = 'conflict'
                      AND EXISTS (
                          SELECT 1
                          FROM investigation.work_items AS original
                          WHERE original.work_kind = 'record'
                            AND original.record_id = w.record_id
                            AND original.payload_sha256 = r.raw_sha256
                            AND original.status = 'completed'
                      )
                  )
              )

            ORDER BY
                (
                    CASE
                        WHEN w.work_kind = 'record'
                            THEN r.stored_at
                        ELSE COALESCE(c.detected_at, w.created_at)
                    END
                ) {direction},
                w.created_at {direction},
                w.work_id {direction}

            LIMIT 1
            FOR UPDATE OF w
        """).format(direction=direction),
        (source_scope, source_scope),
    ).fetchone()

    if work is not None:
        advance_turn(connection, key, "worker", newest)

    return work