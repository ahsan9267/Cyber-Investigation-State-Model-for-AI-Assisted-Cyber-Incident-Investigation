"""Opt-in alert allocation using SQL 015 scheduling metadata."""

import uuid

from psycopg import sql

from spine.manager_scheduling import lock_schedule
from spine.manager_recent_policy import (
    advance_recent_turn,
    read_locked_recent_policy,
)


_COLUMNS = {
    "record": "records_newest_next",
    "conflict": "conflicts_newest_next",
    "worker": "worker_newest_next",
    "record_alert_next": "record_alert_next",
    "worker_alert_next": "worker_alert_next",
    "alert_records_newest_next": "alert_records_newest_next",
    "alert_worker_newest_next": "alert_worker_newest_next",
}


def _lock(connection, source_scope):
    # Preserve routing -> scheduling lock order.
    key, turns = lock_schedule(connection, source_scope)

    row = connection.execute(
        """
        SELECT
            record_alert_next,
            worker_alert_next,
            alert_records_newest_next,
            alert_worker_newest_next
        FROM investigation.manager_scheduling_state
        WHERE scope_key = %s
        FOR UPDATE
        """,
        (key,),
    ).fetchone()

    if row is None:
        raise RuntimeError("Alert scheduling state is missing")

    turns.update(zip(
        (
            "record_alert_next",
            "worker_alert_next",
            "alert_records_newest_next",
            "alert_worker_newest_next",
        ),
        row,
    ))
    return key, turns


def _advance(connection, key, turns, name):
    previous = turns[name]
    column = sql.Identifier(_COLUMNS[name])

    row = connection.execute(
        sql.SQL(
            """
            UPDATE investigation.manager_scheduling_state
            SET {column} = %s, updated_at = CURRENT_TIMESTAMP
            WHERE scope_key = %s AND {column} = %s
            RETURNING scope_key
            """
        ).format(column=column),
        (not previous, key, previous),
    ).fetchone()

    if row is None:
        raise RuntimeError("Scheduling turn changed unexpectedly")

    turns[name] = not previous

def _record_candidate(
    connection,
    source_scope,
    *,
    alert_only,
    newest,
    recent_since=None,
):
    direction = sql.SQL("DESC" if newest else "ASC")

    if recent_since is not None and not alert_only:
        raise ValueError("Recent discovery is reserved for alerts")

    recent_filter = (
        sql.SQL("AND m.stored_at >= %s")
        if recent_since is not None
        else sql.SQL("")
    )

    parameters = (source_scope, source_scope)
    if recent_since is not None:
        parameters += (recent_since,)

    if alert_only:
        query = sql.SQL(
            """
            SELECT m.record_id, m.raw_sha256
            FROM investigation.record_scheduling_metadata AS m
            CROSS JOIN LATERAL (
                SELECT 1
                FROM ingestion.records AS r
                WHERE r.record_id = m.record_id
                  AND r.raw_sha256 = m.raw_sha256
                  AND r.source_scope = m.source_scope
                  AND r.stored_at = m.stored_at
                LIMIT 1
            ) AS verified
            WHERE m.is_alert = TRUE
              AND (%s::text IS NULL OR m.source_scope = %s)
              {recent_filter}
              AND NOT EXISTS (
                  SELECT 1
                  FROM investigation.work_items AS w
                  WHERE w.work_kind = 'record'
                    AND w.record_id = m.record_id
                    AND w.payload_sha256 = m.raw_sha256
              )
            ORDER BY m.stored_at {direction}, m.record_id {direction}
            LIMIT 1
            """
        )
    else:
        query = sql.SQL(
            """
            SELECT r.record_id, r.raw_sha256
            FROM ingestion.records AS r
            WHERE (%s::text IS NULL OR r.source_scope = %s)
              AND NOT EXISTS (
                  SELECT 1
                  FROM investigation.work_items AS w
                  WHERE w.work_kind = 'record'
                    AND w.record_id = r.record_id
                    AND w.payload_sha256 = r.raw_sha256
              )
            ORDER BY r.stored_at {direction}, r.record_id {direction}
            LIMIT 1
            """
        )

    return connection.execute(
        query.format(
            direction=direction,
            recent_filter=recent_filter,
        ),
        parameters,
    ).fetchone()

def _insert_work(connection, kind, candidate):
    return connection.execute(
        """
        INSERT INTO investigation.work_items (
            work_id, work_kind, record_id, payload_sha256
        )
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (work_kind, record_id, payload_sha256) DO NOTHING
        RETURNING work_id
        """,
        (uuid.uuid4(), kind, candidate[0], candidate[1]),
    ).fetchone()


def discover_alert_allocated_work(
    connection, *, batch_size, source_scope=None
):
    """Reserve alternating record turns for alerts and general evidence.

    Each lane alternates newest/oldest arrivals independently.
    General turns can select any record, including unclassified records.
    An empty preferred lane falls back to the other lane.

    Conflict discovery retains its separate batch limit and ordering.
    Inserts and scheduling advancement commit or roll back together.
    """
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError("batch_size must be between 1 and 1000")

    counts = {"records_queued": 0, "conflicts_queued": 0}

    with connection.transaction():
        key, turns = _lock(connection, source_scope)
        recent_policy = read_locked_recent_policy(connection, key)

        for _ in range(batch_size):
            preferred_alert = turns["record_alert_next"]
            candidate = None
            order_turn = None

            for alert_only in (preferred_alert, not preferred_alert):
                if alert_only and recent_policy is not None:
                    preferred_recent = recent_policy["records_recent_next"]

                    for use_recent in (
                        preferred_recent, not preferred_recent
                    ):
                        order_turn = (
                            None if use_recent
                            else "alert_records_newest_next"
                        )

                        candidate = _record_candidate(
                            connection,
                            source_scope,
                            alert_only=True,
                            newest=(
                                False if use_recent
                                else turns[order_turn]
                            ),
                            recent_since=(
                                recent_policy["recent_since"]
                                if use_recent else None
                            ),
                        )

                        if candidate is not None:
                            break
                else:
                    order_turn = (
                        "alert_records_newest_next"
                        if alert_only else "record"
                    )
                    candidate = _record_candidate(
                        connection,
                        source_scope,
                        alert_only=alert_only,
                        newest=turns[order_turn],
                    )

                if candidate is not None:
                    break

            if candidate is None:
                break

            if _insert_work(connection, "record", candidate) is not None:
                if order_turn is not None:
                    _advance(connection, key, turns, order_turn)

                if alert_only and recent_policy is not None:
                    advance_recent_turn(
                        connection,
                        recent_policy,
                        "records_recent_next",
                    )

                _advance(connection, key, turns, "record_alert_next")
                counts["records_queued"] += 1
        

        for _ in range(batch_size):
            direction = sql.SQL(
                "DESC" if turns["conflict"] else "ASC"
            )
            candidate = connection.execute(
                sql.SQL(
                    """
                    SELECT c.record_id, c.incoming_raw_sha256
                    FROM ingestion.record_conflicts AS c
                    JOIN ingestion.records AS r
                      ON r.record_id = c.record_id
                    WHERE (%s::text IS NULL OR r.source_scope = %s)
                      AND NOT EXISTS (
                          SELECT 1
                          FROM investigation.work_items AS w
                          WHERE w.work_kind = 'conflict'
                            AND w.record_id = c.record_id
                            AND w.payload_sha256 = c.incoming_raw_sha256
                      )
                    ORDER BY
                        c.detected_at {direction},
                        c.record_id {direction},
                        c.incoming_raw_sha256 {direction}
                    LIMIT 1
                    """
                ).format(direction=direction),
                (source_scope, source_scope),
            ).fetchone()

            if candidate is None:
                break

            if _insert_work(connection, "conflict", candidate) is not None:
                _advance(connection, key, turns, "conflict")
                counts["conflicts_queued"] += 1

    return counts


def _worker_candidate(
    connection,
    source_scope,
    *,
    alert_only,
    newest,
    recent_since=None,
):
    direction = sql.SQL("DESC" if newest else "ASC")

    metadata_join = (
        sql.SQL(
            """
            CROSS JOIN LATERAL (
                SELECT 1
                FROM investigation.record_scheduling_metadata AS m
                WHERE m.record_id = w.record_id
                  AND m.raw_sha256 = r.raw_sha256
                  AND m.source_scope = r.source_scope
                  AND m.stored_at = r.stored_at
                  AND m.is_alert = TRUE
                LIMIT 1
            ) AS classified_alert
            """
        )
        if alert_only
        else sql.SQL("")
    )

    if recent_since is not None and not alert_only:
        raise ValueError("Recent worker selection is reserved for alerts")

    recent_filter = (
        sql.SQL(
            """
            AND (
                CASE WHEN w.work_kind = 'record'
                     THEN r.stored_at
                     ELSE COALESCE(c.detected_at, w.created_at)
                END
            ) >= %s
            """
        )
        if recent_since is not None
        else sql.SQL("")
    )

    parameters = (source_scope, source_scope)
    if recent_since is not None:
        parameters += (recent_since,)


    return connection.execute(
        sql.SQL(
            """
            SELECT w.work_id, w.work_kind, w.attempt_count
            FROM investigation.work_items AS w
            CROSS JOIN LATERAL (
                SELECT
                    source.stored_at,
                    source.raw_sha256,
                    source.source_scope
                FROM ingestion.records AS source
                WHERE source.record_id = w.record_id
                  AND (%s::text IS NULL OR source.source_scope = %s)
                LIMIT 1
            ) AS r
            {metadata_join}
            LEFT JOIN ingestion.record_conflicts AS c
              ON w.work_kind = 'conflict'
             AND c.record_id = w.record_id
             AND c.incoming_raw_sha256 = w.payload_sha256
            WHERE w.status = 'pending'
              AND w.available_at <= clock_timestamp()
              {recent_filter}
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
                    CASE WHEN w.work_kind = 'record'
                         THEN r.stored_at
                         ELSE COALESCE(c.detected_at, w.created_at)
                    END
                ) {direction},
                w.created_at {direction},
                w.work_id {direction}
            LIMIT 1
            FOR UPDATE OF w
            """
        ).format(
            metadata_join=metadata_join,
            direction=direction,
            recent_filter=recent_filter,
        ),
        parameters,
    ).fetchone()

def select_alert_allocated_work(connection, *, source_scope=None):
    """Select eligible work; scheduling changes share its transaction."""
    key, turns = _lock(connection, source_scope)
    recent_policy = read_locked_recent_policy(connection, key)
    preferred_alert = turns["worker_alert_next"]

    for alert_only in (preferred_alert, not preferred_alert):
        work = None
        order_turn = None

        if alert_only and recent_policy is not None:
            preferred_recent = recent_policy["worker_recent_next"]

            for use_recent in (preferred_recent, not preferred_recent):
                order_turn = (
                    None if use_recent else "alert_worker_newest_next"
                )

                work = _worker_candidate(
                    connection,
                    source_scope,
                    alert_only=True,
                    newest=(
                        False if use_recent else turns[order_turn]
                    ),
                    recent_since=(
                        recent_policy["recent_since"]
                        if use_recent else None
                    ),
                )

                if work is not None:
                    break
        else:
            order_turn = (
                "alert_worker_newest_next" if alert_only else "worker"
            )
            work = _worker_candidate(
                connection,
                source_scope,
                alert_only=alert_only,
                newest=turns[order_turn],
            )

        if work is not None:
            if order_turn is not None:
                _advance(connection, key, turns, order_turn)

            if alert_only and recent_policy is not None:
                advance_recent_turn(
                    connection, recent_policy, "worker_recent_next",
                )

            _advance(connection, key, turns, "worker_alert_next")
            return work

    return None