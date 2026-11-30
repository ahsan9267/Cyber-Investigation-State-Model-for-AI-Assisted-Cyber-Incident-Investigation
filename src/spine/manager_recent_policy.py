"""Persistent recent-alert boundaries and transactional scheduling turns."""

from datetime import datetime, timezone

from psycopg import sql

from spine.manager_scheduling import lock_schedule
from spine.manager_views import require_transaction


_TURN_COLUMNS = {
    "records_recent_next",
    "worker_recent_next",
}


def parse_recent_since(value):
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("Recent boundary must be trimmed timestamp text")

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Invalid recent-alert timestamp") from error

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Recent boundary requires an explicit timezone")

    return parsed.astimezone(timezone.utc)


def read_locked_recent_policy(connection, scope_key):
    require_transaction(connection)
    available = connection.execute(
        """
        SELECT to_regclass('investigation.recent_alert_policy')
            IS NOT NULL
        """
    ).fetchone()[0]

    if not available:
        return None

    row = connection.execute(
        """
        SELECT recent_since, records_recent_next, worker_recent_next
        FROM investigation.recent_alert_policy
        WHERE scope_key = %s
        FOR UPDATE
        """,
        (scope_key,),
    ).fetchone()

    if row is None:
        return None

    return {
        "scope_key": scope_key,
        "recent_since": row[0].astimezone(timezone.utc),
        "records_recent_next": row[1],
        "worker_recent_next": row[2],
    }


def configure_recent_alert_policy(
    connection, *, source_scope=None, recent_since
):
    """Create a boundary once; repeat configuration preserves its turns."""
    if (
        not isinstance(recent_since, datetime)
        or recent_since.tzinfo is None
        or recent_since.utcoffset() is None
    ):
        raise ValueError("Recent boundary must be timezone-aware")

    recent_since = recent_since.astimezone(timezone.utc)

    with connection.transaction():
        # Keep routing -> scheduling -> recent-policy lock ordering.
        key, _ = lock_schedule(connection, source_scope)

        connection.execute(
            """
            INSERT INTO investigation.recent_alert_policy (
                scope_key, recent_since
            )
            VALUES (%s, %s)
            ON CONFLICT (scope_key) DO NOTHING
            """,
            (key, recent_since),
        )

        policy = read_locked_recent_policy(connection, key)

        if policy is None:
            raise RuntimeError("Recent-alert policy is missing")

        if policy["recent_since"] != recent_since:
            raise ValueError(
                "This scope already has a different recent boundary; "
                "refusing to move it"
            )

        return policy


def advance_recent_turn(connection, policy, name):
    require_transaction(connection)

    if name not in _TURN_COLUMNS:
        raise ValueError("Unsupported recent scheduling turn")

    previous = policy[name]

    if type(previous) is not bool:
        raise ValueError("Scheduling turn must be a boolean")

    row = connection.execute(
        sql.SQL(
            """
            UPDATE investigation.recent_alert_policy
            SET {column} = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE scope_key = %s
              AND {column} = %s
            RETURNING scope_key
            """
        ).format(column=sql.Identifier(name)),
        (not previous, policy["scope_key"], previous),
    ).fetchone()

    if row is None:
        raise RuntimeError("Recent scheduling turn changed unexpectedly")

    policy[name] = not previous