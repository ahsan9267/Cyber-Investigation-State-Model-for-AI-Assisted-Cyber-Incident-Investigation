BEGIN;

CREATE TABLE investigation.recent_alert_policy (
    scope_key TEXT PRIMARY KEY
        REFERENCES investigation.manager_scheduling_state(scope_key),

    recent_since TIMESTAMPTZ NOT NULL,

    records_recent_next BOOLEAN NOT NULL DEFAULT TRUE,
    worker_recent_next BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

GRANT SELECT, INSERT
    ON investigation.recent_alert_policy
    TO spine_app;

-- The application can advance turns, but cannot move an existing boundary.
GRANT UPDATE (
    records_recent_next,
    worker_recent_next,
    updated_at
)
    ON investigation.recent_alert_policy
    TO spine_app;

COMMIT;