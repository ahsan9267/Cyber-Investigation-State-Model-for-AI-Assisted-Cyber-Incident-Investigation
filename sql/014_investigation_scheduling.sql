BEGIN;

-- Independent scheduling state; does not advance the routing revision.
-- Empty scope_key represents a manager operating across all source scopes.
CREATE TABLE investigation.manager_scheduling_state (
    scope_key TEXT PRIMARY KEY,

    records_newest_next BOOLEAN NOT NULL DEFAULT TRUE,
    conflicts_newest_next BOOLEAN NOT NULL DEFAULT TRUE,
    worker_newest_next BOOLEAN NOT NULL DEFAULT TRUE,

    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT manager_scheduling_scope_trimmed
        CHECK (scope_key = btrim(scope_key))
);

INSERT INTO investigation.manager_scheduling_state (scope_key)
VALUES ('');

GRANT SELECT, INSERT
    ON investigation.manager_scheduling_state
    TO spine_app;

GRANT UPDATE (
    records_newest_next,
    conflicts_newest_next,
    worker_newest_next,
    updated_at
)
    ON investigation.manager_scheduling_state
    TO spine_app;

-- Support oldest/newest discovery across the whole database.
CREATE INDEX records_manager_arrival
    ON ingestion.records (stored_at, record_id);

-- Support discovery restricted to one source scope.
CREATE INDEX records_manager_scope_arrival
    ON ingestion.records (source_scope, stored_at, record_id);

CREATE INDEX conflicts_manager_arrival
    ON ingestion.record_conflicts (
        detected_at,
        record_id,
        incoming_raw_sha256
    );

COMMIT;