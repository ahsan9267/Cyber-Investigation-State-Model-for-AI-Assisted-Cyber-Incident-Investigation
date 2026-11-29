BEGIN;

-- Derived scheduling metadata; original evidence remains unchanged.
-- Python reads the stored document and identifies record_kind == 'alert'.
CREATE TABLE investigation.record_scheduling_metadata (
    record_id TEXT PRIMARY KEY
        REFERENCES ingestion.records(record_id),

    raw_sha256 TEXT NOT NULL
        CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),

    source_scope TEXT NOT NULL,
    stored_at TIMESTAMPTZ NOT NULL,
    is_alert BOOLEAN NOT NULL,

    classified_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX scheduling_metadata_alert_arrival
    ON investigation.record_scheduling_metadata (
        is_alert, stored_at, record_id
    );

CREATE INDEX scheduling_metadata_scope_alert_arrival
    ON investigation.record_scheduling_metadata (
        source_scope, is_alert, stored_at, record_id
    );

GRANT SELECT, INSERT
    ON investigation.record_scheduling_metadata
    TO spine_app;


-- Additional turns for the opt-in alert allocation.
-- Existing scheduling columns and their values remain unchanged.
ALTER TABLE investigation.manager_scheduling_state
    ADD COLUMN record_alert_next BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN worker_alert_next BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN alert_records_newest_next BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN alert_worker_newest_next BOOLEAN NOT NULL DEFAULT TRUE;

GRANT UPDATE (
    record_alert_next,
    worker_alert_next,
    alert_records_newest_next,
    alert_worker_newest_next
)
    ON investigation.manager_scheduling_state
    TO spine_app;

COMMIT;