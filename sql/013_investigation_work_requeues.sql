BEGIN;

-- Historical requests to retry blocked work.
-- Requeueing never deletes attempts or resets attempt_count.
CREATE TABLE investigation.work_requeues (
    requeue_id UUID PRIMARY KEY,

    work_id UUID NOT NULL
        REFERENCES investigation.work_items(work_id),

    prior_attempt_count INTEGER NOT NULL
        CHECK (prior_attempt_count >= 0),

    reason TEXT NOT NULL
        CHECK (length(btrim(reason)) > 0),

    requested_by TEXT NOT NULL
        CHECK (length(btrim(requested_by)) > 0),

    -- Retain the previous queue state, including its last error.
    prior_state JSON NOT NULL
        CHECK (json_typeof(prior_state) = 'object'),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (work_id, prior_attempt_count)
);

GRANT SELECT, INSERT
    ON investigation.work_requeues
    TO spine_app;

COMMIT;