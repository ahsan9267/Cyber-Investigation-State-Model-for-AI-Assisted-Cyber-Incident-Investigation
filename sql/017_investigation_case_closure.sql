BEGIN;

CREATE TABLE investigation.case_closure_requests (
    request_id UUID PRIMARY KEY,

    case_id UUID NOT NULL
        REFERENCES investigation.cases(case_id),

    expected_case_revision BIGINT NOT NULL
        CHECK (expected_case_revision >= 1),

    closed_case_revision BIGINT NOT NULL,

    caller_label TEXT NOT NULL
        CHECK (length(btrim(caller_label)) BETWEEN 1 AND 200),

    reason TEXT NOT NULL
        CHECK (length(btrim(reason)) BETWEEN 1 AND 4000),

    actor_identity_basis TEXT NOT NULL DEFAULT 'self_reported'
        CHECK (actor_identity_basis = 'self_reported'),

    history_id UUID NOT NULL UNIQUE
        REFERENCES investigation.case_history(history_id)
        DEFERRABLE INITIALLY DEFERRED,

    closed_at TIMESTAMPTZ NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CHECK (closed_case_revision = expected_case_revision + 1),

    UNIQUE (case_id, closed_case_revision)
);

ALTER TABLE investigation.case_history
    ALTER COLUMN work_id DROP NOT NULL;

ALTER TABLE investigation.case_history
    ADD COLUMN closure_request_id UUID UNIQUE
        REFERENCES investigation.case_closure_requests(request_id)
        DEFERRABLE INITIALLY DEFERRED;

-- Each history entry has exactly one origin.
-- Existing record/conflict history retains its work ID.
ALTER TABLE investigation.case_history
    ADD CONSTRAINT case_history_origin CHECK (
        (
            work_id IS NOT NULL
            AND closure_request_id IS NULL
        )
        OR
        (
            work_id IS NULL
            AND closure_request_id IS NOT NULL
            AND event_type = 'case_closed'
        )
    );

GRANT SELECT, INSERT
    ON investigation.case_closure_requests
    TO spine_app;

GRANT UPDATE (status, closed_at)
    ON investigation.cases
    TO spine_app;

COMMIT;