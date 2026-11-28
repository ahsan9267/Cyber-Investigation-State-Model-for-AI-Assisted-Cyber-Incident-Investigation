BEGIN;

-- Historical consistency assessments of a particular case revision.
-- These are distinct from initial Step 3 routing decisions.
CREATE TABLE investigation.case_reassessments (
    reassessment_id TEXT PRIMARY KEY
        CHECK (reassessment_id ~ '^[0-9a-f]{64}$'),

    case_id UUID NOT NULL,
    case_revision BIGINT NOT NULL
        CHECK (case_revision >= 1),

    assessment_version TEXT NOT NULL
        CHECK (length(btrim(assessment_version)) > 0),

    assessment_kind TEXT NOT NULL
        CHECK (assessment_kind = 'case_consistency'),

    -- Complete active-case context inspected by this assessment.
    snapshot_revision BIGINT NOT NULL
        CHECK (snapshot_revision >= 0),

    snapshot_sha256 TEXT NOT NULL
        CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),

    snapshot_document JSON NOT NULL
        CHECK (json_typeof(snapshot_document) = 'object'),

    snapshot_view_refs JSON NOT NULL
        CHECK (json_typeof(snapshot_view_refs) = 'object'),

    -- Exact additional inputs, including preserved payload conflicts
    -- inspected during the assessment.
    assessment_inputs JSON NOT NULL
        CHECK (json_typeof(assessment_inputs) = 'object'),

    input_sha256 TEXT NOT NULL
        CHECK (input_sha256 ~ '^[0-9a-f]{64}$'),

    assessment_document JSON NOT NULL
        CHECK (json_typeof(assessment_document) = 'object'),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (case_id, case_revision)
        REFERENCES investigation.case_history (
            case_id, case_revision
        ),

    UNIQUE (
        case_id,
        case_revision,
        assessment_version,
        input_sha256
    )
);

CREATE INDEX case_reassessments_history
    ON investigation.case_reassessments (
        case_id, case_revision, created_at
    );

GRANT SELECT, INSERT
    ON investigation.case_reassessments
    TO spine_app;

COMMIT;