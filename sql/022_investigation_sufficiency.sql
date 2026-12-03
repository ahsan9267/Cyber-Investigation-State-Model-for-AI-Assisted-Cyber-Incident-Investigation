BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this migration only to spine_step5_dev';
    END IF;
END
$guard$;

CREATE TABLE investigation.investigation_sufficiency_assessments (
    request_id UUID PRIMARY KEY,
    task_id UUID NOT NULL
        REFERENCES investigation.cyber_investigation_states(task_id),
    question_id TEXT NOT NULL
        CHECK (length(question_id) BETWEEN 1 AND 128 AND question_id = btrim(question_id)),
    requirement_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('met', 'unmet', 'unresolved')),
    input_sha256 TEXT NOT NULL CHECK (input_sha256 ~ '^[0-9a-f]{64}$'),
    assessment_document JSON NOT NULL CHECK (json_typeof(assessment_document) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX sufficiency_assessments_by_question
    ON investigation.investigation_sufficiency_assessments (task_id, question_id, created_at);

GRANT SELECT, INSERT ON investigation.investigation_sufficiency_assessments TO spine_step5;

COMMIT;
