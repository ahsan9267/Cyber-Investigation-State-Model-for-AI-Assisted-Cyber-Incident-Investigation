BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this migration only to spine_step5_dev';
    END IF;
END
$guard$;

CREATE TABLE investigation.investigation_search_results (
    request_id UUID PRIMARY KEY,
    task_id UUID NOT NULL
        REFERENCES investigation.cyber_investigation_states(task_id),
    question_id TEXT NOT NULL
        CHECK (length(question_id) BETWEEN 1 AND 128 AND question_id = btrim(question_id)),
    outcome TEXT NOT NULL
        CHECK (outcome IN ('found', 'no_results', 'missing_telemetry', 'failed')),
    result_sha256 TEXT NOT NULL CHECK (result_sha256 ~ '^[0-9a-f]{64}$'),
    result_document JSON NOT NULL CHECK (json_typeof(result_document) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX investigation_search_results_by_question
    ON investigation.investigation_search_results (task_id, question_id, created_at);

CREATE FUNCTION investigation.record_investigation_search_result(
    p_request_id UUID,
    p_task_id UUID,
    p_question_id TEXT,
    p_outcome TEXT,
    p_result_sha256 TEXT,
    p_result_document JSON
)
RETURNS investigation.investigation_search_results
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $record$
DECLARE
    result investigation.investigation_search_results%ROWTYPE;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM investigation.cyber_investigation_states AS state
        JOIN investigation.pending_investigation_work AS task USING (task_id)
        WHERE state.task_id = p_task_id
          AND state.state_schema_version = 'cyber_investigation_state/2'
          AND task.target_component = 'cyber_investigation_state'
          AND task.status = 'completed'
    ) THEN
        RAISE EXCEPTION 'Search result requires a completed Step 5 v2 state';
    END IF;

    INSERT INTO investigation.investigation_search_results (
        request_id, task_id, question_id, outcome, result_sha256, result_document
    ) VALUES (
        p_request_id, p_task_id, p_question_id, p_outcome, p_result_sha256, p_result_document
    )
    ON CONFLICT (request_id) DO NOTHING
    RETURNING * INTO result;

    IF FOUND THEN
        RETURN result;
    END IF;

    SELECT * INTO STRICT result
    FROM investigation.investigation_search_results
    WHERE request_id = p_request_id;

    IF p_task_id IS DISTINCT FROM result.task_id
        OR p_question_id IS DISTINCT FROM result.question_id
        OR p_outcome IS DISTINCT FROM result.outcome
        OR p_result_sha256 IS DISTINCT FROM result.result_sha256
    THEN
        RAISE EXCEPTION 'Search request ID already has a different result';
    END IF;

    RETURN result;
END
$record$;

GRANT SELECT ON investigation.investigation_search_results TO spine_step5;
REVOKE ALL ON FUNCTION investigation.record_investigation_search_result(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.record_investigation_search_result(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) TO spine_step5;

COMMIT;
