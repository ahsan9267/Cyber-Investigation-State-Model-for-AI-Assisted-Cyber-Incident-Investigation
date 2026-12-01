BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this milestone only to spine_step5_dev';
    END IF;
END
$guard$;

CREATE TABLE investigation.cyber_investigation_states (
    task_id UUID PRIMARY KEY
        REFERENCES investigation.pending_investigation_work(task_id),
    case_id UUID NOT NULL,
    case_revision BIGINT NOT NULL,
    state_schema_version TEXT NOT NULL,
    input_sha256 TEXT NOT NULL CHECK (input_sha256 ~ '^[0-9a-f]{64}$'),
    historical_input JSON NOT NULL CHECK (json_typeof(historical_input) = 'object'),
    state_document JSON NOT NULL CHECK (json_typeof(state_document) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id, case_revision)
        REFERENCES investigation.case_history(case_id, case_revision),
    UNIQUE (case_id, case_revision)
);

-- The worker can read the handoff and its own result. Only this function can
-- write a result or acknowledge a Step 5 task on the worker's behalf.
GRANT USAGE ON SCHEMA ingestion, investigation TO spine_step5;
GRANT SELECT ON
    ingestion.records,
    ingestion.record_conflicts,
    ingestion.file_outcomes,
    ingestion.file_generations,
    ingestion.file_generation_events,
    ingestion.eventlog_outcomes,
    ingestion.eventlog_generations,
    ingestion.eventlog_generation_events,
    investigation.cases,
    investigation.case_history,
    investigation.case_memberships,
    investigation.case_relationships,
    investigation.case_reassessments,
    investigation.evidence_views,
    investigation.routing_decisions,
    investigation.pending_investigation_work,
    investigation.cyber_investigation_states
TO spine_step5;

CREATE FUNCTION investigation.complete_cyber_investigation_state(
    p_task_id UUID,
    p_case_id UUID,
    p_case_revision BIGINT,
    p_input_sha256 TEXT,
    p_historical_input JSON,
    p_state_document JSON
)
RETURNS investigation.cyber_investigation_states
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $complete$
DECLARE
    task investigation.pending_investigation_work%ROWTYPE;
    result investigation.cyber_investigation_states%ROWTYPE;
BEGIN
    SELECT * INTO STRICT task
    FROM investigation.pending_investigation_work
    WHERE task_id = p_task_id
      AND target_component = 'cyber_investigation_state'
    FOR UPDATE;

    IF task.status = 'completed' THEN
        SELECT * INTO STRICT result
        FROM investigation.cyber_investigation_states
        WHERE task_id = p_task_id;
        RETURN result;
    END IF;

    -- Pass identity separately. JSON field extraction decodes escaped nulls
    -- elsewhere in the document, which PostgreSQL text cannot represent.
    IF task.status <> 'pending'
        OR p_case_id IS DISTINCT FROM task.case_id
        OR p_case_revision IS DISTINCT FROM task.case_revision
    THEN
        RAISE EXCEPTION 'Step 5 task status or input identity does not match';
    END IF;

    INSERT INTO investigation.cyber_investigation_states (
        task_id, case_id, case_revision, state_schema_version,
        input_sha256, historical_input, state_document
    ) VALUES (
        task.task_id, task.case_id, task.case_revision,
        'cyber_investigation_state/1',
        p_input_sha256, p_historical_input, p_state_document
    ) RETURNING * INTO result;

    UPDATE investigation.pending_investigation_work
    SET status = 'completed', updated_at = clock_timestamp()
    WHERE task_id = task.task_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Step 5 task acknowledgement did not update a row';
    END IF;

    RETURN result;
END
$complete$;

REVOKE ALL ON FUNCTION investigation.complete_cyber_investigation_state(
    UUID, UUID, BIGINT, TEXT, JSON, JSON
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.complete_cyber_investigation_state(
    UUID, UUID, BIGINT, TEXT, JSON, JSON
) TO spine_step5;

COMMIT;
