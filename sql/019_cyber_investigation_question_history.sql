BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this migration only to spine_step5_dev';
    END IF;
END
$guard$;

ALTER TABLE investigation.cyber_investigation_states
    ADD COLUMN predecessor_task_id UUID
        REFERENCES investigation.cyber_investigation_states(task_id);

CREATE FUNCTION investigation.complete_cyber_investigation_state_v2(
    p_task_id UUID,
    p_case_id UUID,
    p_case_revision BIGINT,
    p_predecessor_task_id UUID,
    p_predecessor_input_sha256 TEXT,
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
    previous_task_id UUID;
    previous_status TEXT;
    previous_hash TEXT;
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

    IF task.status <> 'pending'
        OR p_case_id IS DISTINCT FROM task.case_id
        OR p_case_revision IS DISTINCT FROM task.case_revision
    THEN
        RAISE EXCEPTION 'Step 5 task status or input identity does not match';
    END IF;

    SELECT previous.task_id, previous.status, state.input_sha256
    INTO previous_task_id, previous_status, previous_hash
    FROM investigation.pending_investigation_work AS previous
    LEFT JOIN investigation.cyber_investigation_states AS state USING (task_id)
    WHERE previous.case_id = task.case_id
      AND previous.case_revision < task.case_revision
      AND previous.target_component = 'cyber_investigation_state'
    ORDER BY previous.case_revision DESC
    LIMIT 1;

    IF previous_task_id IS DISTINCT FROM p_predecessor_task_id
        OR previous_hash IS DISTINCT FROM p_predecessor_input_sha256
        OR (previous_task_id IS NOT NULL AND
            (previous_status IS DISTINCT FROM 'completed' OR previous_hash IS NULL))
    THEN
        RAISE EXCEPTION 'Step 5 predecessor is incomplete or does not match';
    END IF;

    INSERT INTO investigation.cyber_investigation_states (
        task_id, case_id, case_revision, state_schema_version,
        input_sha256, historical_input, state_document, predecessor_task_id
    ) VALUES (
        task.task_id, task.case_id, task.case_revision, 'cyber_investigation_state/2',
        p_input_sha256, p_historical_input, p_state_document, previous_task_id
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

REVOKE ALL ON FUNCTION investigation.complete_cyber_investigation_state_v2(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.complete_cyber_investigation_state_v2(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) TO spine_step5;
REVOKE EXECUTE ON FUNCTION investigation.complete_cyber_investigation_state(
    UUID, UUID, BIGINT, TEXT, JSON, JSON
) FROM spine_step5;

COMMIT;
