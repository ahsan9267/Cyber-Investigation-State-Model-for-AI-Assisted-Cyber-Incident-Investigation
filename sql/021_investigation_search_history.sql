BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this migration only to spine_step5_dev';
    END IF;
END
$guard$;

CREATE FUNCTION investigation.lock_cyber_investigation_case(p_case_id UUID)
RETURNS VOID
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $lock$
BEGIN
    -- Reads following a wait must see what the previous holder committed.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Step 5 case writes require READ COMMITTED isolation';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended('spine.step5.case/' || p_case_id::TEXT, 0)
    );
END
$lock$;

REVOKE ALL ON FUNCTION investigation.lock_cyber_investigation_case(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.lock_cyber_investigation_case(UUID) TO spine_step5;

ALTER FUNCTION investigation.record_investigation_search_result(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) RENAME TO record_investigation_search_result_unlocked;

REVOKE ALL ON FUNCTION investigation.record_investigation_search_result_unlocked(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) FROM PUBLIC, spine_step5;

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
    source_case_id UUID;
    source_revision BIGINT;
BEGIN
    SELECT state.case_id, state.case_revision
    INTO source_case_id, source_revision
    FROM investigation.cyber_investigation_states AS state
    WHERE state.task_id = p_task_id
      AND state.state_schema_version = 'cyber_investigation_state/2';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Search result requires a completed Step 5 v2 state';
    END IF;

    PERFORM investigation.lock_cyber_investigation_case(source_case_id);

    -- The original function verifies identity for an existing request ID.
    IF NOT EXISTS (
        SELECT 1 FROM investigation.investigation_search_results
        WHERE request_id = p_request_id
    ) AND EXISTS (
        SELECT 1 FROM investigation.cyber_investigation_states
        WHERE case_id = source_case_id AND case_revision > source_revision
    ) THEN
        RAISE EXCEPTION 'Search result targets a superseded Step 5 revision. Retry against the current question scope';
    END IF;

    RETURN investigation.record_investigation_search_result_unlocked(
        p_request_id, p_task_id, p_question_id, p_outcome, p_result_sha256, p_result_document
    );
END
$record$;

REVOKE ALL ON FUNCTION investigation.record_investigation_search_result(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.record_investigation_search_result(
    UUID, UUID, TEXT, TEXT, TEXT, JSON
) TO spine_step5;

ALTER FUNCTION investigation.complete_cyber_investigation_state_v2(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) RENAME TO complete_cyber_investigation_state_v2_unlocked;

REVOKE ALL ON FUNCTION investigation.complete_cyber_investigation_state_v2_unlocked(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) FROM PUBLIC, spine_step5;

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
BEGIN
    PERFORM investigation.lock_cyber_investigation_case(p_case_id);
    RETURN investigation.complete_cyber_investigation_state_v2_unlocked(
        p_task_id, p_case_id, p_case_revision, p_predecessor_task_id,
        p_predecessor_input_sha256, p_input_sha256, p_historical_input, p_state_document
    );
END
$complete$;

REVOKE ALL ON FUNCTION investigation.complete_cyber_investigation_state_v2(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.complete_cyber_investigation_state_v2(
    UUID, UUID, BIGINT, UUID, TEXT, TEXT, JSON, JSON
) TO spine_step5;

COMMIT;
