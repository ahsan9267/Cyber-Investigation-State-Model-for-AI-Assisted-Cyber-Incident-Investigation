BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply migration 025 only to spine_step5_dev';
    END IF;
    IF to_regclass('ingestion.profile_window_index') IS NULL THEN
        RAISE EXCEPTION 'Apply the accepted Step 6 migration 024 before migration 025';
    END IF;
END
$guard$;

-- Analyst closure remains in cases.status. Investigation activity has an
-- independent revision so pausing work does not rewrite an evidence revision.
CREATE TABLE investigation.case_activity (
    case_id UUID PRIMARY KEY REFERENCES investigation.cases(case_id),
    phase TEXT NOT NULL CHECK (phase IN ('ACTIVE', 'DORMANT', 'REACTIVATED')),
    lifecycle_revision BIGINT NOT NULL CHECK (lifecycle_revision >= 1),
    phase_entered_at TIMESTAMPTZ NOT NULL,
    last_qualifying_alert_at TIMESTAMPTZ NOT NULL,
    last_checked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    reassessment_required BOOLEAN NOT NULL DEFAULT FALSE,
    reassessment_case_revision BIGINT,
    dormancy_basis JSON,
    CHECK (reassessment_required = (reassessment_case_revision IS NOT NULL)),
    CHECK (dormancy_basis IS NULL OR json_typeof(dormancy_basis) = 'object')
);

CREATE TABLE investigation.case_activity_events (
    event_id UUID PRIMARY KEY,
    case_id UUID NOT NULL REFERENCES investigation.case_activity(case_id),
    lifecycle_revision BIGINT NOT NULL CHECK (lifecycle_revision >= 1),
    case_revision BIGINT NOT NULL CHECK (case_revision >= 1),
    from_phase TEXT CHECK (from_phase IN ('ACTIVE', 'DORMANT', 'REACTIVATED')),
    to_phase TEXT NOT NULL CHECK (to_phase IN ('ACTIVE', 'DORMANT', 'REACTIVATED')),
    reason TEXT NOT NULL CHECK (reason IN (
        'initialized', 'inactivity', 'requirements_met',
        'qualifying_alert', 'reassessment_completed'
    )),
    decision_event_id UUID REFERENCES investigation.routing_decisions(decision_event_id),
    details JSON NOT NULL CHECK (json_typeof(details) = 'object'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (case_id, lifecycle_revision),
    CHECK ((reason = 'qualifying_alert') = (decision_event_id IS NOT NULL))
);

CREATE INDEX activity_dormancy_scan
    ON investigation.case_activity (phase, last_qualifying_alert_at, case_id);
CREATE INDEX activity_event_history
    ON investigation.case_activity_events (case_id, lifecycle_revision);

CREATE FUNCTION investigation.initialize_case_activity()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
    at_time TIMESTAMPTZ := clock_timestamp();
BEGIN
    INSERT INTO investigation.case_activity (
        case_id, phase, lifecycle_revision, phase_entered_at, last_qualifying_alert_at
    ) VALUES (NEW.case_id, 'ACTIVE', 1, at_time, at_time);
    INSERT INTO investigation.case_activity_events (
        event_id, case_id, lifecycle_revision, case_revision,
        from_phase, to_phase, reason, details
    ) VALUES (
        NEW.case_id, NEW.case_id, 1, NEW.revision, NULL, 'ACTIVE', 'initialized',
        json_build_object('basis', 'new_case', 'analyst_status', NEW.status,
                          'evidence_revision_changed', FALSE, 'final_output_approved', FALSE)
    );
    RETURN NEW;
END
$body$;

REVOKE ALL ON FUNCTION investigation.initialize_case_activity() FROM PUBLIC;
CREATE TRIGGER case_activity_after_insert
AFTER INSERT ON investigation.cases
FOR EACH ROW EXECUTE FUNCTION investigation.initialize_case_activity();

-- Existing cases, histories, states, receipts and assessments are preserved.
-- Use the migration time conservatively for inactivity, rather than assuming
-- that an old source timestamp proves recent collection has been idle.
INSERT INTO investigation.case_activity (
    case_id, phase, lifecycle_revision, phase_entered_at, last_qualifying_alert_at
) SELECT case_id, 'ACTIVE', 1, clock_timestamp(), clock_timestamp()
  FROM investigation.cases;

INSERT INTO investigation.case_activity_events (
    event_id, case_id, lifecycle_revision, case_revision,
    from_phase, to_phase, reason, details
) SELECT c.case_id, c.case_id, 1, c.revision, NULL, 'ACTIVE', 'initialized',
         json_build_object('basis', 'migration_025_backfill',
                           'analyst_status', c.status,
                           'evidence_revision_changed', FALSE,
                           'historical_state_recomputed', FALSE,
                           'final_output_approved', FALSE)
  FROM investigation.cases c;

GRANT SELECT ON investigation.case_activity, investigation.case_activity_events
    TO spine_app, spine_step5;
GRANT INSERT ON investigation.case_activity_events TO spine_app;
GRANT UPDATE (phase, lifecycle_revision, phase_entered_at, last_qualifying_alert_at,
              last_checked_at, reassessment_required, reassessment_case_revision, dormancy_basis)
    ON investigation.case_activity TO spine_app;
GRANT SELECT ON investigation.cyber_investigation_states,
    investigation.investigation_sufficiency_assessments,
    investigation.investigation_search_results TO spine_app;
GRANT EXECUTE ON FUNCTION investigation.lock_cyber_investigation_case(UUID) TO spine_app;

-- The worker may acknowledge a completed current revision, but cannot mark a
-- case dormant, close it or approve sufficient output.
CREATE FUNCTION investigation.lock_case_activity(p_case_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
    PERFORM revision FROM investigation.routing_state WHERE singleton_id = 1 FOR UPDATE;
    PERFORM investigation.lock_cyber_investigation_case(p_case_id);
    PERFORM case_id FROM investigation.cases WHERE case_id = p_case_id FOR UPDATE;
    PERFORM case_id FROM investigation.case_activity WHERE case_id = p_case_id FOR UPDATE;
END
$body$;
REVOKE ALL ON FUNCTION investigation.lock_case_activity(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.lock_case_activity(UUID) TO spine_app, spine_step5;

CREATE FUNCTION investigation.acknowledge_case_reactivation(
    p_case_id UUID, p_case_revision BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
    activity investigation.case_activity;
    current_status TEXT;
    current_revision BIGINT;
    completed_task UUID;
    event_uuid UUID;
BEGIN
    PERFORM revision FROM investigation.routing_state WHERE singleton_id = 1 FOR UPDATE;
    PERFORM investigation.lock_cyber_investigation_case(p_case_id);
    SELECT status, revision INTO current_status, current_revision
      FROM investigation.cases WHERE case_id = p_case_id FOR UPDATE;
    IF current_status IS DISTINCT FROM 'active' OR current_revision IS DISTINCT FROM p_case_revision THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO activity FROM investigation.case_activity WHERE case_id = p_case_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Missing case activity; migration 025 is required'; END IF;
    IF activity.phase <> 'REACTIVATED' THEN RETURN FALSE; END IF;
    SELECT s.task_id INTO completed_task
      FROM investigation.cyber_investigation_states s
      JOIN investigation.pending_investigation_work t USING (task_id)
      WHERE s.case_id = p_case_id AND s.case_revision = p_case_revision
        AND t.status = 'completed' AND s.state_schema_version = 'cyber_investigation_state/2';
    IF completed_task IS NULL OR EXISTS (
        SELECT 1 FROM investigation.pending_investigation_work
        WHERE case_id = p_case_id AND case_revision <= p_case_revision AND status <> 'completed'
    ) THEN RETURN FALSE; END IF;
    -- At least one saved assessment is required where the state declares
    -- requirement-bearing questions. The Python caller also checks exact
    -- fresh requirement deliveries; no 'met' or final-release claim is made.
    IF EXISTS (
        SELECT 1 FROM investigation.cyber_investigation_states s,
             json_array_elements(s.state_document->'questions') q
        WHERE s.task_id = completed_task AND (q->>'profile' IS NOT NULL OR q->'search_scope' IS NOT NULL)
    ) AND NOT EXISTS (
        SELECT 1 FROM investigation.investigation_sufficiency_assessments WHERE task_id = completed_task
    ) THEN RETURN FALSE; END IF;
    event_uuid := md5(p_case_id::TEXT || '/activity/' || (activity.lifecycle_revision + 1)::TEXT)::UUID;
    UPDATE investigation.case_activity
      SET phase = 'ACTIVE', lifecycle_revision = activity.lifecycle_revision + 1,
          phase_entered_at = clock_timestamp(), reassessment_required = FALSE,
          reassessment_case_revision = NULL, dormancy_basis = NULL
      WHERE case_id = p_case_id;
    INSERT INTO investigation.case_activity_events (
        event_id, case_id, lifecycle_revision, case_revision,
        from_phase, to_phase, reason, details
    ) VALUES (
        event_uuid, p_case_id, activity.lifecycle_revision + 1, p_case_revision,
        'REACTIVATED', 'ACTIVE', 'reassessment_completed',
        json_build_object('task_id', completed_task, 'final_output_approved', FALSE,
                          'sufficiency_established_by_transition', FALSE)
    );
    RETURN TRUE;
END
$body$;
REVOKE ALL ON FUNCTION investigation.acknowledge_case_reactivation(UUID, BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.acknowledge_case_reactivation(UUID, BIGINT) TO spine_step5;

COMMIT;
