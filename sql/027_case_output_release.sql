BEGIN;
DO $guard$ BEGIN
 IF current_database()<>'spine_step5_dev' THEN RAISE EXCEPTION 'Apply this migration only to spine_step5_dev'; END IF;
 IF to_regclass('investigation.reasoning_deliveries') IS NULL THEN RAISE EXCEPTION 'Apply migration 026 first'; END IF;
END $guard$;

CREATE TABLE investigation.case_output_policies (
 selection_id UUID PRIMARY KEY,
 case_id UUID NOT NULL REFERENCES investigation.cases,
 task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 case_revision BIGINT NOT NULL,
 policy_sha256 TEXT NOT NULL CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
 policy_document JSON NOT NULL,
 operator_name TEXT NOT NULL CHECK(length(operator_name) BETWEEN 1 AND 120),
 reference TEXT NOT NULL CHECK(length(reference) BETWEEN 1 AND 1000),
 recorded_by TEXT NOT NULL DEFAULT session_user,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX case_output_policy_history ON investigation.case_output_policies(case_id,created_at DESC,selection_id);
CREATE TABLE investigation.case_release_decisions (
 decision_id UUID PRIMARY KEY,
 case_id UUID NOT NULL REFERENCES investigation.cases,
 task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 case_revision BIGINT NOT NULL,
 policy_sha256 TEXT NOT NULL CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
 context_sha256 TEXT NOT NULL CHECK(context_sha256 ~ '^[0-9a-f]{64}$'),
 result_sha256 TEXT NOT NULL CHECK(result_sha256 ~ '^[0-9a-f]{64}$'),
 status TEXT NOT NULL CHECK(status IN ('sufficient','insufficient')),
 decision_document JSON NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX case_release_history ON investigation.case_release_decisions(task_id,created_at DESC,decision_id);
GRANT SELECT ON investigation.case_output_policies,investigation.case_release_decisions TO spine_step5,spine_app;

CREATE FUNCTION investigation.select_output_policy(p_id UUID,p_task UUID,p_case UUID,p_revision BIGINT,
 p_hash TEXT,p_policy JSON,p_operator TEXT,p_reference TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE old investigation.case_output_policies%ROWTYPE;
BEGIN
 PERFORM investigation.lock_cyber_investigation_case(p_case);
 SELECT * INTO old FROM investigation.case_output_policies WHERE selection_id=p_id;
 IF FOUND THEN
  IF (old.task_id,old.case_id,old.case_revision,old.policy_sha256,old.operator_name,old.reference)
    IS DISTINCT FROM (p_task,p_case,p_revision,p_hash,p_operator,p_reference)
   OR old.policy_document::text<>p_policy::text THEN RAISE EXCEPTION 'Output policy selection identity changed'; END IF;
  RETURN;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM investigation.cyber_investigation_states s JOIN investigation.cases c USING(case_id)
  WHERE s.task_id=p_task AND s.case_id=p_case AND s.case_revision=p_revision AND c.revision=p_revision AND c.status='active')
 THEN RAISE EXCEPTION 'Output policy selection requires the current open revision'; END IF;
 IF octet_length(p_policy::text)>65536 THEN RAISE EXCEPTION 'Output policy exceeds its budget'; END IF;
 INSERT INTO investigation.case_output_policies(selection_id,case_id,task_id,case_revision,policy_sha256,policy_document,operator_name,reference)
 VALUES(p_id,p_case,p_task,p_revision,p_hash,p_policy,p_operator,p_reference);
END $f$;

CREATE FUNCTION investigation.store_case_release(p_id UUID,p_task UUID,p_case UUID,p_revision BIGINT,
 p_policy TEXT,p_context TEXT,p_result TEXT,p_status TEXT,p_document JSON)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE old investigation.case_release_decisions%ROWTYPE;
BEGIN
 PERFORM investigation.lock_cyber_investigation_case(p_case);
 SELECT * INTO old FROM investigation.case_release_decisions WHERE decision_id=p_id;
 IF FOUND THEN
  IF (old.task_id,old.case_id,old.case_revision,old.policy_sha256,old.context_sha256,old.result_sha256,old.status)
    IS DISTINCT FROM (p_task,p_case,p_revision,p_policy,p_context,p_result,p_status)
   OR old.decision_document::text<>p_document::text THEN RAISE EXCEPTION 'Case release delivery identity changed'; END IF;
  RETURN;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM investigation.cyber_investigation_states s JOIN investigation.pending_investigation_work t ON t.task_id=s.task_id
  JOIN investigation.cases c ON c.case_id=s.case_id WHERE s.task_id=p_task AND s.case_id=p_case AND s.case_revision=p_revision
  AND c.revision=p_revision AND c.status='active' AND t.status='completed')
 THEN RAISE EXCEPTION 'Case release requires a completed current open revision'; END IF;
 INSERT INTO investigation.case_release_decisions(decision_id,case_id,task_id,case_revision,policy_sha256,context_sha256,result_sha256,status,decision_document)
 VALUES(p_id,p_case,p_task,p_revision,p_policy,p_context,p_result,p_status,p_document);
END $f$;
REVOKE ALL ON FUNCTION investigation.select_output_policy(UUID,UUID,UUID,BIGINT,TEXT,JSON,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION investigation.store_case_release(UUID,UUID,UUID,BIGINT,TEXT,TEXT,TEXT,TEXT,JSON) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.select_output_policy(UUID,UUID,UUID,BIGINT,TEXT,JSON,TEXT,TEXT) TO spine_step5;
GRANT EXECUTE ON FUNCTION investigation.store_case_release(UUID,UUID,UUID,BIGINT,TEXT,TEXT,TEXT,TEXT,JSON) TO spine_step5;
COMMIT;
