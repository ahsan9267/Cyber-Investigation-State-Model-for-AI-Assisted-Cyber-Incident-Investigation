BEGIN;
DO $guard$ BEGIN
 IF current_database()<>'spine_step5_dev' THEN RAISE EXCEPTION 'Apply this migration only to spine_step5_dev'; END IF;
 IF to_regclass('investigation.case_activity') IS NULL THEN RAISE EXCEPTION 'Apply migration 025 first'; END IF;
END $guard$;

CREATE TABLE investigation.analyst_context_events (
 context_id UUID PRIMARY KEY, case_id UUID NOT NULL REFERENCES investigation.cases,
 task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 question_id TEXT NOT NULL, scope_sha256 TEXT NOT NULL CHECK(scope_sha256 ~ '^[0-9a-f]{64}$'),
 operator_name TEXT NOT NULL CHECK(length(operator_name) BETWEEN 1 AND 120),
 action TEXT NOT NULL CHECK(action IN ('assert','revoke')),
 supersedes UUID REFERENCES investigation.analyst_context_events,
 input_sha256 TEXT NOT NULL CHECK(input_sha256 ~ '^[0-9a-f]{64}$'),
 document JSON NOT NULL, recorded_by TEXT NOT NULL DEFAULT session_user,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX analyst_context_case ON investigation.analyst_context_events(case_id,created_at,context_id);
CREATE TABLE investigation.question_priority_plans (
 plan_id UUID PRIMARY KEY, task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 plan_sha256 TEXT NOT NULL CHECK(plan_sha256 ~ '^[0-9a-f]{64}$'), document JSON NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE(task_id,plan_sha256)
);
CREATE TABLE investigation.reasoning_jobs (
 job_id UUID PRIMARY KEY, task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 case_id UUID NOT NULL REFERENCES investigation.cases, case_revision BIGINT NOT NULL,
 context_sha256 TEXT NOT NULL CHECK(context_sha256 ~ '^[0-9a-f]{64}$'),
 input_sha256 TEXT NOT NULL CHECK(input_sha256 ~ '^[0-9a-f]{64}$'), input_document JSON NOT NULL,
 model TEXT NOT NULL CHECK(model='qwen2.5:7b-instruct'),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','running','completed','failed','stale')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 lease_id UUID, lease_until TIMESTAMPTZ, retryable BOOLEAN NOT NULL DEFAULT FALSE,
 available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 error_text TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX reasoning_job_queue ON investigation.reasoning_jobs(status,available_at,created_at);
CREATE INDEX reasoning_job_case ON investigation.reasoning_jobs(case_id,status,lease_until);
CREATE TABLE investigation.reasoning_job_attempts (
 lease_id UUID PRIMARY KEY, job_id UUID NOT NULL REFERENCES investigation.reasoning_jobs,
 attempt_number INTEGER NOT NULL, status TEXT NOT NULL,
 audit JSON, error_text TEXT, started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 finished_at TIMESTAMPTZ, UNIQUE(job_id,attempt_number)
);
CREATE TABLE investigation.reasoning_deliveries (
 delivery_id UUID PRIMARY KEY, task_id UUID NOT NULL REFERENCES investigation.cyber_investigation_states,
 case_id UUID NOT NULL REFERENCES investigation.cases, case_revision BIGINT NOT NULL,
 job_id UUID REFERENCES investigation.reasoning_jobs,
 context_sha256 TEXT NOT NULL CHECK(context_sha256 ~ '^[0-9a-f]{64}$'),
 result_sha256 TEXT NOT NULL CHECK(result_sha256 ~ '^[0-9a-f]{64}$'),
 input_document JSON NOT NULL, result_document JSON NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX reasoning_delivery_task ON investigation.reasoning_deliveries(task_id,created_at DESC);
GRANT SELECT ON investigation.analyst_context_events,investigation.question_priority_plans,
 investigation.reasoning_jobs,investigation.reasoning_job_attempts,investigation.reasoning_deliveries TO spine_step5;
-- The manager checks lifecycle freshness from these read-only notebook inputs.
GRANT SELECT ON investigation.analyst_context_events,investigation.reasoning_deliveries TO spine_app;

CREATE FUNCTION investigation.record_analyst_context(p_id UUID,p_case UUID,p_task UUID,p_question TEXT,
 p_scope TEXT,p_operator TEXT,p_action TEXT,p_supersedes UUID,p_hash TEXT,p_document JSON)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE existing_hash TEXT;
BEGIN
 PERFORM investigation.lock_cyber_investigation_case(p_case);
 SELECT input_sha256 INTO existing_hash FROM investigation.analyst_context_events WHERE context_id=p_id;
 IF FOUND THEN IF existing_hash<>p_hash THEN RAISE EXCEPTION 'Context request identity changed'; END IF; RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM investigation.cyber_investigation_states s JOIN investigation.cases c USING(case_id)
  WHERE s.task_id=p_task AND s.case_id=p_case AND s.case_revision=c.revision AND c.status='active')
 THEN RAISE EXCEPTION 'Analyst context requires a current open case revision'; END IF;
 IF p_action='revoke' AND NOT EXISTS(SELECT 1 FROM investigation.analyst_context_events
  WHERE context_id=p_supersedes AND case_id=p_case AND question_id=p_question AND action='assert')
 THEN RAISE EXCEPTION 'Revocation must target this case and question'; END IF;
 INSERT INTO investigation.analyst_context_events(context_id,case_id,task_id,question_id,scope_sha256,
  operator_name,action,supersedes,input_sha256,document)
 VALUES(p_id,p_case,p_task,p_question,p_scope,p_operator,p_action,p_supersedes,p_hash,p_document);
END $f$;

CREATE FUNCTION investigation.record_question_plan(p_id UUID,p_task UUID,p_hash TEXT,p_document JSON)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE previous_hash TEXT;
BEGIN
 SELECT plan_sha256 INTO previous_hash FROM investigation.question_priority_plans WHERE plan_id=p_id;
 IF FOUND THEN IF previous_hash<>p_hash THEN RAISE EXCEPTION 'Priority plan identity changed'; END IF; RETURN; END IF;
 INSERT INTO investigation.question_priority_plans VALUES(p_id,p_task,p_hash,p_document,clock_timestamp());
END $f$;

CREATE FUNCTION investigation.enqueue_reasoning(p_job UUID,p_task UUID,p_case UUID,p_revision BIGINT,
 p_context TEXT,p_input TEXT,p_document JSON,p_limit INTEGER)
RETURNS TEXT LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE previous_hash TEXT;
BEGIN
 IF p_limit<1 OR p_limit>256 THEN RAISE EXCEPTION 'Invalid queue budget'; END IF;
 PERFORM investigation.lock_cyber_investigation_case(p_case);
 SELECT input_sha256 INTO previous_hash FROM investigation.reasoning_jobs WHERE job_id=p_job;
 IF FOUND THEN IF previous_hash<>p_input THEN RAISE EXCEPTION 'Reasoning delivery identity changed'; END IF; RETURN 'already_queued'; END IF;
 IF NOT EXISTS(SELECT 1 FROM investigation.cyber_investigation_states s JOIN investigation.cases c USING(case_id)
  JOIN investigation.case_activity a USING(case_id) WHERE s.task_id=p_task AND s.case_id=p_case
  AND s.case_revision=p_revision AND c.revision=p_revision AND c.status='active' AND a.phase<>'DORMANT')
 THEN RETURN 'case_not_eligible'; END IF;
 UPDATE investigation.reasoning_jobs SET status='stale',error_text='Superseded before execution',updated_at=clock_timestamp()
 WHERE case_id=p_case AND status='pending' AND (task_id<>p_task OR context_sha256<>p_context);
 PERFORM pg_advisory_xact_lock(hashtextextended('spine.step5.queue-budget',0));
 IF (SELECT count(*) FROM investigation.reasoning_jobs WHERE status IN ('pending','running'))>=p_limit THEN RETURN 'queue_full'; END IF;
 INSERT INTO investigation.reasoning_jobs(job_id,task_id,case_id,case_revision,context_sha256,input_sha256,input_document,model)
 VALUES(p_job,p_task,p_case,p_revision,p_context,p_input,p_document,'qwen2.5:7b-instruct');
 RETURN 'queued';
END $f$;

CREATE FUNCTION investigation.claim_reasoning(p_lease UUID,p_seconds INTEGER,p_attempts INTEGER)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE candidate investigation.reasoning_jobs%ROWTYPE;
BEGIN
 IF p_seconds<30 OR p_seconds>300 OR p_attempts<1 OR p_attempts>3 THEN RAISE EXCEPTION 'Invalid model worker bounds'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('spine.step5.model-budget',0)) THEN RETURN NULL; END IF;
 UPDATE investigation.reasoning_job_attempts SET status='abandoned',finished_at=clock_timestamp(),error_text='Worker lease expired at attempt limit'
 WHERE status='running' AND lease_id IN(SELECT lease_id FROM investigation.reasoning_jobs
  WHERE status='running' AND lease_until<=clock_timestamp() AND attempts>=p_attempts);
 UPDATE investigation.reasoning_jobs SET status='failed',retryable=FALSE,error_text='Attempt budget exhausted',updated_at=clock_timestamp()
 WHERE status='running' AND lease_until<=clock_timestamp() AND attempts>=p_attempts;
 IF EXISTS(SELECT 1 FROM investigation.reasoning_jobs WHERE status='running' AND lease_until>clock_timestamp()) THEN RETURN NULL; END IF;
 FOR candidate IN SELECT * FROM investigation.reasoning_jobs
  WHERE attempts<p_attempts AND ((status='pending') OR (status='failed' AND retryable AND available_at<=clock_timestamp())
   OR (status='running' AND lease_until<=clock_timestamp())) ORDER BY available_at,created_at,job_id LIMIT 32 FOR UPDATE SKIP LOCKED
 LOOP
  IF NOT pg_try_advisory_xact_lock(hashtextextended('spine.step5.modelcase/'||candidate.case_id::TEXT,0)) THEN CONTINUE; END IF;
  IF EXISTS(SELECT 1 FROM investigation.reasoning_jobs WHERE case_id=candidate.case_id AND job_id<>candidate.job_id
   AND status='running' AND lease_until>clock_timestamp()) THEN CONTINUE; END IF;
  IF candidate.lease_id IS NOT NULL THEN
   UPDATE investigation.reasoning_job_attempts SET status='abandoned',finished_at=clock_timestamp(),error_text='Worker lease expired'
    WHERE lease_id=candidate.lease_id AND status='running';
  END IF;
  UPDATE investigation.reasoning_jobs SET status='running',attempts=attempts+1,lease_id=p_lease,
   lease_until=clock_timestamp()+make_interval(secs=>p_seconds),retryable=FALSE,updated_at=clock_timestamp()
   WHERE job_id=candidate.job_id;
  INSERT INTO investigation.reasoning_job_attempts(lease_id,job_id,attempt_number,status)
   VALUES(p_lease,candidate.job_id,candidate.attempts+1,'running');
  RETURN candidate.job_id;
 END LOOP;
 RETURN NULL;
END $f$;

CREATE FUNCTION investigation.finish_reasoning(p_job UUID,p_lease UUID,p_status TEXT,p_error TEXT,p_retry BOOLEAN,
 p_backoff INTEGER,p_audit JSON)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF p_status NOT IN ('completed','failed','stale') OR p_backoff<0 OR p_backoff>300 THEN RAISE EXCEPTION 'Invalid worker outcome'; END IF;
 UPDATE investigation.reasoning_jobs SET status=p_status,error_text=left(p_error,500),retryable=p_retry AND attempts<3,
  available_at=clock_timestamp()+make_interval(secs=>p_backoff),lease_until=NULL,updated_at=clock_timestamp()
 WHERE job_id=p_job AND lease_id=p_lease AND status='running' AND lease_until>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION 'Worker lease is stale or no longer owns this job'; END IF;
 UPDATE investigation.reasoning_job_attempts SET status=p_status,error_text=left(p_error,500),audit=p_audit,
  finished_at=clock_timestamp() WHERE lease_id=p_lease AND status='running';
END $f$;

CREATE FUNCTION investigation.store_reasoning(p_id UUID,p_task UUID,p_case UUID,p_revision BIGINT,p_job UUID,
 p_context TEXT,p_result TEXT,p_input JSON,p_output JSON)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior_hash TEXT;
BEGIN
 PERFORM investigation.lock_cyber_investigation_case(p_case);
 SELECT result_sha256 INTO prior_hash FROM investigation.reasoning_deliveries WHERE delivery_id=p_id;
 IF FOUND THEN IF prior_hash<>p_result THEN RAISE EXCEPTION 'Reasoning result identity changed'; END IF; RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM investigation.cyber_investigation_states s JOIN investigation.cases c USING(case_id)
  JOIN investigation.case_activity a USING(case_id) WHERE s.task_id=p_task AND s.case_id=p_case
  AND s.case_revision=p_revision AND c.revision=p_revision AND c.status='active' AND a.phase<>'DORMANT')
 THEN RAISE EXCEPTION 'Reasoning result targets a superseded, dormant or closed case'; END IF;
 INSERT INTO investigation.reasoning_deliveries VALUES(p_id,p_task,p_case,p_revision,p_job,p_context,p_result,p_input,p_output,clock_timestamp());
END $f$;
REVOKE ALL ON FUNCTION investigation.record_analyst_context(UUID,UUID,UUID,TEXT,TEXT,TEXT,TEXT,UUID,TEXT,JSON),
 investigation.record_question_plan(UUID,UUID,TEXT,JSON),
 investigation.enqueue_reasoning(UUID,UUID,UUID,BIGINT,TEXT,TEXT,JSON,INTEGER),
 investigation.claim_reasoning(UUID,INTEGER,INTEGER),
 investigation.finish_reasoning(UUID,UUID,TEXT,TEXT,BOOLEAN,INTEGER,JSON),
 investigation.store_reasoning(UUID,UUID,UUID,BIGINT,UUID,TEXT,TEXT,JSON,JSON) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION investigation.record_analyst_context(UUID,UUID,UUID,TEXT,TEXT,TEXT,TEXT,UUID,TEXT,JSON),
 investigation.record_question_plan(UUID,UUID,TEXT,JSON),
 investigation.enqueue_reasoning(UUID,UUID,UUID,BIGINT,TEXT,TEXT,JSON,INTEGER),
 investigation.claim_reasoning(UUID,INTEGER,INTEGER),
 investigation.finish_reasoning(UUID,UUID,TEXT,TEXT,BOOLEAN,INTEGER,JSON),
 investigation.store_reasoning(UUID,UUID,UUID,BIGINT,UUID,TEXT,TEXT,JSON,JSON) TO spine_step5;
COMMIT;
