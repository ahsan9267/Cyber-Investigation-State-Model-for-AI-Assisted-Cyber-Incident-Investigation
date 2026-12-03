BEGIN;
SET LOCAL lock_timeout = '5s';
DO $guard$ BEGIN
 IF current_database() <> 'spine_step5_dev' THEN
  RAISE EXCEPTION 'Apply only to spine_step5_dev';
 END IF;
END $guard$;

CREATE TABLE ingestion.profile_window_index (
 record_id TEXT PRIMARY KEY REFERENCES ingestion.records(record_id),
 collector TEXT NOT NULL, source_scope TEXT NOT NULL,
 host_name TEXT, interface_name TEXT, event_time_utc TIMESTAMPTZ NOT NULL
);
CREATE INDEX profile_host_window ON ingestion.profile_window_index
 (collector,source_scope,host_name,event_time_utc,record_id);
CREATE INDEX profile_sensor_window ON ingestion.profile_window_index
 (collector,source_scope,interface_name,event_time_utc,record_id);

CREATE FUNCTION ingestion.project_profile_window(p_document JSON)
RETURNS TABLE(host_name TEXT,interface_name TEXT,event_time_utc TIMESTAMPTZ)
LANGUAGE plpgsql STABLE STRICT SET search_path = pg_catalog,pg_temp AS $body$
DECLARE projected JSONB; stamp TEXT;
BEGIN
 -- Only this disposable projection decodes NULs; preserved documents never change.
 projected := regexp_replace(p_document::text,
  $pattern$(?<!\\)((?:\\\\)*)\\u0000$pattern$,
  $replacement$\1$replacement$ || chr(65533),'g')::jsonb;
 IF projected->>'collector' NOT IN ('wazuh_alerts','suricata_eve','sysmon_eventlog') THEN RETURN; END IF;
 host_name := projected#>>'{host,name}';
 interface_name := projected#>>'{attributes,network,interface}';
 stamp := projected#>>'{event_time,utc}';
 IF stamp IS NULL OR stamp !~
  '^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]00:?00)$'
 THEN RETURN; END IF;
 BEGIN
  event_time_utc := regexp_replace(stamp,$fraction$(\.[0-9]{6})[0-9]+$fraction$,$replacement$\1$replacement$)::timestamptz;
 EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow THEN RETURN;
 END;
 RETURN NEXT;
END $body$;
CREATE FUNCTION ingestion.index_profile_window()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 INSERT INTO ingestion.profile_window_index
 SELECT NEW.record_id,NEW.collector,NEW.source_scope,p.*
 FROM ingestion.project_profile_window(NEW.document) p;
 RETURN NEW;
END $body$;
CREATE TRIGGER profile_window_after_insert AFTER INSERT ON ingestion.records
 FOR EACH ROW EXECUTE FUNCTION ingestion.index_profile_window();
INSERT INTO ingestion.profile_window_index
 SELECT r.record_id,r.collector,r.source_scope,p.* FROM ingestion.records r
 CROSS JOIN LATERAL ingestion.project_profile_window(r.document) p;
REVOKE ALL ON FUNCTION ingestion.project_profile_window(JSON) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.index_profile_window() FROM PUBLIC;
GRANT SELECT ON ingestion.profile_window_index TO spine_step5;

CREATE TABLE ingestion.acquisition_artifacts (
 artifact_id TEXT PRIMARY KEY CHECK(artifact_id ~ '^[0-9a-f]{64}$'),
 collector_id TEXT NOT NULL, kind TEXT NOT NULL,
 host_name TEXT, sensor_id TEXT, source_scope TEXT NOT NULL,
 start_utc TIMESTAMPTZ NOT NULL, end_utc TIMESTAMPTZ NOT NULL CHECK(end_utc>=start_utc),
 raw_text TEXT NOT NULL, raw_sha256 TEXT NOT NULL CHECK(raw_sha256 ~ '^[0-9a-f]{64}$'),
 auth_tag TEXT NOT NULL CHECK(auth_tag ~ '^[0-9a-f]{64}$'),
 stored_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX acquisition_artifact_window ON ingestion.acquisition_artifacts
 (source_scope,kind,start_utc,end_utc,artifact_id);
CREATE TABLE ingestion.acquisition_artifact_conflicts (
 artifact_id TEXT NOT NULL REFERENCES ingestion.acquisition_artifacts(artifact_id),
 incoming_sha256 TEXT NOT NULL, raw_text TEXT NOT NULL, auth_tag TEXT NOT NULL,
 detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(artifact_id,incoming_sha256)
);
GRANT SELECT,INSERT ON ingestion.acquisition_artifacts,ingestion.acquisition_artifact_conflicts TO spine_app;
GRANT SELECT ON ingestion.acquisition_artifacts,ingestion.acquisition_artifact_conflicts TO spine_step5;
COMMIT;
