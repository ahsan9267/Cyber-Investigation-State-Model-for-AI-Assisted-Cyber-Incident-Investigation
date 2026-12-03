BEGIN;
SET LOCAL lock_timeout = '5s';

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply this migration only to spine_step5_dev';
    END IF;
END
$guard$;

CREATE TABLE ingestion.sysmon_network_window_index (
    record_id TEXT PRIMARY KEY REFERENCES ingestion.records(record_id),
    source_scope TEXT NOT NULL,
    host_name TEXT NOT NULL,
    event_time_utc TIMESTAMPTZ NOT NULL
);

CREATE INDEX sysmon_network_event_window
    ON ingestion.sysmon_network_window_index (source_scope, host_name, event_time_utc, record_id);

CREATE FUNCTION ingestion.project_sysmon_network_window(p_document JSON)
RETURNS TABLE (host_name TEXT, event_time_utc TIMESTAMPTZ)
LANGUAGE plpgsql STABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $projection$
DECLARE
    projected JSONB;
    stamp TEXT;
BEGIN
    -- PostgreSQL field access cannot decode an escaped NUL anywhere in a
    -- JSON document. Replace actual NUL escapes only in this temporary
    -- projection, keeping literal backslashes and the stored evidence intact.
    IF strpos(p_document::text, $nul$\u0000$nul$) > 0 THEN
        projected := regexp_replace(
            p_document::text,
            $pattern$(?<!\\)((?:\\\\)*)\\u0000$pattern$,
            $replacement$\1$replacement$ || chr(65533), 'g'
        )::jsonb;
    ELSE
        projected := p_document::jsonb;
    END IF;

    IF projected->>'source' IS DISTINCT FROM 'sysmon'
        OR projected#>>'{event,code}' IS DISTINCT FROM '3'
        OR jsonb_typeof(projected#>'{host,name}') IS DISTINCT FROM 'string'
    THEN
        RETURN;
    END IF;
    host_name := projected#>>'{host,name}';
    stamp := projected#>>'{event_time,utc}';
    IF btrim(host_name) = '' OR stamp IS NULL OR stamp !~
        '^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]00:?00)$'
    THEN
        RETURN;
    END IF;

    -- Match Python's datetime parsing. Truncate excess digits before
    -- casting so PostgreSQL cannot round an event onto a window boundary.
    BEGIN
        event_time_utc := regexp_replace(
            stamp, $fraction$(\.[0-9]{6})[0-9]+$fraction$, $replacement$\1$replacement$
        )::timestamptz;
    EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow THEN
        RETURN;
    END;
    RETURN NEXT;
END
$projection$;

CREATE FUNCTION ingestion.index_sysmon_network_window()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $trigger$
BEGIN
    INSERT INTO ingestion.sysmon_network_window_index (record_id, source_scope, host_name, event_time_utc)
    SELECT NEW.record_id, NEW.source_scope, p.host_name, p.event_time_utc
    FROM ingestion.project_sysmon_network_window(NEW.document) AS p;
    RETURN NEW;
END
$trigger$;

-- Installing the trigger locks out concurrent inserts until the backfill
-- commits, so rows cannot fall between the backfill and live maintenance.
CREATE TRIGGER index_sysmon_network_window_after_insert
    AFTER INSERT ON ingestion.records
    FOR EACH ROW WHEN (NEW.collector = 'sysmon_eventlog')
    EXECUTE FUNCTION ingestion.index_sysmon_network_window();

INSERT INTO ingestion.sysmon_network_window_index (record_id, source_scope, host_name, event_time_utc)
SELECT r.record_id, r.source_scope, p.host_name, p.event_time_utc
FROM ingestion.records AS r
CROSS JOIN LATERAL ingestion.project_sysmon_network_window(r.document) AS p
WHERE r.collector = 'sysmon_eventlog';

REVOKE ALL ON FUNCTION ingestion.project_sysmon_network_window(JSON) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingestion.index_sysmon_network_window() FROM PUBLIC;
GRANT SELECT ON ingestion.sysmon_network_window_index TO spine_step5;

COMMIT;
