BEGIN;

DO $guard$
BEGIN
    IF current_database() <> 'spine_step5_dev' THEN
        RAISE EXCEPTION 'Apply migration 028 only to spine_step5_dev';
    END IF;
    IF to_regclass('investigation.case_activity') IS NULL
       OR to_regclass('investigation.case_release_decisions') IS NULL THEN
        RAISE EXCEPTION 'Apply accepted lifecycle and output migrations 025 and 027 before 028';
    END IF;
END
$guard$;

-- Latest bounded maintenance diagnosis, separate from immutable CIS inputs,
-- assessments and the append-only phase transition journal.
CREATE TABLE investigation.case_activity_checks (
    case_id UUID PRIMARY KEY REFERENCES investigation.cases(case_id),
    case_revision BIGINT NOT NULL CHECK (case_revision >= 1),
    status TEXT NOT NULL CHECK (status IN ('checked', 'blocked')),
    reason TEXT NOT NULL,
    check_document JSON NOT NULL CHECK (json_typeof(check_document) = 'object'),
    check_sha256 TEXT NOT NULL CHECK (check_sha256 ~ '^[0-9a-f]{64}$'),
    attempts BIGINT NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    first_checked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_checked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

GRANT SELECT, INSERT, UPDATE ON investigation.case_activity_checks TO spine_app;
GRANT SELECT ON investigation.case_activity_checks TO spine_step5;

COMMIT;
