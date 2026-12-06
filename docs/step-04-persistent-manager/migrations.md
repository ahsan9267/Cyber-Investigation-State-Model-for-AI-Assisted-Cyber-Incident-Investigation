# Manager migration dependencies

The files are versioned schema changes, not a cluster bootstrap or an idempotent installer. The uploader commits them without executing SQL.

| Files | Contract |
| --- | --- |
| 001-007 | Existing ingestion, checkpoints, file generations and recovery foundation |
| 008-011 | Manager work, cases, conflicts and work attempts |
| 012-013 | Reassessment and explicit work requeues |
| 014-016 | Scheduling, alert metadata and recent-alert policy |
| 017 | Explicit case closure |
| 018-019 | Shared investigation state and question history |
| 020-022 | Shared search results, search history and sufficiency schema |
| 023-024 | Sysmon/profile acquisition windows required by the current lifecycle schema |
| 025 | Case activity and reactivation contracts |
| 026-027 | Shared reasoning and output-release contracts required before 028 |
| 028 | Retained lifecycle input-check diagnoses |

Later-stage schema contracts are present because the current Step 4 implementation depends on them. Their presence does not deliver the corresponding investigation workers.

Migration 025 checks for migration 024's profile-window index. Migration 026 requires the activity schema from 025; 027 requires the reasoning-delivery schema from 026; 028 checks for both activity and release-decision schemas. Later migrations also check the database identity.

The application and worker roles must be provisioned according to the reviewed schema. Existing migrations grant privileges to `spine_app` and, where specified, `spine_step5`; source publication does not create credentials or change role ownership.

For a new environment, first review every selected file's guards and grants with the target schema and role setup. Do not substitute a database name or remove a guard just to make a historical check run. Use a reviewed disposable environment and retain actual migration results separately.

See the root [SQL prerequisites](../../sql/README.md) and the [verification guide](verification.md).
