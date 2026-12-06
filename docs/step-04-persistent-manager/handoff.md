# Retained manager handoff for downstream readers

`spine.manager_handoff.read_investigation_handoff(connection, task_id)` reads revision-specific work without executing the investigation. It requires an idle autocommit connection and uses a consistent read-only transaction.

The handoff binds pending work to its recorded case revision and evidence view. The frontend should present that retained identity rather than combining an old decision with an unlabelled current case snapshot.

## Relevant retained information

- Case and task identities and the recorded revision.
- Original normalized evidence with separately derived annotations.
- Routing policy identity and retained routing/reassessment context.
- Source-gap context and occurrence/representation references.
- Current activity information as a distinct field, without treating it as analyst closure or output approval.

Use the returned structure from the actual source revision as the contract; this document does not invent additional API fields.

## Snapshot storage

`manager_snapshot_storage` supports the `spine_snapshot_view_refs/1` storage representation and the legacy full-document form. The compact representation refers to immutable evidence views and validates reconstruction fingerprints. A compact physical representation does not authorize rewriting the historical decision inputs.

The retained-input compatibility helper distinguishes complete retained documents from legacy projections. A legacy row must be identified as blocked or unsupported where the downstream operation requires fields that were never retained. Do not synthesize missing source facts or silently relabel an old decision as a newer policy result.

## Frontend use

Display the actual policy/version and recorded revision. Mark pending research mapping and unavailable later-stage assessments clearly. Activity phase, analyst case status and final output approval are separate concepts.

`tools/inspect_storage_update.py` offers read-only inspection of retained storage and handoffs. Some handoff checks expect local fixtures established by earlier checks; source publication alone does not supply those database rows.

The database-reading handoff is not a new HTTP service. A later API or frontend adapter must preserve these identities and verify its own access and result handling.
