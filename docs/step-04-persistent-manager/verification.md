# Step 4 verification

The publication retains existing verification programs and their original environmental assumptions. No database or backend tests were executed to prepare this upload pack.

## Pure unit checks

After both source branches are integrated and the existing requirements are installed:

```powershell
$env:PYTHONPATH = Join-Path (Get-Location).Path 'src'
python -B -m unittest discover -s tests -p 'test_manager_reassessment_episodes.py' -v
python -B -m unittest discover -s tests -p 'test_case_activity.py' -v
```

The activity policy tests exercise policy validation and decision conditions. They do not run the later requirement-sufficiency providers or validate a full lifecycle-maintenance session.

## Database check families

| Area | Representative tools |
| --- | --- |
| Discovery, views and routing | `check_manager_work.py`, `check_manager_views.py`, `check_manager_routing.py` |
| Conflicts and reassessment | `check_manager_conflicts.py`, `check_manager_reassessment.py` |
| Recovery and processing | `check_manager_recovery.py`, `check_manager_worker.py` |
| Restart and concurrency | `check_manager_restart.py`, `check_manager_concurrency.py` |
| Scheduling | `check_manager_scheduling.py`, `check_manager_alert_scheduling.py` |
| Closure and reactivation | `check_manager_closure.py`, `check_manager_reactivation.py`, `check_manager_closed_case_boundaries.py` |
| Retained handoff and inspection | `check_manager_handoff.py`, `inspect_storage_update.py` |

Some programs roll back synthetic changes, while restart/concurrency and reliability programs deliberately retain committed fixtures. Others expect previously retained fixtures. Inspect the selected program's connection target and transactions before running it on a dedicated verification database.

Several historical checks target `spine_step4_dev`; later schema files enforce `spine_step5_dev`. Preserve that distinction. This pack does not adapt database guards or claim every historical check runs unchanged against the latest integrated schema.

## Acceptance evidence

For each executed check retain the Git revision, schema state, database identity, command, fixture provenance and actual result. Keep operational deployment, synthetic checks, source publication and formal live acceptance distinct.

Daily upload commands perform file/Git checks only. They neither start the manager nor apply migrations.
