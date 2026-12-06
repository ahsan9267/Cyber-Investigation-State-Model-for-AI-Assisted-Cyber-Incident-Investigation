# Step 4: persistent Investigation Manager

Step 4 retains normalized evidence views, work items, case memberships, routing decisions, reassessments and handoffs in PostgreSQL. It applies Step 3 recommendations within the manager's transaction and locking rules rather than replacing source evidence.

This is a source publication from the installed 23 November 2026 snapshot. It includes the current manager implementation and its required schema definitions. Publishing these files does not run a migration, start a collector or certify a live deployment.

## Components

| Area | Modules |
| --- | --- |
| Connection and retained views | `manager_database`, `manager_views` |
| Snapshots | `manager_snapshot`, `manager_snapshot_storage` |
| Discovery and scheduling | `manager_work`, `manager_scheduling`, `manager_alert_scheduling`, `manager_recent_policy`, `manager_classification` |
| Processing | `manager_routing`, `manager_conflicts`, `manager_worker` |
| Reassessment and recovery | `manager_reassessment`, `manager_recovery` |
| Evidence gaps and handoff | `manager_gaps`, `manager_handoff` |
| Case activity and closure | `manager_activity`, `manager_lifecycle` |
| Retained-input compatibility | `investigation_input_contract` |

## Schema prerequisites

Migrations 001-007 remain the published Step 2 foundation. This publication adds 008-028. Files 018-024 and 026-027 include contracts owned by later investigation stages: the current lifecycle schema depends on that chain. They are published as prerequisites, not as a claim that later workers have been delivered.

Migration 025 explicitly requires the accepted profile-window schema from 024. Migration 028 requires 025 and 027. Several later files refuse databases other than `spine_step5_dev`; older check tools target `spine_step4_dev`. These are different laboratory contracts. Do not assume a single database name makes every historical check compatible.

Use the [migration guide](migrations.md) before choosing a disposable verification target. The upload helper only publishes SQL files; it never executes them.

## Later runtime integration

The normal queue/routing path imports the published retained-input contract. The activity module also retains deferred calls to `investigation_scenario_sufficiency`, `investigation_sufficiency` and `investigation_powershell` for requirement-based dormancy and reactivation acknowledgement. Those providers belong to the later runtime and are not included here.

Accordingly, status readers and source review are distinct from executing full lifecycle maintenance. Requirement-driven maintenance is not a standalone Step 4 command in this publication. The original local integrated project remains the reference for that operation until the later stages are published.

## Configuration

The published identity maps stay unchanged. Supply host-specific bindings and credentials through the documented local configuration.

`config/case_lifecycle.example.json` illustrates the policy loader's accepted structure. Its 1800-second inactivity value is an example engineering choice, not a literature-derived or calibrated default. The example disables requirement-sufficiency dormancy. If configuring the later integrated runtime, review the policy and copy the example to its expected local path, `config/case_lifecycle.json`; that local path is ignored by Git.

## Verification and use

Install the existing `requirements.txt` in an isolated environment and expose `src` on the Python path before inspecting modules. Use the [verification guide](verification.md) to distinguish pure unit checks, rollback-oriented database checks, committed restart fixtures and operations that change application state.

The publisher does not rerun backend tests or reuse historical results as a new acceptance report. See the [handoff contract](handoff.md) for the read interface relevant to the frontend.
