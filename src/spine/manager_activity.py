"""Explicit investigation activity, independent of analyst closure and release."""
from datetime import datetime
import json
from pathlib import Path
from uuid import UUID, uuid5

from psycopg.types.json import Json
from spine.association import fingerprint
from spine.manager_views import require_transaction
from spine.investigation_input_contract import HistoricalInputBlocked, require_retained_evidence

POLICY_VERSION = 'case_lifecycle_policy/1'
PHASES = {'ACTIVE', 'DORMANT', 'REACTIVATED'}


def load_policy(path=None):
    path = Path(path) if path else Path(__file__).resolve().parents[2] / 'config/case_lifecycle.json'
    document = json.loads(path.read_text(encoding='utf-8-sig'))
    if (set(document) != {'schema_version', 'inactivity_seconds', 'allow_requirement_sufficiency_dormancy'}
            or document['schema_version'] != POLICY_VERSION
            or type(document['inactivity_seconds']) is not int
            or not 60 <= document['inactivity_seconds'] <= 604800
            or type(document['allow_requirement_sufficiency_dormancy']) is not bool):
        raise ValueError('Invalid case lifecycle policy')
    return document


def require_schema(connection):
    if connection.execute("SELECT to_regclass('investigation.case_activity')").fetchone()[0] is None:
        raise RuntimeError('Apply Step 4 migration 025 before running this backend')


def require_maintenance_schema(connection):
    require_schema(connection)
    if connection.execute("SELECT to_regclass('investigation.case_activity_checks')").fetchone()[0] is None:
        raise RuntimeError('Apply Step 4 lifecycle input-check migration 028 before maintenance')


def read_maintenance_check(connection, case_id):
    """Read a saved per-case diagnosis without reassessing or changing history."""
    require_maintenance_schema(connection)
    row = connection.execute(
        'SELECT check_document,check_sha256,attempts,first_checked_at,last_checked_at '
        'FROM investigation.case_activity_checks WHERE case_id=%s', (UUID(str(case_id)),)).fetchone()
    if row is None:
        return None
    if fingerprint(row[0]) != row[1]:
        raise RuntimeError('Saved lifecycle check fingerprint disagrees')
    return {**row[0], 'check_sha256': row[1], 'attempts': row[2],
            'first_checked_at': row[3].isoformat(), 'last_checked_at': row[4].isoformat()}


def read_activity(connection, case_id, *, after_revision=0, limit=100):
    if type(after_revision) is not int or after_revision < 0 or type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError('Use a nonnegative lifecycle revision and limit 1..200')
    require_schema(connection)
    case_id = UUID(str(case_id))
    row = connection.execute(
        'SELECT c.status,c.revision,a.phase,a.lifecycle_revision,a.phase_entered_at,'
        'a.last_qualifying_alert_at,a.reassessment_required,a.reassessment_case_revision,a.dormancy_basis '
        'FROM investigation.case_activity a JOIN investigation.cases c USING(case_id) WHERE a.case_id=%s',
        (case_id,)).fetchone()
    if row is None:
        raise LookupError('Case or lifecycle state was not found')
    events = connection.execute(
        'SELECT event_id,lifecycle_revision,case_revision,from_phase,to_phase,reason,details,recorded_at '
        'FROM investigation.case_activity_events WHERE case_id=%s AND lifecycle_revision>%s '
        'ORDER BY lifecycle_revision LIMIT %s', (case_id, after_revision, limit + 1)).fetchall()
    return {
        'schema_version': 'case_activity/1', 'case_id': str(case_id),
        'analyst_status': row[0], 'case_revision': row[1], 'phase': row[2],
        'lifecycle_revision': row[3], 'phase_entered_at': row[4].isoformat(),
        'last_qualifying_alert_at': row[5].isoformat(), 'reassessment_required': row[6],
        'reassessment_case_revision': row[7], 'dormancy_basis': row[8],
        'final_output_approved_by_lifecycle': False,
        'events': [{'event_id': str(e[0]), 'lifecycle_revision': e[1], 'case_revision': e[2],
                    'from_phase': e[3], 'to_phase': e[4], 'reason': e[5], 'details': e[6],
                    'recorded_at': e[7].isoformat()} for e in events[:limit]],
        'next_after_revision': events[limit - 1][1] if len(events) > limit else None,
    }


def _locked(connection, case_id):
    require_transaction(connection)
    require_schema(connection)
    connection.execute('SELECT investigation.lock_case_activity(%s)', (case_id,))
    case = connection.execute('SELECT status,revision FROM investigation.cases WHERE case_id=%s',
                              (case_id,)).fetchone()
    row = connection.execute(
        'SELECT phase,lifecycle_revision,last_qualifying_alert_at,dormancy_basis,reassessment_required '
        'FROM investigation.case_activity WHERE case_id=%s', (case_id,)).fetchone()
    if case is None or row is None:
        raise LookupError('Case lifecycle state is missing')
    return case, row


def _transition(connection, case_id, case_revision, previous, target, reason, details,
                *, decision_event_id=None, reassessment_revision=None, dormancy_basis=None):
    if target not in PHASES:
        raise ValueError('Unsupported investigation phase')
    phase, lifecycle_revision = previous[:2]
    updated = connection.execute(
        'UPDATE investigation.case_activity SET phase=%s,lifecycle_revision=lifecycle_revision+1,'
        'phase_entered_at=clock_timestamp(),reassessment_required=%s,reassessment_case_revision=%s,'
        'dormancy_basis=%s WHERE case_id=%s AND lifecycle_revision=%s RETURNING lifecycle_revision',
        (target, reassessment_revision is not None, reassessment_revision,
         Json(dormancy_basis) if dormancy_basis is not None else None,
         case_id, lifecycle_revision)).fetchone()
    if updated is None:
        raise RuntimeError('Lifecycle revision changed')
    event = uuid5(case_id, 'activity/' + str(updated[0]))
    connection.execute(
        'INSERT INTO investigation.case_activity_events (event_id,case_id,lifecycle_revision,case_revision,'
        'from_phase,to_phase,reason,decision_event_id,details) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',
        (event, case_id, updated[0], case_revision, phase, target, reason, decision_event_id,
         Json({**details, 'final_output_approved': False, 'analyst_closure_performed': False})))


def record_routed_activity(connection, *, case_id, case_revision, decision_event_id):
    """Apply only a persisted, independently qualifying new-alert decision."""
    require_transaction(connection)
    case_id = UUID(str(case_id))
    case, previous = _locked(connection, case_id)
    row = connection.execute(
        'SELECT decision_document,record_id FROM investigation.routing_decisions '
        'WHERE decision_event_id=%s AND assigned_case_id=%s',
        (decision_event_id, case_id)).fetchone()
    if row is None or case != ('active', case_revision):
        # Additional representations of a closed case never reactivate it.
        if row is not None and row[0].get('delivery') != 'new':
            return
        raise RuntimeError('Lifecycle input disagrees with committed routing inputs')
    decision, record_id = row
    if decision['delivery'] != 'new':
        return
    connection.execute('UPDATE investigation.case_activity SET last_qualifying_alert_at=clock_timestamp() '
                       'WHERE case_id=%s', (case_id,))
    if decision['decision'] == 'NEW_CASE':
        return
    if decision['decision'] != 'EXISTING_CASE' or decision['case_id'] != str(case_id):
        raise RuntimeError('Only an exact retained association may reactivate a case')
    eligible = [c for c in decision['comparisons'] if c['case_id'] == str(case_id) and c['eligible']]
    if not eligible:
        raise RuntimeError('A dormant case requires independent contextual association')
    previously_closed = decision['case_lifecycle']['selected_case_previous_status'] == 'closed'
    if previous[0] in ('DORMANT', 'REACTIVATED') or previously_closed:
        _transition(connection, case_id, case_revision, previous, 'REACTIVATED', 'qualifying_alert',
                    {'record_id': record_id, 'decision_id': decision['decision_id'],
                     'previous_dormancy_basis': previous[3],
                     'prior_assessments_retained': True, 'prior_assessments_current_for_new_revision': False,
                     'association_policy': decision['policy']['version']},
                    decision_event_id=decision_event_id, reassessment_revision=case_revision)


def _current_requirements(connection, case_id, revision):
    """Check saved current requirement deliveries; never manufacture a verdict."""
    from spine.investigation_scenario_sufficiency import prepare_scenario_assessments
    from spine.investigation_sufficiency import QUESTION_PREFIX, REQUIREMENT_ID, POLICY_VERSION as NETWORK_POLICY
    from spine.investigation_powershell import context_question_ids, REQUIREMENT_ID as PS_REQUIREMENT, POLICY_VERSION as PS_POLICY
    row = connection.execute(
        "SELECT s.task_id,s.input_sha256,s.historical_input,s.state_document FROM "
        "investigation.cyber_investigation_states s JOIN investigation.pending_investigation_work t USING(task_id) "
        "WHERE s.case_id=%s AND s.case_revision=%s AND t.status='completed' "
        "AND s.state_schema_version='cyber_investigation_state/2'", (case_id, revision)).fetchone()
    pending = connection.execute(
        "SELECT count(*) FROM investigation.pending_investigation_work WHERE case_id=%s "
        "AND case_revision<=%s AND status<>'completed'", (case_id, revision)).fetchone()[0]
    empty = {'state_ready': False, 'assessments_current': False, 'requirements_met': False, 'assessment_ids': []}
    if row is None or pending:
        return {**empty, 'reason': 'current_state_or_pending_work'}
    task, input_hash, historical, state = row
    if fingerprint(historical) != input_hash:
        raise RuntimeError('Saved state input hash disagrees')
    try:
        require_retained_evidence(historical)
        planned = prepare_scenario_assessments(connection, task)
    except HistoricalInputBlocked as error:
        return {**empty, 'reason': 'input_contract_blocked', 'task_id': str(task),
                'state_input_sha256': input_hash, 'input_compatibility': error.details}
    expected = {(d['inputs']['question_id'], d['requirement_id'], d['policy_version']): d for d in planned}
    for question in state['questions']:
        if question['id'].startswith(QUESTION_PREFIX) and 'search_scope' in question:
            expected[(question['id'], REQUIREMENT_ID, NETWORK_POLICY)] = None
    for question_id in context_question_ids(historical):
        expected[(question_id, PS_REQUIREMENT, PS_POLICY)] = None
    saved, all_met, current = [], bool(expected), True
    for (question_id, requirement_id, policy_version), planned_document in sorted(expected.items()):
        assessment = connection.execute(
            'SELECT request_id,assessment_document,created_at FROM investigation.investigation_sufficiency_assessments '
            'WHERE task_id=%s AND question_id=%s AND requirement_id=%s AND policy_version=%s '
            'ORDER BY created_at DESC,request_id DESC LIMIT 1',
            (task, question_id, requirement_id, policy_version)).fetchone()
        if assessment is None:
            current = all_met = False
            continue
        request, document, created = assessment
        inputs = document['inputs']
        if ((document['request_id'], document['requirement_id'], document['policy_version'])
                != (str(request), requirement_id, policy_version)
                or (inputs.get('case_id'), inputs.get('case_revision'), inputs.get('task_id'),
                    inputs.get('question_id'), inputs.get('state_input_sha256'))
                != (str(case_id), revision, str(task), question_id, input_hash)):
            raise RuntimeError('Saved sufficiency identity disagrees with its current state')
        if fingerprint(document['inputs']) != document['input_sha256']:
            raise RuntimeError('Saved sufficiency input hash disagrees')
        fresh = (document == planned_document) if planned_document is not None else (
            document['inputs'].get('case_id') == str(case_id)
            and document['inputs'].get('case_revision') == revision)
        newer_receipt = connection.execute(
            'SELECT 1 FROM investigation.investigation_search_results WHERE task_id=%s '
            'AND question_id=%s AND created_at>%s LIMIT 1', (task, question_id, created)).fetchone()
        fresh = fresh and newer_receipt is None
        current = current and fresh
        all_met = all_met and fresh and document['decision'] == 'met'
        saved.append(str(request))
    conflicts = connection.execute(
        'SELECT 1 FROM ingestion.record_conflicts x JOIN investigation.case_memberships m USING(record_id) '
        'WHERE m.case_id=%s LIMIT 1', (case_id,)).fetchone()
    # Current source-event contradictions and uncertain case membership also
    # block the sufficiency shortcut, independently of elapsed inactivity.
    assessment = connection.execute(
        'SELECT assessment_document FROM investigation.case_reassessments WHERE case_id=%s AND case_revision=%s '
        'ORDER BY created_at DESC LIMIT 1', (case_id, revision)).fetchone()
    contradiction = conflicts is not None or (assessment is not None and
                    assessment[0]['status'] == 'unresolved_conflicts')
    return {'state_ready': True, 'assessments_current': current,
            'requirements_met': all_met and not contradiction, 'assessment_ids': saved,
            'task_id': str(task), 'state_input_sha256': input_hash,
            'contradictions_present': contradiction,
            'requirement_count': len(expected), 'reason': 'checked_current_saved_requirements'}


def dormancy_reason(*, analyst_status, phase, idle_seconds, policy, evaluation):
    if analyst_status != 'active' or phase != 'ACTIVE' or not evaluation['state_ready']:
        return None
    if policy['allow_requirement_sufficiency_dormancy'] and evaluation['requirements_met']:
        return 'requirements_met'
    if idle_seconds >= policy['inactivity_seconds']:
        return 'inactivity'
    return None


def evaluate_dormancy(connection, case_id, *, policy=None):
    policy = policy or load_policy()
    case_id = UUID(str(case_id))
    require_maintenance_schema(connection)
    with connection.transaction():
        case, previous = _locked(connection, case_id)
        now = connection.execute('SELECT clock_timestamp()').fetchone()[0]
        evaluation = _current_requirements(connection, case_id, case[1])
        idle = max(0.0, (now - previous[2]).total_seconds())
        reason = dormancy_reason(analyst_status=case[0], phase=previous[0], idle_seconds=idle,
                                 policy=policy, evaluation=evaluation)
        if reason:
            basis = {'policy': policy, 'case_revision': case[1], 'idle_seconds': idle,
                     'evaluation': evaluation, 'evaluated_at_utc': now.isoformat(),
                     'sufficiency_established': evaluation['requirements_met'],
                     'final_output_approved': False}
            _transition(connection, case_id, case[1], previous, 'DORMANT', reason, basis,
                        dormancy_basis=basis)
        blocked = evaluation.get('reason') == 'input_contract_blocked'
        diagnosis = {
            'schema_version': 'case_activity_check/1', 'case_id': str(case_id),
            'case_revision': case[1], 'status': 'blocked' if blocked else 'checked',
            'reason': evaluation['reason'], 'evaluation': evaluation,
            'phase': 'DORMANT' if reason else previous[0], 'transition': reason,
            'final_output_approved': False,
        }
        connection.execute(
            'INSERT INTO investigation.case_activity_checks '
            '(case_id,case_revision,status,reason,check_document,check_sha256) VALUES (%s,%s,%s,%s,%s,%s) '
            'ON CONFLICT (case_id) DO UPDATE SET case_revision=EXCLUDED.case_revision,status=EXCLUDED.status,'
            'reason=EXCLUDED.reason,check_document=EXCLUDED.check_document,check_sha256=EXCLUDED.check_sha256,'
            'attempts=investigation.case_activity_checks.attempts+1,last_checked_at=clock_timestamp()',
            (case_id, case[1], diagnosis['status'], diagnosis['reason'], Json(diagnosis), fingerprint(diagnosis)))
        connection.execute('UPDATE investigation.case_activity SET last_checked_at=clock_timestamp() WHERE case_id=%s',
                           (case_id,))
    return diagnosis


def maintain_activity(connection, *, limit=32, policy=None):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError('Lifecycle maintenance limit must be 1..100')
    policy = policy or load_policy()
    require_maintenance_schema(connection)
    cases = connection.execute(
        "SELECT a.case_id FROM investigation.case_activity a JOIN investigation.cases c USING(case_id) "
        "WHERE c.status='active' AND a.phase='ACTIVE' ORDER BY a.last_checked_at,a.case_id LIMIT %s",
        (limit,)).fetchall()
    checked = [evaluate_dormancy(connection, case, policy=policy) for case, in cases]
    blocked = sum(item['status'] == 'blocked' for item in checked)
    return {'cases': checked, 'limit': limit, 'checked': len(checked), 'blocked': blocked,
            'status': 'attention' if blocked else 'completed'}


def acknowledge_reactivation(connection, case_id, revision):
    case_id = UUID(str(case_id))
    current = read_activity(connection, case_id)
    if current['phase'] != 'REACTIVATED' or current['case_revision'] != revision:
        return False
    # The SQL function rechecks the current revision under coordination and
    # case locks. This reader checks exact fresh requirement deliveries first.
    with connection.transaction():
        _locked(connection, case_id)
        evaluation = _current_requirements(connection, case_id, revision)
        if not evaluation['state_ready'] or not evaluation['assessments_current']:
            return False
        return connection.execute('SELECT investigation.acknowledge_case_reactivation(%s,%s)',
                                  (case_id, revision)).fetchone()[0]
