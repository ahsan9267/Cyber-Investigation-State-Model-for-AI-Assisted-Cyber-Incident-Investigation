"""Policy controls keep activity, closure and final release distinct."""
import json
from pathlib import Path
import tempfile
import unittest
from spine.manager_activity import dormancy_reason, load_policy


class CaseActivityPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = {'schema_version': 'case_lifecycle_policy/1', 'inactivity_seconds': 1800,
                       'allow_requirement_sufficiency_dormancy': True}
        self.evaluation = {'state_ready': True, 'requirements_met': False}

    def reason(self, **changes):
        options = dict(analyst_status='active', phase='ACTIVE', idle_seconds=1800,
                       policy=self.policy, evaluation=self.evaluation)
        options.update(changes)
        return dormancy_reason(**options)

    def test_inactivity_boundary(self):
        self.assertIsNone(self.reason(idle_seconds=1799.9))
        self.assertEqual(self.reason(), 'inactivity')

    def test_closed_case_is_not_managed_by_inactivity(self):
        self.assertIsNone(self.reason(analyst_status='closed', idle_seconds=999999))

    def test_pending_state_blocks_dormancy(self):
        self.assertIsNone(self.reason(evaluation={'state_ready': False, 'requirements_met': False}))

    def test_fresh_all_requirement_met_shortcut(self):
        self.assertEqual(self.reason(idle_seconds=0,
                                    evaluation={'state_ready': True, 'requirements_met': True}),
                         'requirements_met')

    def test_sufficiency_shortcut_can_be_disabled(self):
        self.policy['allow_requirement_sufficiency_dormancy'] = False
        self.assertIsNone(self.reason(idle_seconds=0,
                                     evaluation={'state_ready': True, 'requirements_met': True}))

    def test_dormancy_is_idempotent(self):
        self.assertIsNone(self.reason(phase='DORMANT'))

    def test_reactivated_case_waits_for_current_reassessment(self):
        self.assertIsNone(self.reason(phase='REACTIVATED', idle_seconds=999999))

    def test_policy_validates_real_integer_and_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'policy.json'
            for value in [True, 0, 59, 604801, '1800']:
                file.write_text(json.dumps({**self.policy, 'inactivity_seconds': value}), encoding='utf-8')
                with self.assertRaises(ValueError):
                    load_policy(file)
            file.write_text(json.dumps(self.policy), encoding='utf-8')
            self.assertEqual(load_policy(file), self.policy)

    def test_unknown_policy_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'policy.json'
            file.write_text(json.dumps({**self.policy, 'auto_close': True}), encoding='utf-8')
            with self.assertRaises(ValueError):
                load_policy(file)


if __name__ == '__main__':
    unittest.main()
