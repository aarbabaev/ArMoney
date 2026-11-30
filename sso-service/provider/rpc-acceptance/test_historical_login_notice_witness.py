"""Offline witness validation only: no provider, AuthMain or delivery proof."""
import importlib.util
import json
from pathlib import Path
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('historical_notice',
    Path(__file__).with_name('historical-login-notice-witness.py'))
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


class HistoricalEvidenceTests(unittest.TestCase):
    def test_closed_partition_rejects_extra_missing_boolean_negative_and_bad_total(self):
        valid = dict(candidate_count=2, intent_count=2, pending_count=1,
            sent_count=1, excluded_count=0, session_count=3)
        self.assertEqual(H.evidence(valid), valid)
        for bad in ({}, dict(valid, recipient='secret@example.test'),
            dict(valid, sent_count=True), dict(valid, candidate_count=-1),
            dict(valid, intent_count=1), dict(valid, session_count=4097)):
            with self.subTest(keys=list(bad)), self.assertRaises(RuntimeError):
                H.evidence(bad)

    def test_unclassified_terminal_is_not_invented_as_semantic_exclusion(self):
        value = dict(candidate_count=2, intent_count=2, pending_count=0,
            sent_count=1, excluded_count=0, session_count=3)
        self.assertEqual(H.evidence(value)['excluded_count'], 0)

    def test_receipt_is_separate_closed_and_unexecuted_by_default(self):
        value = H.receipt()
        self.assertEqual(value['phase'], 'historical_login_notice')
        self.assertEqual(value['status'], 'not_verified')
        self.assertIs(value['whole_issue_complete'], False)
        self.assertEqual(set(value['cases']), set(H.REQUIRED + H.OPTIONAL))
        self.assertEqual(set(value['cases'].values()), {'NOT_RUN'})
        value['cases'][H.REQUIRED[0]] = 'PASS_SCOPED'
        self.assertEqual(H.receipt()['cases'][H.REQUIRED[0]], 'NOT_RUN')

    def test_no_runtime_work_before_finite_phase_validation(self):
        now = time.monotonic()
        for seconds, started, deadline in ((2100, now, now+10),
            (1200, now, now+1201), (900, now+1, now+10),
            (1200, now-2, now-1), (True, now, now+10)):
            with self.subTest(seconds=seconds), self.assertRaises(RuntimeError):
                H.execute(None, None, None, deadline,
                    phase_started=started, phase_seconds=seconds)

    def test_incorrect_custody_rejected_before_provider_verification(self):
        class Ports:
            def require_custody(self, deadline):
                return {'isolated': True, 'actual_auth_main': False,
                    'auth_managed': False, 'provider_code_intent': False}
        with patch.object(H, '_provider_email') as provider:
            with self.assertRaises(RuntimeError):
                now = time.monotonic()
                H.execute(None, None, Ports(), now+10, phase_started=now)
            provider.assert_not_called()

    def test_missing_each_capability_cannot_report_phase_pass(self):
        self.assertEqual(len(H.REQUIRED + H.OPTIONAL), 10)
        for missing in H.OPTIONAL:
            value = H.receipt()
            value['cases'] = {case: 'PASS_SCOPED' for case in H.REQUIRED + H.OPTIONAL}
            value['cases'][missing] = 'NOT_RUN'
            self.assertEqual(H.completed_receipt(value)['status'], 'not_verified')
            self.assertFalse(value['whole_issue_complete'])
        value = H.receipt()
        value['cases'] = {case: 'PASS_SCOPED' for case in H.REQUIRED + H.OPTIONAL}
        self.assertEqual(H.completed_receipt(value)['status'], 'scoped_passed')

    def test_policy_failure_requires_503_closed_error_and_no_token(self):
        H.token_failure(503, b'{"error":"temporarily_unavailable"}', json.loads)
        for status, body in ((200, b'{"error":"temporarily_unavailable"}'),
            (503, b'{"access_token":"private"}'),
            (503, b'{"error":"unavailable","refresh_token":"private"}'),
            (503, b'{"error":"unavailable","id_token":"private"}'),
            (503, b'{"error":{"access_token":"private"}}'),
            (503, b'{}'), (503, b'[]'), (503, b'x'*4097)):
            with self.subTest(status=status, size=len(body)), self.assertRaises(RuntimeError):
                H.token_failure(status, body, json.loads)

    def test_refusal_barrier_precedes_logout_and_restart(self):
        operations = ['smtp_block', 'genuine_login', 'pending_capture']
        def control(operation):
            operations.append(operation)
        def logout():
            operations.append('logout')
            return 204
        H.await_refusal_then_logout(control, logout)
        control('restart_auth')
        control('smtp_restore')
        self.assertEqual(operations, ['smtp_block', 'genuine_login', 'pending_capture',
            'await_smtp_refusal', 'logout', 'restart_auth', 'smtp_restore'])

    def test_missing_refusal_cannot_logout_or_report_case_pass(self):
        value = H.receipt()
        operations = []
        def missing(operation):
            operations.append(operation)
            raise RuntimeError('offline_refusal_not_observed')
        with self.assertRaises(RuntimeError):
            H.await_refusal_then_logout(missing, lambda: operations.append('logout'))
            value['cases'][H.OPTIONAL[0]] = 'PASS_SCOPED'
        self.assertEqual(operations, ['await_smtp_refusal'])
        self.assertEqual(H.completed_receipt(value)['status'], 'not_verified')
        self.assertEqual(value['cases'][H.OPTIONAL[0]], 'NOT_RUN')


if __name__ == '__main__':
    unittest.main()
