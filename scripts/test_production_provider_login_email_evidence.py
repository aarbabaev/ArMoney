"""Offline reducer regressions; not runtime/Mailtrap evidence."""
import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('login_mail_evidence', Path(__file__).with_name('production-provider-login-email-evidence.py'))
E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E)


def fixture(sent=False):
    owner, event = '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222'
    shared = {'issuer': 'https://fixture.local/sso/realms/armoney', 'event_id': event, 'owner': owner}
    stamp = '2026-11-30T10:00:00.123Z'
    warning = 'If you did not sign in, review your account security.'
    safety = 'Never share your password or verification codes.'
    return {'version': 1, 'isolated': True, 'complete': True, 'owner': owner, 'email': 'synthetic@fixture.test',
            'window_start': '2026-11-30T09:59:59Z', 'window_end': '2026-11-30T10:01:00Z',
            'events': [dict(shared, occurred_at=stamp, interactive=True, eligible=True, verified_email='synthetic@fixture.test')],
            'sessions': [dict(shared, token_hash='a'*64)], 'consumptions': [dict(shared)],
            'notices': [dict(shared, id='notice-private-id', occurred_at=stamp,
                             state='SENT' if sent else 'PENDING', attempts=2 if sent else 1,
                             ciphertext_bytes=0 if sent else 128, lease_present=False)],
            'messages': [{'id': 'private-mail-id', 'recipient': 'synthetic@fixture.test',
                          'subject': 'ArMoney successful sign-in',
                          'text': 'Hello,\n\nA successful sign-in to your ArMoney account occurred at '+stamp+' (UTC).\n'+warning+' '+safety,
                          'html': '<p>Hello,</p><p>'+stamp+' (UTC)</p><p>'+warning+'</p><p>'+safety+'</p>',
                          'received_at': '2026-11-30T10:00:03Z'}] if sent else [], 'baseline_message_ids': []}


class EvidenceTests(unittest.TestCase):
    def test_before_registration_has_no_invented_owner(self):
        raw = fixture()
        raw['owner'] = None
        for name in ('events', 'sessions', 'consumptions', 'notices'):
            raw[name] = []
        self.assertIsNone(E.reduce_snapshot(raw)['owner_hash'])
        raw['events'] = fixture()['events']
        with self.assertRaises(E.Rejected):
            E.reduce_snapshot(raw)

    def test_pending_and_sent_with_millisecond_java_timestamp(self):
        pending, sent = E.reduce_snapshot(fixture()), E.reduce_snapshot(fixture(True))
        self.assertTrue(pending['pending_encrypted'])
        self.assertTrue(sent['sent_erased'] and sent['rendered'])
        self.assertEqual(pending['notice_hash'], sent['notice_hash'])
        text = str(sent)
        for private in ('synthetic@', 'notice-private-id', 'private-mail-id', '11111111-', 'Hello,'):
            self.assertNotIn(private, text)

    def test_incomplete_wrong_owner_and_wrong_event_are_rejected(self):
        for mutate in (lambda v: v.update(complete=False),
                       lambda v: v['sessions'][0].update(owner='other'),
                       lambda v: v['consumptions'][0].update(event_id='other'),
                       lambda v: v['events'][0].update(verified_email='other@fixture.test'),
                       lambda v: v['notices'][0].update(ciphertext_bytes=0)):
            value = fixture()
            mutate(value)
            with self.assertRaises(E.Rejected):
                E.reduce_snapshot(value)

    def test_sent_does_not_substitute_for_mail_capture(self):
        value = fixture(True)
        value['messages'] = []
        result = E.reduce_snapshot(value)
        self.assertTrue(result['sent_erased'])
        self.assertFalse(result['rendered'])
        self.assertEqual(0, result['new_messages'])

    def test_duplicates_stale_window_and_baseline_disappearance(self):
        for mutate in (lambda v: v['notices'].append(copy.deepcopy(v['notices'][0])),
                       lambda v: v['messages'].append(copy.deepcopy(v['messages'][0])),
                       lambda v: v['messages'][0].update(received_at='2026-11-29T10:00:00Z'),
                       lambda v: v.update(baseline_message_ids=['missing-private-id'])):
            value = fixture(True)
            mutate(value)
            with self.assertRaises(E.Rejected):
                E.reduce_snapshot(value)

    def test_wrong_rendering_is_not_passed(self):
        for field, value in [('subject', 'Other'), ('text', 'OTP 123456'),
                             ('html', '<img src="https://tracking.invalid">')]:
            raw = fixture(True)
            raw['messages'][0][field] = value
            self.assertFalse(E.reduce_snapshot(raw)['rendered'])


if __name__ == '__main__':
    unittest.main()
