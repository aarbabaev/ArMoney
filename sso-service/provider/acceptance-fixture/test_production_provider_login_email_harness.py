"""Pure protocol/assertion tests. No driver network or provider processes run."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('login_email_driver', Path(__file__).with_name('test_production_provider_login_email.py'))
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)


def value(sent=False):
    return {'version': 1, 'owner_hash': 'a'*64, 'event_hashes': ['b'*64], 'session_hashes': ['c'*64],
            'consumptions': 1, 'notices': 1, 'new_messages': int(sent), 'notice_hash': 'd'*64,
            'pending_encrypted': not sent, 'sent_erased': sent, 'rendered': sent}


class DriverTests(unittest.TestCase):
    def test_concurrent_denial_accepts_only_reviewed_401_or_503(self):
        winner = (200, {}, b'{"access_token":"private-synthetic-token"}')
        for status, label in ((401, 'invalid_credentials'), (503, 'service_unavailable')):
            loser = (status, {}, D.json.dumps({'error': label}).encode())
            self.assertIs(winner, D.concurrent_winner([winner, loser]))
            self.assertIs(winner, D.concurrent_winner([loser, winner]))

    def test_concurrent_denial_rejects_tokens_extra_fields_or_wrong_error(self):
        winner = (200, {}, b'{}')
        for body in ({'error': 'service_unavailable', 'access_token': 'private'},
                     {'error': 'service_unavailable', 'refresh_token': 'private'},
                     {'error': 'invalid_credentials'}, {'error': 'other'}, {}):
            with self.assertRaises(D.C.Rejected):
                D.concurrent_winner([winner, (503, {}, D.json.dumps(body).encode())])
        for status in (400, 409, 429, 500):
            with self.assertRaises(D.C.Rejected):
                D.concurrent_winner([winner, (status, {}, b'{"error":"service_unavailable"}')])
        with self.assertRaises(D.C.Rejected):
            D.concurrent_winner([winner, winner])

    def test_postcompletion_replay_503_never_passes(self):
        D.denied((401, {}, b'{"error":"invalid_credentials"}'))
        with self.assertRaises(D.C.Rejected):
            D.denied((503, {}, b'{"error":"service_unavailable"}'))
        with self.assertRaises(D.C.Rejected):
            D.denied((401, {}, b'{"error":"invalid_credentials","access_token":"private"}'))

    def test_controlled_positive(self):
        for sent in (False, True):
            D.positive(D.snapshot(value(sent)), 'a'*64, 'b'*64, 'c'*64, sent)

    def test_pending_cannot_pass_as_recovered(self):
        with self.assertRaises(D.C.Rejected):
            D.positive(value(), 'a'*64, 'b'*64, 'c'*64, True)

    def test_wrong_event_session_owner_or_duplicate_mail_fails(self):
        for key, replacement in [('owner_hash', 'e'*64), ('event_hashes', ['e'*64]),
                                 ('session_hashes', ['e'*64]), ('new_messages', 2), ('notices', 2),
                                 ('consumptions', 0), ('rendered', False)]:
            raw = value(True)
            raw[key] = replacement
            with self.assertRaises(D.C.Rejected):
                D.positive(raw, 'a'*64, 'b'*64, 'c'*64, True)

    def test_closed_schema_and_strict_types(self):
        for mutate in (lambda v: v.update(body='private'), lambda v: v.update(notices=True),
                       lambda v: v.update(rendered=1), lambda v: v.update(event_hashes=['b'*64]*2)):
            raw = copy.deepcopy(value())
            mutate(raw)
            with self.assertRaises(D.C.Rejected):
                D.snapshot(raw)

    def test_missing_and_partial_delivery_never_empty(self):
        with self.assertRaises(D.C.Rejected):
            D.empty(value())

    def broker_reply(self, reply):
        raw = iter(D.json.dumps(reply).encode() + b'\n')
        with patch.object(D.os, 'name', 'posix'), patch.object(D.sys.stdin, 'fileno', return_value=0), \
             patch.object(D.select, 'select', return_value=([0], [], [])), \
             patch.object(D.os, 'read', side_effect=lambda *_: bytes([next(raw)])), \
             patch('builtins.print') as output:
            result = D.Broker().exchange('baseline')
            self.assertEqual({'sequence': 1, 'phase': 'baseline', 'event_hash': None, 'session_hash': None},
                             D.json.loads(output.call_args.args[0]))
            return result

    def test_broker_closed_reply_and_phase_sequence(self):
        reply = {'sequence': 1, 'phase': 'baseline', 'snapshot': value()}
        self.assertEqual(value(), self.broker_reply(reply))
        for mutate in (lambda v: v.update(extra='private'), lambda v: v.pop('snapshot'),
                       lambda v: v.update(phase='pending'), lambda v: v.update(sequence=True),
                       lambda v: v['snapshot'].update(email='private@fixture.test')):
            rejected = copy.deepcopy(reply)
            mutate(rejected)
            with self.assertRaises(D.C.Rejected):
                self.broker_reply(rejected)

    def test_broker_bounds_eof_and_deadline(self):
        for data, ready in ((b'x', True), (b'', True), (b'x', False)):
            with patch.object(D.os, 'name', 'posix'), patch.object(D.sys.stdin, 'fileno', return_value=0), \
                 patch.object(D.select, 'select', return_value=([0] if ready else [], [], [])), \
                 patch.object(D.os, 'read', return_value=data), patch('builtins.print'):
                with self.assertRaises(D.C.Rejected):
                    D.Broker().exchange('baseline')

    def test_broker_does_not_emit_raw_private_request(self):
        with patch('builtins.print') as output:
            broker = D.Broker()
            with self.assertRaises(D.C.Rejected):
                broker.exchange('baseline', event_hash='private-event')
            output.assert_not_called()
            with self.assertRaises(D.C.Rejected):
                broker.exchange('recovered')
            output.assert_not_called()


if __name__ == '__main__':
    unittest.main()
