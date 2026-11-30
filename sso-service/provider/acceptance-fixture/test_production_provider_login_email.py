"""Opt-in genuine-provider login/Mailtrap proof, driven by a Root-owned broker.

--input is the existing private production-provider acceptance JSON. stdout is
ONLY newline-delimited closed broker requests (no credentials or personal data).
Root replies on stdin with {sequence, phase, snapshot}; snapshot is the output of
scripts/production-provider-login-email-evidence.py. Actions:
 baseline: inventory before registration; registered: inventory after registration;
 outage: deny disposable Auth SMTP egress, then snapshot;
 pending: await attempted encrypted PENDING, then snapshot;
 recovered: restart actual Auth, restore SMTP egress, await SENT AND Mailtrap capture;
 negative: settle mailbox and snapshot after all negative requests.
Root must independently attest isolated resources/image revision and query complete
inventories. No production endpoint, fixture authority or transport is added here.
SMTP acknowledgement loss can duplicate delivery: this proves only a controlled
pre-acceptance outage/restart case, never general exactly-once delivery.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import sys
import time

_spec = importlib.util.spec_from_file_location('login_email_core', Path(__file__).with_name('test_production_provider_acceptance.py'))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
PHASES = ('baseline', 'registered', 'outage', 'pending', 'recovered', 'negative')
KEYS = {'version', 'owner_hash', 'event_hashes', 'session_hashes', 'consumptions', 'notices',
        'new_messages', 'notice_hash', 'pending_encrypted', 'sent_erased', 'rendered'}


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def snapshot(value):
    C.require(type(value) is dict and set(value) == KEYS, 'snapshot_fields')
    C.require(type(value['version']) is int and value['version'] == 1, 'snapshot_version')
    hexid = lambda x: type(x) is str and re.fullmatch('[0-9a-f]{64}', x) is not None
    C.require((value['owner_hash'] is None or hexid(value['owner_hash']))
              and (value['notice_hash'] is None or hexid(value['notice_hash'])), 'snapshot_hash')
    for name in ('event_hashes', 'session_hashes'):
        values = value[name]
        C.require(type(values) is list and len(values) <= 32 and all(hexid(x) for x in values)
                  and values == sorted(set(values)), 'snapshot_inventory')
    for name in ('consumptions', 'notices', 'new_messages'):
        C.require(type(value[name]) is int and 0 <= value[name] <= 32, 'snapshot_count')
    for name in ('pending_encrypted', 'sent_erased', 'rendered'):
        C.require(type(value[name]) is bool, 'snapshot_boolean')
    return value


class Broker:
    def __init__(self):
        self.sequence = 0
        self.deadline = time.monotonic() + 540

    def exchange(self, phase, event_hash=None, session_hash=None):
        C.require(phase in PHASES and self.sequence < len(PHASES), 'broker_phase')
        C.require(phase == PHASES[self.sequence], 'broker_order')
        if phase in ('pending', 'recovered', 'negative'):
            C.require(all(type(x) is str and re.fullmatch('[0-9a-f]{64}', x)
                          for x in (event_hash, session_hash)), 'broker_hash')
        else:
            C.require(event_hash is None and session_hash is None, 'broker_hash')
        self.sequence += 1
        request = {'sequence': self.sequence, 'phase': phase, 'event_hash': event_hash, 'session_hash': session_hash}
        print(json.dumps(request, separators=(',', ':')), flush=True)
        remaining = self.deadline - time.monotonic()
        C.require(remaining > 0 and os.name == 'posix', 'broker_platform_deadline')
        # Read with os.read, not TextIO.readline: a partial line cannot evade the deadline.
        raw = bytearray()
        while True:
            remaining = self.deadline - time.monotonic()
            C.require(remaining > 0 and select.select([sys.stdin.fileno()], [], [], remaining)[0], 'broker_timeout')
            part = os.read(sys.stdin.fileno(), 1)
            C.require(part and len(raw) < 16384, 'broker_bound')
            if part == b'\n':
                break
            raw.extend(part)
        reply = C.parse_json(bytes(raw))
        C.require(type(reply) is dict and set(reply) == {'sequence', 'phase', 'snapshot'}
                  and type(reply['sequence']) is int and reply['sequence'] == self.sequence
                  and reply['phase'] == phase, 'broker_reply')
        return snapshot(reply['snapshot'])


def empty(value):
    C.require(value['event_hashes'] == value['session_hashes'] == []
              and value['consumptions'] == value['notices'] == value['new_messages'] == 0
              and value['notice_hash'] is None
              and not any(value[k] for k in ('pending_encrypted', 'sent_erased', 'rendered')), 'empty_inventory')


def positive(value, owner, event, session, sent=False):
    C.require(value['owner_hash'] == owner and value['event_hashes'] == [event]
              and value['session_hashes'] == [session] and value['consumptions'] == value['notices'] == 1
              and value['notice_hash'] is not None, 'positive_correlation')
    C.require(value['sent_erased'] is sent and value['pending_encrypted'] is (not sent)
              and value['new_messages'] == int(sent) and value['rendered'] is sent, 'delivery_outcome')


def register(wire):
    data = wire.data
    page, _, _, _ = C.authorize(wire, registration=True)
    page = C.follow(wire, C.submit(wire, page, 'kc-register-form', {
        'username': data['username'], 'email': data['email'], 'firstName': data['first_name'],
        'lastName': data['last_name'], 'password': data['password'], 'password-confirm': data['password']}))
    for purpose in ('REGISTRATION_EMAIL', 'REGISTRATION_PHONE'):
        if purpose == 'REGISTRATION_PHONE':
            C.require_phone_transition(wire, page)
        page = C.follow(wire, C.submit(wire, page, 'armoney-verification', {'operation': 'send'}))
        delivery = wire.control('read_delivery', {'username': data['username'], 'purpose': purpose})
        C.require(set(delivery) == {'code', 'challenge_id'} and type(delivery['code']) is str
                  and re.fullmatch('[0-9]{6}', delivery['code']), 'delivery_schema')
        page = C.follow(wire, C.submit(wire, page, 'armoney-verification', {'operation': 'verify', 'code': delivery['code']}))
    C.await_registration_info(wire, page)
    outcome = C.outcomes(wire)
    C.require(outcome['registration_active'] and outcome['projection_acknowledged']
              and outcome['bank_session_count'] == 0 and outcome['confirmed_event_ids'] == [], 'registration')


def admission(wire, access):
    return wire.request(wire.data['gateway_origin'] + '/v1/auth/sso', document={'access_token': access})


def denied(response, concurrent=False):
    status, _, raw = response
    C.require(status in ((401, 503) if concurrent else (401,)), 'admission_denial_status')
    C.require(C.parse_json(raw) == {'error': 'service_unavailable' if status == 503 else 'invalid_credentials'},
              'admission_denial_body')


def concurrent_winner(responses):
    C.require(type(responses) is list and len(responses) == 2, 'concurrent_duplicate')
    accepted = [r for r in responses if r[0] == 200]
    C.require(len(accepted) == 1, 'concurrent_duplicate')
    for response in responses:
        if response[0] != 200:
            denied(response, concurrent=True)
    return accepted[0]


def usable(wire, token):
    status, _, _ = wire.request(wire.data['gateway_origin'] + '/v1/auth/me', headers={'Authorization': 'Bearer ' + token})
    C.require(status == 200, 'bank_session_unusable')


def execute(wire, broker):
    first = broker.exchange('baseline')
    empty(first)
    register(wire)
    registered = broker.exchange('registered')
    empty(registered)
    # Baseline has owner_hash=null; the genuine registration establishes the owner.
    owner = registered['owner_hash']
    C.require(owner is not None, 'registered_owner_missing')
    outage = broker.exchange('outage')
    empty(outage)
    C.require(outage['owner_hash'] == owner, 'owner_changed')
    form, nonce = C.fresh_code(wire)
    tokens = C.token_response(wire, form, nonce)
    facts = C.introspect(wire, tokens['access_token'])
    C.proof(facts, True)
    event = digest(facts['armoney_login_event_id'])
    # Separate openers avoid shared cookie/opener state across concurrent requests.
    peers = [C.Wire(wire.data), C.Wire(wire.data)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda peer: admission(peer, tokens['access_token']), peers))
    bank = C.parse_json(concurrent_winner(responses)[2])
    token = bank.get('access_token') if type(bank) is dict else None
    C.require(type(token) is str and re.fullmatch('[A-Za-z0-9_-]{43}', token), 'bank_token')
    # Root snapshot session_hashes hashes persisted SHA256 bearer-token digests again.
    session = digest(digest(token))
    pending = broker.exchange('pending', event, session)
    positive(pending, owner, event, session)
    usable(wire, token)
    recovered = broker.exchange('recovered', event, session)
    positive(recovered, owner, event, session, sent=True)
    C.require(recovered['notice_hash'] == pending['notice_hash'], 'notice_replaced')
    usable(wire, token)
    denied(admission(wire, tokens['access_token']))
    refreshed = C.token_response(wire, {'grant_type': 'refresh_token', 'client_id': C.CLIENT,
                                      'refresh_token': tokens['refresh_token']})
    C.no_proof(wire, refreshed)
    C.require(admission(wire, refreshed['access_token'])[0] == 401, 'refresh_accepted')
    migration, migration_nonce = C.fresh_code(wire, wire.data['migration_callbacks']['managed'])
    migration_tokens = C.token_response(wire, migration, migration_nonce)
    C.no_proof(wire, migration_tokens)
    C.require(admission(wire, migration_tokens['access_token'])[0] == 401, 'migration_accepted')
    C.require(admission(wire, 'invalid-synthetic-token')[0] == 401, 'invalid_accepted')
    wire.cookies.clear()
    page, _, _, _ = C.authorize(wire)
    denied = C.follow(wire, C.submit(wire, page, 'kc-form-login', {
        'username': wire.data['username'], 'password': 'wrong-synthetic-password'}))
    C.require(denied[0] == 200 and 'kc-form-login' in C.Forms(
        denied[2].decode('utf-8'), denied[3], wire.data['origin']).forms, 'failed_login_not_denied')
    usable(wire, token)
    final = broker.exchange('negative', event, session)
    C.require(final == recovered, 'negative_inventory_changed')
    return {'status': 'scoped_passed', 'check': 'controlled_login_email_recovery',
            'smtp_ambiguity_exactly_once_proven': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    fd = None
    result = {'status': 'not_verified', 'check': 'interrupted'}
    try:
        data = C.configuration(C.read_private(args.input))
        fd = os.open(args.result, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.write(fd, json.dumps(result).encode())
        os.fsync(fd)
        result = execute(C.Wire(data), Broker())
    except Exception:
        result = {'status': 'not_verified', 'check': 'login_email_acceptance_failed'}
    finally:
        if fd is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps(result, separators=(',', ':')).encode())
            os.fsync(fd)
            os.close(fd)
    return 0 if result['status'] == 'scoped_passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
