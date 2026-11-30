#!/usr/bin/env python3
"""Real banking facts across Java Gateway/C# assistant mTLS; synthetic model text only.

The root controller alone provisions disposable processes/databases/certificates.
No Docker operations, SQL, funding, transfers or external model requests here.
"""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('assistant_proof_helpers', ROOT / 'scripts/assistant-smoke.py')
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
require, expect = helpers.require, helpers.expect


def run(client):
    a, owner_a, wallet_a = helpers.user(client, 1)
    b, owner_b, wallet_b = helpers.user(client, 2)
    require(owner_a != owner_b and wallet_a != wallet_b, 'Fixture owners must differ')
    spoof = {'X-Identity-Id': owner_b, 'X-Service-Key': 'forged', 'X-Assistant-Delegation': 'A' * 43}
    message = {'message': 'What is my current balance?'}
    for token in (None, 'A' * 43):
        require(expect(401, client.call('POST', '/v1/assistant/messages', token, message, spoof)) == {'error': 'invalid_credentials'}, 'Authentication failure differs from public contract')
    for raw in (b'{"message":"balance","owner":"forged"}', b'{"message":"balance","message":"policy"}'):
        expect(400, client.call('POST', '/v1/assistant/messages', a, raw=raw))
    expect(404, client.call('GET', '/v1/wallets/' + wallet_b + '/balance', a, extra=spoof))
    for token, wallet, headers in ((a, wallet_a, spoof), (b, wallet_b, {})):
        actual = expect(200, client.call('GET', '/v1/wallets/' + wallet + '/balance', token))
        require(set(actual) == {'wallet_id', 'currency', 'balance_minor'} and actual['wallet_id'] == wallet
                and actual['currency'] == 'AED' and type(actual['balance_minor']) is int and actual['balance_minor'] == 0,
                'Fresh real ledger account must contain integer zero AED fils')
        answer = expect(200, client.call('POST', '/v1/assistant/messages', token, message, headers))
        require('wallet-service' in helpers.answer_shape(answer) and answer['outcome'] == 'answered'
                and answer['facts']['wallets'] == [actual] and answer['facts']['last_transaction'] is None,
                'Cross-language assistant facts differ from real owner-scoped ledger read')
    actual_history = expect(200, client.call('GET', '/v1/payments/page?limit=50', a))
    require(actual_history['payments'] == [], 'Fresh owner unexpectedly has history')
    answer = expect(200, client.call('POST', '/v1/assistant/messages', a, {'message': 'What is my last transaction?'}))
    require('payment-service' in helpers.answer_shape(answer) and answer['outcome'] == 'empty_history'
            and answer['facts'] == {'wallets': None, 'last_transaction': None}, 'Empty history became invented payment/facts')
    answer = expect(200, client.call('POST', '/v1/assistant/messages', a, {'message': 'What currency does the ArMoney demonstration policy support?'}))
    require('policy-index' in helpers.answer_shape(answer) and answer['outcome'] == 'answered'
            and answer['citations'] and answer['facts'] == {'wallets': None, 'last_transaction': None}, 'Policy evidence missing or mixed with invented live facts')
    corpus = ROOT / 'ai-assistant-service/policies'
    manifest = json.loads((corpus / 'demo.json').read_text(encoding='utf-8'))
    text = (corpus / 'demo.md').read_text(encoding='utf-8')
    for citation in answer['citations']:
        require(citation['document_id'] == manifest['DocumentId'] and citation['version'] == manifest['Version']
                and citation['excerpt'] in text, 'Citation differs from ingested policy evidence')
    require('AED' in answer['reply'] and 'demonstration' in answer['reply'].lower(), 'Policy reply lacks approved demonstration scope')
    for headers in ({}, {'X-Assistant-Gateway-Key': 'forged'}, {'X-Assistant-Delegation': 'A' * 43}):
        expect(401, client.call('GET', '/v1/internal/assistant/wallets', extra=headers))
    expect(204, client.call('POST', '/v1/auth/logout', a))
    expect(401, client.call('POST', '/v1/assistant/messages', a, message, spoof))
    expect(204, client.call('POST', '/v1/auth/logout', b))
    return client.requests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', required=True)
    parser.add_argument('--disposable-marker', required=True)
    args = parser.parse_args()
    origin = helpers.isolated(args.base, args.disposable_marker)
    count = run(helpers.Client(origin))
    print(json.dumps({'result': 'passed', 'evidence': 'real-Java-bank-and-CSharp-private-RPC',
                      'model': 'synthetic-response-text-only-not-model-quality', 'positive_turns': 4,
                      'owners': 2, 'http_requests': count, 'funding_or_transfers': False,
                      'managed_provider_authority': 'not_tested_here'}, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAIL: ' + (str(error) if isinstance(error, AssertionError) else type(error).__name__))
        raise SystemExit(1)
