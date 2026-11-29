"""Actual production flows plus bounded typed-peer experiments. No synthetic authority."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import time
import urllib.request

HERE = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location('rpc_production_core', HERE / 'test_production_provider_acceptance.py')
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


def control(key, path, method='GET'):
    C.require(path == '/control/state' or path in ('/control/observe-session', '/control/arm/stage/2500',
        '/control/arm/lookup/3000', '/control/arm/confirm/2000'), 'rpc_control_path')
    request = urllib.request.Request('http://auth-service:9091' + path,
        data=b'' if method == 'POST' else None, method=method,
        headers={'X-ArMoney-Rpc-Control-Key': key})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), C.NoRedirect())
    with opener.open(request, timeout=6) as response:
        raw = response.read(8193)
        C.require(response.status == 200 and len(raw) <= 8192, 'rpc_control_reply')
        value = C.parse_json(raw)
    C.require(type(value) is dict and set(value) == {'captured_enrollment', 'captured_session',
        'enrollment_probes', 'session_probes', 'methods'}, 'rpc_control_schema')
    C.require(all(type(value[name]) is bool for name in ('captured_enrollment', 'captured_session'))
        and all(type(value[name]) is int and 0 <= value[name] <= 512 for name in ('enrollment_probes', 'session_probes')), 'rpc_control_schema')
    methods = ('Enroll', 'EnrollmentStatus', 'IssueChallenge', 'ConsumeChallenge', 'WriteLoginProof',
        'ResolveLoginProof', 'StageCodeIntent', 'LookupCodeIntentKey', 'ConfirmCodeIntent')
    C.require(type(value['methods']) is dict and set(value['methods']) == set(methods), 'rpc_control_methods')
    for result in value['methods'].values():
        C.require(type(result) is dict and set(result) == {'attempts', 'sent', 'discarded', 'admitted_budget_ms'}
            and all(type(item) is int and 0 <= item <= 4000 for item in result.values()), 'rpc_control_counts')
    return value


def execute(data, key):
    wire = C.Wire(data)
    wire.deadline = time.monotonic() + 360
    wire.control_pacer = C.ControlPacer(wire.deadline)
    completed = []
    # Existing controller checks real Auth/User persistence and real verification consumption.
    C.execute(wire)
    completed.append('actual_authority_and_standard_oidc')
    state = control(key, '/control/state')
    C.require(state['enrollment_probes'] > 0, 'real_enrollment_observation')
    control(key, '/control/observe-session', 'POST')
    completed.extend(('real_enrollment_observation', 'real_code_session_observation'))
    for path in ('/sso/realms/armoney/armoney-status/rpc-ready',
                 '/sso/realms/armoney/armoney-status/enrollment',
                 '/sso/realms/armoney/armoney-status/code-session/v2',
                 '/internal/enrollments', '/armoney.auth.v1.AuthSsoRpc/Enroll'):
        status, _, _ = wire.request(data['origin'] + path)
        C.require(status in (403, 404), 'private_edge_denial')
    completed.append('edge_http_private_path_denial')
    control(key, '/control/arm/stage/2500', 'POST')
    start = time.monotonic()
    form, nonce = C.fresh_code(wire)
    # Deliberately cross four seconds between separate HTTP invocations.
    time.sleep(max(0, 4.2 - (time.monotonic() - start)))
    tokens = C.token_response(wire, form, nonce)
    C.proof(C.introspect(wire, tokens['access_token']), True)
    completed.append('separate_authorization_and_token_budgets')
    form, _ = C.fresh_code(wire)
    sessions = C.session_count(wire)
    before = control(key, '/control/state')['methods']
    control(key, '/control/arm/lookup/3000', 'POST')
    control(key, '/control/arm/confirm/2000', 'POST')
    started = time.monotonic()
    status, _, raw = wire.request(data['origin'] + '/sso/realms/armoney/protocol/openid-connect/token', form=form)
    elapsed = time.monotonic() - started
    C.require(status == 503 and elapsed <= 6.0, 'shared_token_invocation_deadline')
    failure = C.parse_json(raw)
    C.require(type(failure) is dict and 'access_token' not in failure, 'no_token_on_uncertainty')
    after = control(key, '/control/state')['methods']
    C.require(after['LookupCodeIntentKey']['attempts'] == before['LookupCodeIntentKey']['attempts'] + 1
        and after['ConfirmCodeIntent']['attempts'] == before['ConfirmCodeIntent']['attempts'] + 1
        and after['ConfirmCodeIntent']['sent'] == before['ConfirmCodeIntent']['sent']
        and 0 < after['ConfirmCodeIntent']['admitted_budget_ms'] <= 1500, 'remaining_budget_and_no_retry')
    C.require(C.session_count(wire) == sessions, 'no_bank_session_on_uncertainty')
    # Auth confirmation may already have committed; no rollback claim is made.
    completed.append('shared_lookup_confirmation_budget_no_false_token')
    # All baseline checks finish first. A new prompt=login native authorization
    # obtains genuine provider authority; no captured grant or database reset.
    form, nonce = C.fresh_code(wire)
    managed = C.token_response(wire, form, nonce)
    C.proof(C.introspect(wire, managed['access_token']), True)
    body=json.dumps({'provider_token':managed['access_token']},separators=(',',':')).encode('ascii')
    request=urllib.request.Request('http://auth-service:9091/control/managed-session',data=body,method='POST',
        headers={'X-ArMoney-Rpc-Control-Key':key,'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),C.NoRedirect())
    with opener.open(request,timeout=25) as response:
        raw=response.read(1025)
        C.require(response.status==200 and len(raw)<=1024,'managed_check_reply')
        result=C.parse_json(raw)
    expected=['managed_session_cross_node_validation','verified_registration_sms_contact','managed_logout_cross_node_revocation']
    C.require(type(result) is dict and set(result)=={'cases'} and result['cases']==expected,'managed_check_cases')
    completed.extend(expected)
    return completed


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--input', required=True)
    parser.add_argument('--control-key', required=True)
    args = parser.parse_args()
    try:
        C.require(os.environ.get('CI') == 'true' and os.environ.get('ARMONEY_DISPOSABLE_CI') == 'true', 'custody')
        data = C.configuration(C.read_private(args.input))
        key = C.read_private(args.control_key).decode('ascii').strip()
        C.require(re.fullmatch(r'[!-~]{32,512}', key) is not None, 'rpc_control_key')
        cases = execute(data, key)
        print(json.dumps({'phase': 'packaged_rpc_runtime', 'status': 'scoped_passed', 'cases': cases,
            'pending': ['migration_v2_positive', 'untrusted_client_certificate', 'missing_client_certificate',
                        'server_hostname_mismatch', 'session_expiry_removal', 'runtime_shutdown_recovery'],
            'whole_issue_complete': False}, separators=(',', ':')))
        return 0
    except Exception:
        print('{"phase":"packaged_rpc_runtime","status":"not_verified","whole_issue_complete":false}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
