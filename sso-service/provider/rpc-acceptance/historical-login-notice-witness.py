"""Separate, bounded historical acceptance driver; no startup or authority writes.

Root supplies isolated real HTTP/RPC/evidence/fault ports. Offline port doubles
test this driver's decisions only and cannot produce runtime proof. Tokens,
contacts, signed links and sealed bindings never enter returned receipts.
No bank funding occurs and no phone-ownership claim is established. Historical
authentication remains its existing contract; this witness adds no JWT claims.
"""
import importlib.util
from pathlib import Path
import re
import time
from concurrent.futures import ThreadPoolExecutor

REQUIRED = ('historical_verified_starttls',
    'historical_repeated_concurrent_exchange_dedup',
    'historical_new_password_event', 'historical_refresh_cookie_exclusion')
OPTIONAL = ('historical_smtp_restart_logout_recovery',
    'historical_contact_changed_fail_closed',
    'historical_contact_unverified_fail_closed',
    'historical_initially_unverified_exclusion',
    'historical_policy_removal_after_code_fail_closed',
    'historical_unselected_redirect_stock_compatibility')
CAPABILITIES = dict(zip(OPTIONAL, ('smtp_restart_logout', 'contact_changed',
    'contact_unverified', 'initially_unverified', 'policy_removal', 'unselected_redirect')))
COUNTS = frozenset(('candidate_count', 'intent_count', 'pending_count',
    'sent_count', 'excluded_count', 'session_count'))


def require(value):
    if not value:
        raise RuntimeError('historical_notice_witness_rejected') from None


def evidence(value):
    require(type(value) is dict and set(value) == COUNTS)
    require(all(type(n) is int and 0 <= n <= 4096 for n in value.values()))
    require(value['pending_count'] + value['sent_count'] + value['excluded_count']
            <= value['intent_count'])
    return dict(value)


def receipt():
    return {'phase': 'historical_login_notice', 'status': 'not_verified',
        'cases': {case: 'NOT_RUN' for case in REQUIRED + OPTIONAL},
        'whole_issue_complete': False}


def token_failure(status, raw, parse_json):
    """A consumed selected code must not leak a token after policy removal."""
    require(status == 503 and type(raw) is bytes and len(raw) <= 4096)
    value = parse_json(raw)
    require(type(value) is dict and 'error' in value and
        set(value) <= {'error', 'error_description'})
    require(all(type(text) is str and 0 < len(text) <= 1024 for text in value.values()))


def completed_receipt(result):
    require(type(result) is dict and set(result) == set(receipt()) and
        result['phase'] == 'historical_login_notice' and result['whole_issue_complete'] is False)
    require(type(result['cases']) is dict and set(result['cases']) == set(REQUIRED + OPTIONAL)
        and all(value in ('PASS_SCOPED', 'NOT_RUN') for value in result['cases'].values()))
    result['status'] = ('scoped_passed' if all(value == 'PASS_SCOPED'
        for value in result['cases'].values()) else 'not_verified')
    return result


def await_refusal_then_logout(control, logout):
    """Root barrier observes a real refusal since smtp_block, or raises."""
    require(control('await_smtp_refusal') is None)
    require(logout() == 204)


def _provider_email():
    spec = importlib.util.spec_from_file_location('historical_provider_email',
        Path(__file__).with_name('provider-email-witness.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def execute(core, wire, ports, deadline, *, phase_started, phase_seconds=1200):
    """Run only against root-admitted, fresh historical resources.

    deadline/phase_started use monotonic time; phase_seconds is 900 or 1200.
    Ports: require_custody(deadline), provider_email_ports(), snapshot(deadline),
    smtp_snapshot(deadline), cookie_token(deadline), observe_token(claims,deadline),
    capabilities=frozenset(),
    recipient; optional control(operation,deadline), changed_recipient.
    Read-only snapshot counts ALL fixed-owner historical rows/session rows;
    candidate_count counts cumulative original-token aliases, including activated
    events. intent_count includes ALL owner-bound events including exclusions.
    pending=PENDING/LEASED, sent=SENT, excluded=known semantic SUPPRESSED only;
    EXPIRED/technical terminal outcomes must never inflate excluded_count.
    SMTP accepted counts only genuine
    Auth login notice DATA 250 ACKs, excluding stock provider verification mail.
    cookie_token must use cookie-only authorization without password submission.
    observe_token returns exactly {'candidate': bool}, using actual introspection
    to check immutable subject/session binding and remember bounded event IDs.
    Root must bind the actual provider issuer/client/subject before ANY code while
    evidence tables are empty. unselected_form_post_token(deadline) must drive a
    genuine same-client, registered but unselected redirect with form_post/S256.
    control permits isolated SMTP/restart/provider contact revocation only, never
    inserts candidates/intents/sessions or supplies verified contact authority.
    Root saves failure receipts and source/image/cleanup custody separately.
    provider_email_ports() must bind CURRENT provider contact and a fresh
    verification mailbox after each contact change/revocation. Provider mail and
    Auth notice mail may share a recipient but must be classified independently;
    provider verification ACKs must not increment smtp_snapshot.accepted.
    """
    result = receipt()
    require(type(phase_seconds) is int and phase_seconds in (900, 1200))
    require(type(phase_started) in (int, float) and type(deadline) in (int, float))
    require(phase_started <= time.monotonic() < deadline <= phase_started + phase_seconds)
    require(ports.require_custody(deadline) == {'isolated': True,
        'actual_auth_main': True, 'auth_managed': False, 'provider_code_intent': False})
    require(type(ports.capabilities) is frozenset and
            ports.capabilities <= set(CAPABILITIES.values()))
    require(type(ports.recipient) is str and re.fullmatch(
        r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)', ports.recipient))
    provider = _provider_email()

    def bounded():
        require(time.monotonic() < deadline)
    def snapshot():
        bounded()
        return evidence(ports.snapshot(deadline))
    def smtp():
        bounded()
        value = ports.smtp_snapshot(deadline)
        require(type(value) is dict and set(value) == {'accepted', 'failed'})
        require(type(value['accepted']) is int and 0 <= value['accepted'] <= 4096
                and value['failed'] is False)
        return value['accepted']
    def wait(predicate):
        while True:
            state = snapshot()
            smtp()
            if predicate(state):
                return state
            bounded()
            time.sleep(min(.1, max(0, deadline - time.monotonic())))
    def stable(before, accepted):
        require(snapshot() == before and smtp() == accepted)
    def tokens():
        bounded()
        form, nonce = core.fresh_code(wire)
        value = core.token_response(wire, form, nonce)
        inspect(value, True)
        return value
    def inspect(value, candidate):
        require(type(value) is dict and type(value.get('access_token')) is str)
        require(len(value['access_token']) <= 8192)
        current = core.introspect(wire, value['access_token'])
        require(current.get('active') is True)
        core.proof(current, False)
        observed = ports.observe_token(current, deadline)
        require(type(observed) is dict and set(observed) == {'candidate'} and
            type(observed['candidate']) is bool and observed['candidate'] is candidate)
    def exchange(token, own=None):
        bounded()
        status, _, raw = (own or wire).request(wire.data['gateway_origin'] +
            '/v1/auth/sso', document={'access_token': token})
        require(status == 200)
        session = core.parse_json(raw).get('access_token')
        require(type(session) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}', session))
        return session
    def control(operation):
        bounded()
        require(operation in ('smtp_block', 'smtp_restore', 'restart_auth',
            'change_contact', 'unverify_contact', 'notice_policy_disable',
            'notice_policy_restore', 'await_smtp_refusal'))
        require(ports.control(operation, deadline) is None)
        bounded()
    def sent(before, accepted):
        state = wait(lambda s: s['pending_count'] == 0 and
            s['sent_count'] == before['sent_count'] + 1)
        require(state['intent_count'] == before['intent_count'] + 1
            and state['excluded_count'] == before['excluded_count']
            and smtp() == accepted + 1)
        return state

    before = snapshot()
    require(all(n == 0 for n in before.values()) and smtp() == 0)
    require(provider.verify_provider_email(ports.provider_email_ports(),
        ports.recipient, deadline) == {'state': 'stock_provider_email_verified'})
    stable(before, 0)
    original = tokens()
    registered = snapshot()
    require(registered['candidate_count'] == 1 and
            all(registered[k] == before[k] for k in COUNTS - {'candidate_count'}))
    session = exchange(original['access_token'])
    after = sent(before, 0)
    require(after['session_count'] == 1)
    require(wire.request(wire.data['gateway_origin'] + '/v1/auth/me',
        headers={'Authorization': 'Bearer ' + session})[0] == 200)
    result['cases'][REQUIRED[0]] = 'PASS_SCOPED'

    exchange(original['access_token'])
    def concurrent(_):
        own = core.Wire(wire.data)
        own.deadline = deadline
        return exchange(original['access_token'], own)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(concurrent, i) for i in range(2)]
        sessions = [future.result(timeout=max(.01, deadline-time.monotonic()))
                    for future in futures]
    require(len(set(sessions)) == 2)
    repeated = snapshot()
    require(repeated['session_count'] == after['session_count'] + 3)
    require(all(repeated[k] == after[k] for k in COUNTS - {'session_count'})
            and smtp() == 1)
    result['cases'][REQUIRED[1]] = 'PASS_SCOPED'

    fresh = tokens()
    exchange(fresh['access_token'])
    after = sent(repeated, 1)
    result['cases'][REQUIRED[2]] = 'PASS_SCOPED'

    require(type(fresh.get('refresh_token')) is str)
    refreshed = core.token_response(wire, {'grant_type': 'refresh_token',
        'client_id': core.CLIENT, 'refresh_token': fresh['refresh_token']})
    inspect(refreshed, False)
    stable(after, 2)
    exchange(refreshed['access_token'])
    cookie = ports.cookie_token(deadline)
    inspect(cookie, False)
    cookie_before = snapshot()
    require(cookie_before['session_count'] == after['session_count'] + 1 and
        all(cookie_before[k] == after[k] for k in COUNTS - {'session_count'}))
    exchange(cookie['access_token'])
    excluded_flows = snapshot()
    require(excluded_flows['session_count'] == after['session_count'] + 2 and
        all(excluded_flows[k] == after[k] for k in COUNTS - {'session_count'})
        and smtp() == 2)
    result['cases'][REQUIRED[3]] = 'PASS_SCOPED'

    if 'smtp_restart_logout' in ports.capabilities:
        before, accepted = snapshot(), smtp()
        control('smtp_block')
        pending_token = tokens()
        pending_session = exchange(pending_token['access_token'])
        pending = snapshot()
        require(pending['intent_count'] == before['intent_count'] + 1 and
            pending['pending_count'] == 1 and pending['sent_count'] == before['sent_count']
            and smtp() == accepted)
        await_refusal_then_logout(control, lambda: wire.request(
            wire.data['gateway_origin'] + '/v1/auth/logout', document={},
            headers={'Authorization': 'Bearer ' + pending_session})[0])
        control('restart_auth')
        recovered = snapshot()
        require(recovered['intent_count'] == pending['intent_count'] and
            recovered['pending_count'] == 1 and smtp() == accepted)
        control('smtp_restore')
        sent(before, accepted)
        result['cases'][OPTIONAL[0]] = 'PASS_SCOPED'

    for case, operation in ((OPTIONAL[1], 'change_contact'),
                            (OPTIONAL[2], 'unverify_contact')):
        if CAPABILITIES[case] not in ports.capabilities:
            continue
        # Each optional positive-at-event vector must independently restore stock
        # verified authority first; never interpret a previous exclusion as proof.
        email_ports = ports.provider_email_ports()
        if email_ports.provider_email_verified() is not True:
            recipient = (ports.changed_recipient if case == OPTIONAL[2] and
                'contact_changed' in ports.capabilities else ports.recipient)
            provider.verify_provider_email(email_ports, recipient, deadline)
        before, accepted = snapshot(), smtp()
        control('smtp_block')
        value = tokens()
        exchange(value['access_token'])
        require(snapshot()['pending_count'] == 1 and smtp() == accepted)
        control(operation)
        if operation == 'change_contact':
            require(ports.changed_recipient != ports.recipient)
            provider.verify_provider_email(ports.provider_email_ports(),
                ports.changed_recipient, deadline)
        control('smtp_restore')
        closed = wait(lambda s: s['pending_count'] == 0)
        require(closed['intent_count'] == before['intent_count'] + 1 and
            closed['excluded_count'] == before['excluded_count'] + 1 and
            closed['sent_count'] == before['sent_count'] and smtp() == accepted)
        result['cases'][case] = 'PASS_SCOPED'

    if 'initially_unverified' in ports.capabilities:
        control('unverify_contact')
        before, accepted = snapshot(), smtp()
        value = tokens()
        exchange(value['access_token'])
        closed = wait(lambda s: s['pending_count'] == 0 and
            s['excluded_count'] == before['excluded_count'] + 1)
        require(closed['intent_count'] == before['intent_count'] + 1 and
            closed['sent_count'] == before['sent_count'] and smtp() == accepted)
        recipient = ports.changed_recipient if 'contact_changed' in ports.capabilities else ports.recipient
        provider.verify_provider_email(ports.provider_email_ports(), recipient, deadline)
        stable(closed, accepted)
        result['cases'][OPTIONAL[3]] = 'PASS_SCOPED'

    if 'policy_removal' in ports.capabilities:
        before, accepted = snapshot(), smtp()
        form, nonce = core.fresh_code(wire)
        control('notice_policy_disable')
        try:
            status, _, raw = wire.request(wire.data['origin'] +
                '/sso/realms/armoney/protocol/openid-connect/token', form=form)
            token_failure(status, raw, core.parse_json)
            stable(before, accepted)
        finally:
            control('notice_policy_restore')
        # The failed code was genuinely consumed, not deferred until policy repair.
        status, _, raw = wire.request(wire.data['origin'] +
            '/sso/realms/armoney/protocol/openid-connect/token', form=form)
        require(status == 400)
        value = core.parse_json(raw)
        require(type(value) is dict and value.get('error') == 'invalid_grant' and
            not {'access_token', 'id_token', 'refresh_token'}.intersection(value))
        stable(before, accepted)
        restored = tokens()
        exchange(restored['access_token'])
        sent(before, accepted)
        result['cases'][OPTIONAL[4]] = 'PASS_SCOPED'

    if 'unselected_redirect' in ports.capabilities:
        before, accepted = snapshot(), smtp()
        unselected = ports.unselected_form_post_token(deadline)
        inspect(unselected, False)
        stable(before, accepted)
        exchange(unselected['access_token'])
        after = snapshot()
        require(after['session_count'] == before['session_count'] + 1 and
            all(after[k] == before[k] for k in COUNTS - {'session_count'}) and
            smtp() == accepted)
        result['cases'][OPTIONAL[5]] = 'PASS_SCOPED'
    bounded()
    return completed_receipt(result)
