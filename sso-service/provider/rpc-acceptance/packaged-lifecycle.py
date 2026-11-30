"""Closed packaged-Keycloak lifecycle assertions; execution belongs to the root fixture.

The adapter MUST operate the same source/image-pinned disposable project. No hook
may replace a process, TLS handshake or typed observation with a source assertion.
Synthetic adapters in unit tests establish assertion behavior only.
"""
from enum import Enum
import time


class Refused(Exception):
    def __init__(self):
        super().__init__('Packaged lifecycle not verified')


def require(value):
    if not value:
        raise Refused()


class Mode(Enum):
    CLIENT_ONLY = (True, False)
    LISTENER_ONLY = (False, True)
    BOTH = (True, True)


TLS_MODES = ('TRUSTED', 'MISSING_CLIENT_CERT', 'UNTRUSTED_CLIENT_CERT', 'WRONG_HOSTNAME')
START_SECONDS = 120
STOP_SECONDS = 30
PHASE_SECONDS = 900


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))
    return value


def process_observation(value, listening):
    exact(value, ('ready', 'rpc_listening', 'process_alive'))
    require(all(type(value[k]) is bool for k in value))
    require(value == {'ready': True, 'rpc_listening': listening, 'process_alive': True})


def run_lifecycle(adapter, clock=time.monotonic):
    """Return cases only after real adapter observations satisfy every assertion.

    ABI: augment_enabled_without_network(timeout) -> {exit_code,network_disabled};
    start(Mode, timeout), stop(timeout) -> None; observe(timeout) ->
    {ready,rpc_listening,process_alive}; stopped(timeout) ->
    {process_exited,rpc_closed}; tls(mode,timeout) -> probe's fixed receipt;
    typed_observation(timeout) -> {serving: True}. All timeouts are seconds.
    Root owns private injection, process supervision, source/image custody and
    cleanup. This module never executes arbitrary commands or accepts targets.
    """
    started = clock()
    cases = []

    def budget(limit):
        remaining = PHASE_SECONDS - (clock() - started)
        require(remaining > 0)
        return min(limit, remaining)

    def stop(cleanup=False):
        before = clock()
        # Cleanup is attempted even after a failed phase exhausts its budget.
        # Its <=30-second safety bound cannot produce a successful receipt.
        timeout = STOP_SECONDS if cleanup else budget(STOP_SECONDS)
        adapter.stop(timeout)
        result = exact(adapter.stopped(timeout), ('process_exited', 'rpc_closed'))
        require(result == {'process_exited': True, 'rpc_closed': True})
        require(all(type(v) is bool for v in result.values()) and clock() - before <= STOP_SECONDS)

    def start(mode):
        before = clock()
        adapter.start(mode, budget(START_SECONDS))
        process_observation(adapter.observe(budget(START_SECONDS)), mode.value[1])
        require(clock() - before <= START_SECONDS)

    def health():
        result = exact(adapter.typed_observation(budget(10)), ('serving',))
        require(result['serving'] is True)

    def tls(mode):
        result = exact(adapter.tls(mode, budget(10)), ('phase', 'mode', 'status'))
        require(result == {'phase': 'packaged_tls', 'mode': mode, 'status': 'accepted' if mode == 'TRUSTED' else 'rejected'})

    augmented = exact(adapter.augment_enabled_without_network(budget(START_SECONDS)), ('exit_code', 'network_disabled'))
    require(type(augmented['exit_code']) is int and augmented['exit_code'] == 0
            and augmented['network_disabled'] is True)
    cases.append('enabled_augmentation_without_network')
    try:
        for mode in Mode:
            stop()
            start(mode)
            cases.append(mode.name.lower() + '_startup')
        for mode in TLS_MODES[1:]:
            health()
            tls('TRUSTED')
            tls(mode)
            tls('TRUSTED')
            health()
            cases.append({'MISSING_CLIENT_CERT': 'missing_client_certificate',
                          'UNTRUSTED_CLIENT_CERT': 'untrusted_client_certificate',
                          'WRONG_HOSTNAME': 'server_hostname_mismatch'}[mode])
        exact_observation = exact(adapter.typed_observation(budget(10)), ('serving',))
        require(exact_observation['serving'] is True)
        stop()
        start(Mode.BOTH)
        tls('TRUSTED')
        health()
        cases.append('runtime_shutdown_recovery')
        budget(1)
        return tuple(cases)
    finally:
        # A failed cleanup also prevents a receipt; never conceal an orphan.
        stop(cleanup=True)


def serving(adapter, timeout):
    result = exact(adapter.typed_observation(timeout), ('serving',))
    require(result['serving'] is True)


def run_session_removal(adapter, clock=time.monotonic):
    """Separate real session/user removal observations, never natural expiry.

    Each fresh genuine session is captured by the typed observer. Subject/session
    bindings remain inside the adapter. delete_session/delete_user may use the
    isolated provider admin API; neither may mutate database state directly.
    """
    started = clock()
    cases = []
    def remaining():
        value = 120 - (clock() - started)
        require(value > 0)
        return value
    for removal in ('session', 'user'):
        adapter.capture_genuine_session(remaining())
        require(adapter.observe_captured_session(remaining()) == 'ACTIVE')
        adapter.remove(removal, remaining())
        serving(adapter, remaining())
        require(adapter.observe_captured_session(remaining()) == 'REJECTED_UNAVAILABLE')
        serving(adapter, remaining())
        cases.append('real_provider_' + removal + '_removal')
    return tuple(cases)


def run_natural_expiry(adapter, clock=time.monotonic):
    """Explicit separate <=2100-second gate; never part of the 900-second phase.

    realm_session_policy must read the actual packaged provider realm/client.
    This closed gate supports the unchanged 1800/36000 realm and inherited client
    policy only. The adapter captures a NEW genuine standard-code session and
    keeps it quiescent (no refresh, logout, removal, database or clock mutation).
    valid_until is a <=5-second observation lease and MUST NOT be used as expiry.
    wait_quiescent must wait real elapsed time; the adapter retains the binding.
    """
    started = clock()
    def remaining():
        value = 2100 - (clock() - started)
        require(value > 0)
        return value
    policy = exact(adapter.realm_session_policy(remaining()),
                   ('idle_seconds', 'max_seconds', 'client_idle_seconds', 'client_max_seconds'))
    require(all(type(value) is int for value in policy.values()))
    require(policy == {'idle_seconds': 1800, 'max_seconds': 36000,
                       'client_idle_seconds': 0, 'client_max_seconds': 0})
    adapter.capture_genuine_session(remaining())
    require(adapter.observe_captured_session(remaining()) == 'ACTIVE')
    active_at = clock()
    # Keycloak's idle expiry includes a 120-second propagation window. Waiting
    # from the last ACTIVE observation is conservative for a fresh session.
    while clock() - active_at < 1921:
        adapter.wait_quiescent(min(60, 1921 - (clock() - active_at), remaining()))
    serving(adapter, remaining())
    require(adapter.observe_captured_session(remaining()) == 'REJECTED_UNAVAILABLE')
    serving(adapter, remaining())
    remaining()
    return ('real_provider_natural_session_expiry',)
