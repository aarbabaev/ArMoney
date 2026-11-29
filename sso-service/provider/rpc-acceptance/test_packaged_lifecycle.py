import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('lifecycle', Path(__file__).with_name('packaged-lifecycle.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Fixture:
    def __init__(self):
        self.mode = None
        self.probes = []
        self.stops = 0
    def augment_enabled_without_network(self, timeout):
        return {'exit_code': 0, 'network_disabled': True}
    def start(self, mode, timeout): self.mode = mode
    def stop(self, timeout): self.stops += 1
    def stopped(self, timeout): return {'process_exited': True, 'rpc_closed': True}
    def observe(self, timeout):
        return {'ready': True, 'rpc_listening': self.mode.value[1], 'process_alive': True}
    def tls(self, mode, timeout):
        self.probes.append(mode)
        return {'phase': 'packaged_tls', 'mode': mode, 'status': 'accepted' if mode == 'TRUSTED' else 'rejected'}
    def typed_observation(self, timeout): return {'serving': True}


class LifecycleTests(unittest.TestCase):
    def test_closed_sequence_requires_controls_and_cleanup(self):
        fixture = Fixture()
        cases = M.run_lifecycle(fixture)
        self.assertEqual(len(cases), 8)
        self.assertEqual(fixture.probes, ['TRUSTED', 'MISSING_CLIENT_CERT', 'TRUSTED',
            'TRUSTED', 'UNTRUSTED_CLIENT_CERT', 'TRUSTED', 'TRUSTED', 'WRONG_HOSTNAME', 'TRUSTED', 'TRUSTED'])
        self.assertEqual(fixture.stops, 5)
    def test_independent_flag_mismatch_refuses(self):
        fixture = Fixture()
        fixture.observe = lambda timeout: {'ready': True, 'rpc_listening': True, 'process_alive': True}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
        self.assertEqual(fixture.stops, 2)
    def test_negative_accepted_refuses(self):
        fixture = Fixture()
        fixture.tls = lambda mode, timeout: {'phase': 'packaged_tls', 'mode': mode, 'status': 'accepted'}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
    def test_unknown_receipt_keys_refuse(self):
        fixture = Fixture()
        fixture.tls = lambda mode, timeout: {'phase': 'packaged_tls', 'mode': mode, 'status': 'rejected', 'detail': 'private'}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
    def test_network_enabled_augmentation_refuses(self):
        fixture = Fixture()
        fixture.augment_enabled_without_network = lambda timeout: {'exit_code': 0, 'network_disabled': False}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
    def test_cleanup_failure_refuses_receipt(self):
        fixture = Fixture()
        fixture.stopped = lambda timeout: {'process_exited': True, 'rpc_closed': False}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
    def test_budget_exhaustion_refuses(self):
        clock = iter((0, 901))
        with self.assertRaises(M.Refused): M.run_lifecycle(Fixture(), clock=lambda: next(clock))
    def test_process_exit_is_not_bool(self):
        fixture = Fixture()
        fixture.augment_enabled_without_network = lambda timeout: {'exit_code': False, 'network_disabled': True}
        with self.assertRaises(M.Refused): M.run_lifecycle(fixture)
    def test_session_removal_requires_active_before_and_inactive_after(self):
        class Sessions:
            state = 'INACTIVE'
            def capture_genuine_session(self, timeout): self.state = 'ACTIVE'
            def observe_captured_session(self, timeout): return self.state
            def remove(self, kind, timeout): self.state = 'REJECTED_UNAVAILABLE'
            def typed_observation(self, timeout): return {'serving': True}
        self.assertEqual(M.run_session_removal(Sessions()), ('real_provider_session_removal', 'real_provider_user_removal'))
        sessions = Sessions()
        sessions.remove = lambda kind, timeout: None
        with self.assertRaises(M.Refused): M.run_session_removal(sessions)

    def test_natural_expiry_uses_real_policy_not_five_second_lease(self):
        class Expiry:
            now = 0
            def realm_session_policy(self, timeout):
                return {'idle_seconds': 1800, 'max_seconds': 36000, 'client_idle_seconds': 0, 'client_max_seconds': 0}
            def capture_genuine_session(self, timeout): pass
            def observe_captured_session(self, timeout): return 'ACTIVE' if self.now < 1921 else 'REJECTED_UNAVAILABLE'
            def typed_observation(self, timeout): return {'serving': True}
            def wait_quiescent(self, seconds): self.now += seconds
        adapter = Expiry()
        self.assertEqual(M.run_natural_expiry(adapter, clock=lambda: adapter.now), ('real_provider_natural_session_expiry',))
        self.assertEqual(adapter.now, 1921)
        adapter = Expiry()
        adapter.realm_session_policy = lambda timeout: {'idle_seconds': 5, 'max_seconds': 36000, 'client_idle_seconds': 0, 'client_max_seconds': 0}
        with self.assertRaises(M.Refused): M.run_natural_expiry(adapter, clock=lambda: adapter.now)

    def test_natural_expiry_does_not_count_unhealthy_provider_as_expired(self):
        class Expiry:
            now = 0
            def realm_session_policy(self, timeout):
                return {'idle_seconds': 1800, 'max_seconds': 36000, 'client_idle_seconds': 0, 'client_max_seconds': 0}
            def capture_genuine_session(self, timeout): pass
            def observe_captured_session(self, timeout): return 'ACTIVE'
            def typed_observation(self, timeout): return {'serving': False}
            def wait_quiescent(self, seconds): self.now += seconds
        adapter = Expiry()
        with self.assertRaises(M.Refused): M.run_natural_expiry(adapter, clock=lambda: adapter.now)


if __name__ == '__main__': unittest.main()
