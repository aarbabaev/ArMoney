"""Pure manual admission regressions; no Docker, Gradle, realm or database operation."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('manual_sso_custody', ROOT / 'sso-service/provider/rpc-acceptance/manual-custody.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class ManualAdmissionTests(unittest.TestCase):
    def fixture(self):
        project = 'armoney-sso-proof-' + 'a' * 32
        data = {'mode':'Baseline','purpose':'baseline-sso-rpc','version': 1, 'execution_kind': 'manual-owned-dind', 'project': project,
            'acceptance_project': 'armoney-rpc-ci-' + 'a' * 32, 'source_revision': 'b' * 40,
            'source_archive_sha256': 'c' * 64, 'compose_sha256': 'd' * 64,
            'controller_sha256': 'e' * 64, 'source_bundle_sha256': 'f' * 64,
            'daemon_container': 'a' * 64, 'runner_container': 'b' * 64,
            'daemon_image': 'sha256:' + 'c' * 64, 'runner_image': M.RUNNER,
            'inner_daemon_id': 'synthetic-owned-daemon', 'docker_host': M.HOST,
            'initial_empty': True, 'expires_at': 2000, 'github_ci_green': False}
        root = Path('/work/ArMoney/ArMoney')
        environment = {'CI': 'true', 'ARMONEY_DISPOSABLE_CI': 'true', 'ARMONEY_SSO_ACCEPTANCE_ISOLATED': 'true',
            'ARMONEY_PROOF_WORKSPACE': str(root), 'DOCKER_HOST': M.HOST}
        info = {'ID': data['inner_daemon_id'], 'Labels': ['io.armoney.sso-proof=' + project],
                'Driver': 'overlay2', 'DockerRootDir': '/var/lib/docker', 'Containers': 0}
        return data, environment, root, ('b' * 40, 'c' * 64), info

    def test_closed_mode_purpose_binding_and_default_baseline(self):
        args=list(self.fixture());M.validate(*args,True,now=1000)
        args[1]['SSO_PROOF_MODE']='Packaged'
        with self.assertRaises(M.Refused):M.validate(*args,True,now=1000)
        args[0].update(mode='Packaged',purpose='packaged-sso-rpc');M.validate(*args,True,now=1000)
        for mode,purpose in [('Baseline','baseline-sso-rpc'),('Packaged','baseline-sso-rpc'),('Packaged','other')]:
            bad=copy.deepcopy(args);bad[0].update(mode=mode,purpose=purpose)
            with self.assertRaises(M.Refused):M.validate(*bad,True,now=1000)
        for badmode in ('','baseline','Packaged --extra'):
            bad=copy.deepcopy(args);bad[1]['SSO_PROOF_MODE']=badmode
            with self.assertRaises(M.Refused):M.validate(*bad,True,now=1000)
    def test_historical_is_bound_to_distinct_custody_purpose(self):
        args=list(self.fixture());args[0].update(mode='Historical',purpose='historical-login-notice-sso');args[1]['SSO_PROOF_MODE']='Historical'
        M.validate(*args,True,now=1000)
        for envmode,purpose in [('Baseline','historical-login-notice-sso'),('Packaged','historical-login-notice-sso'),('Historical','baseline-sso-rpc'),('Historical','packaged-sso-rpc')]:
            bad=copy.deepcopy(args);bad[1]['SSO_PROOF_MODE']=envmode;bad[0]['purpose']=purpose
            with self.assertRaises(M.Refused):M.validate(*bad,True,now=1000)
    def test_complete_manual_custody_accepts_without_actions_identity(self):
        data, env, root, source, info = self.fixture()
        self.assertEqual(M.validate(data, env, root, source, info, True, now=1000), data)
        self.assertNotIn('GITHUB_ACTIONS', env)
        self.assertFalse(data['github_ci_green'])

    def test_flags_alone_wrong_socket_context_or_actions_cannot_admit(self):
        for field, value in [('DOCKER_HOST', 'unix:///var/run/docker.sock'), ('DOCKER_CONTEXT', 'default'),
            ('GITHUB_ACTIONS', 'true'), ('COMPOSE_FILE', 'compose.yaml'), ('ARMONEY_SSO_ACCEPTANCE_ISOLATED', 'false')]:
            with self.subTest(field=field):
                data, env, root, source, info = self.fixture()
                env[field] = value
                with self.assertRaises(M.Refused): M.validate(data, env, root, source, info, now=1000)
        data, env, root, source, info = self.fixture()
        with self.assertRaises(M.Refused): M.validate({}, env, root, source, info, now=1000)

    def test_live_daemon_id_label_storage_or_nonempty_initial_state_rejected(self):
        for field, value in [('ID', 'foreign-daemon'), ('Labels', []), ('DockerRootDir', '/host/docker'),
                             ('Driver', 'foreign-storage'), ('Containers', 1)]:
            with self.subTest(field=field):
                data, env, root, source, info = self.fixture()
                info[field] = value
                with self.assertRaises(M.Refused): M.validate(data, env, root, source, info, True, now=1000)

    def test_source_project_revision_image_and_deadline_are_bound(self):
        for field, value in [('acceptance_project', 'armoney-rpc-ci-' + 'd' * 32), ('source_revision', 'd' * 40),
            ('source_archive_sha256', 'd' * 64), ('runner_image', 'sha256:' + 'd' * 64), ('expires_at', 999),
            ('expires_at', 999999), ('github_ci_green', True), ('initial_empty', False)]:
            with self.subTest(field=field, value=value):
                data, env, root, source, info = self.fixture()
                data[field] = value
                with self.assertRaises(M.Refused): M.validate(data, env, root, source, info, now=1000)

    def test_duplicate_receipt_fields_are_refused(self):
        with self.assertRaises(M.Refused): M.strict('{"version":1,"version":1}')

    def test_existing_actions_path_is_separate_from_manual(self):
        wrapper = (ROOT / 'scripts/run-sso-rpc-acceptance.sh').read_text()
        self.assertIn('bash scripts/check-local-ci.sh', wrapper)
        self.assertIn('manual-custody.py', wrapper)
        self.assertNotIn('export GITHUB_ACTIONS', wrapper)
        compose = (ROOT / 'infra/local-ci/compose.sso-proof.yaml').read_text()
        self.assertNotIn('GITHUB_ACTIONS', compose)
        self.assertNotIn('/var/run/docker.sock', compose)
        self.assertNotRegex(compose, r'(?m)^\s*(ports|external):')
        self.assertIn('network_mode: service:daemon', compose)

    def test_builder_controller_allowlist_has_exact_eight_families(self):
        builder = (ROOT / 'sso-service/provider/rpc-acceptance/build-manual.py').read_text()
        self.assertIn("FAMILIES = ('Main', 'Controller', 'Delivery', 'Evidence', 'Policy', 'Transport', 'Migration', 'Historical')", builder)
        self.assertIn('ProductionProviderAcceptance(Main|Controller|Delivery|Evidence|Policy|Transport|Migration|Historical)', builder)
        self.assertIn("'io.armoney.source.revision='", builder)
        self.assertIn("'io.armoney.source.sha256='", builder)
        self.assertNotIn('GITHUB_ACTIONS', builder)


if __name__ == '__main__':
    unittest.main()
