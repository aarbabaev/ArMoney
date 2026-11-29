"""Offline ownership/manifest regressions. Never calls Docker or network services."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('sso_rpc_runner', ROOT / 'sso-service/provider/rpc-acceptance/run-acceptance.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


@unittest.skipUnless(os.name == 'posix', 'private POSIX fixture custody is required')
class ManifestTests(unittest.TestCase):
    def fixture(self, root):
        os.chmod(root, 0o700)
        passwords = ('RPC_TLS_TRUSTSTORE_PASSWORD=synthetic-trust\n'
                     'RPC_TLS_KEYSTORE_PASSWORD=synthetic-store\nRPC_TLS_KEY_PASSWORD=synthetic-key\n')
        for name, body in (('service.env', passwords), ('private.dat', 'synthetic fixture only')):
            path = root / name
            path.write_text(body)
            path.chmod(0o600)
        inject = {name: {} for name in R.SERVICES}
        for role, names in {
            'auth-service': ('peer.properties', 'trust.p12', 'key.p12'),
            'rpc-probe': ('probe.properties', 'trust.p12', 'key.p12'),
            'sso-service': ('trust.p12', 'key.p12'),
            'acceptance-edge': ('Caddyfile', 'server.crt', 'server.key'),
            'tools': ('provision.json', 'acceptance.json', 'migration.json', 'control.key', 'ca.crt'),
        }.items():
            inject[role] = {name: 'private.dat' for name in names}
        acceptance = root / 'acceptance.json'
        acceptance.write_text(json.dumps({'origin': 'https://fixture.local:8443', 'controller_origin': 'https://fixture.local:8443', 'gateway_origin': 'https://fixture.local:8443', 'ca_file': '/run/armoney-rpc/ca.crt'}))
        acceptance.chmod(0o600)
        provision = root / 'provision.json'
        provision.write_text(json.dumps({'expected_issuer': 'https://fixture.local:8443/sso/realms/armoney'}))
        provision.chmod(0o600)
        inject['tools']['acceptance.json'] = 'acceptance.json'
        inject['tools']['provision.json'] = 'provision.json'
        plan = json.loads((ROOT / 'sso-service/provider/rpc-acceptance/image-plan.json').read_bytes())
        images = {key: 'sha256:' + 'a' * 64 for key in R.IMAGES}
        images.update(plan['external_images'])
        return {'version': 1, 'isolated': True, 'source_revision': 'c' * 40, 'source_archive_sha256': 'b' * 64, 'images': images,
                'built_sources': {key: 'b' * 64 for key in plan['root_built_roles']},
                'environments': {key: 'service.env' for key in R.ENVS}, 'inject': inject}

    def write(self, root, data):
        path = root / 'manifest.json'
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        return path

    def test_valid_manifest_parses_without_any_process(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(R.subprocess, 'Popen') as process:
            root = Path(directory)
            data = self.fixture(root)
            self.assertEqual(R.parse_manifest(self.write(root, data)), data)
            process.assert_not_called()

    def test_mutable_images_external_paths_and_unknown_roles_rejected(self):
        for mutation in ('image', 'path', 'role'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                data = self.fixture(root)
                if mutation == 'image':
                    data['images']['SSO'] = 'quay.io/keycloak/keycloak:latest'
                elif mutation == 'path':
                    data['environments']['AUTH'] = '../production.env'
                else:
                    data['inject']['unowned-service'] = {}
                with self.assertRaises(R.Refused):
                    R.parse_manifest(self.write(root, data))

    def test_stale_source_or_mixed_role_archive_is_rejected_before_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.fixture(root)
            path = self.write(root, data)
            data['built_sources']['USER'] = 'd' * 64
            self.write(root, data)
            with self.assertRaises(R.Refused):
                R.parse_manifest(path)
            data = self.fixture(root)
            with patch.object(R, 'current_source', return_value=('e' * 40, 'b' * 64)), patch.object(R.subprocess, 'Popen') as process:
                with self.assertRaises(R.Refused):
                    R.verify_source(data)
                process.assert_not_called()
            with patch.object(R, 'current_source', return_value=('c' * 40, 'f' * 64)):
                with self.assertRaises(R.Refused):
                    R.verify_source(data)
            with patch.object(R, 'current_source', return_value=('c' * 40, 'b' * 64)):
                R.verify_source(data)

    def test_waiting_entrypoints_preserve_image_arguments_and_compose_shell_variables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.fixture(root)
            runner = R.Runner(data, root)
            data['images']['CONTROLLER']='sha256:'+'c'*64
            def image_read(arguments, **kwargs):
                self.assertEqual(arguments[:3], ['docker', 'image', 'inspect'])
                if '.Entrypoint' in arguments[-2] and arguments[-1]==data['images']['CONTROLLER']:return b'["java","ControllerMain"]'
                return b'["/original-main","literal$argument"]' if '.Entrypoint' in arguments[-2] else b'[]'
            runner.call = image_read
            runner.wait_for_injection()
            override = json.loads((root / 'runtime-entrypoints.json').read_bytes())
            original = override['services']['auth-backend']['entrypoint']
            self.assertIn('$$@', original[2])
            self.assertIn('$$i', original[2])
            self.assertEqual(original[-2:], ['/original-main', 'literal$$argument'])
            self.assertEqual(override['services']['sso-service']['entrypoint'][-2:], ['start', '--optimized'])
            self.assertEqual(override['services']['auth-service']['entrypoint'][-1], '/run/armoney-rpc/peer.properties')
            self.assertEqual(override['services']['acceptance-edge']['entrypoint'][-3:], ['/run/armoney-rpc/Caddyfile', '--adapter', 'caddyfile'])

    def test_duplicate_tls_passwords_rejected_without_exempting_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.fixture(root)
            (root / 'service.env').write_text('RPC_TLS_TRUSTSTORE_PASSWORD=same\nRPC_TLS_KEYSTORE_PASSWORD=same\nRPC_TLS_KEY_PASSWORD=same\n')
            with self.assertRaises(R.Refused):
                R.parse_manifest(self.write(root, data))

    def test_absent_only_key_password_fallback_preserves_distinct_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.fixture(root)
            path = self.write(root, data)
            (root / 'service.env').write_text('RPC_TLS_TRUSTSTORE_PASSWORD=trust\nRPC_TLS_KEYSTORE_PASSWORD=store\n')
            self.assertEqual(R.parse_manifest(path), data)
            (root / 'service.env').write_text('RPC_TLS_TRUSTSTORE_PASSWORD=trust\nRPC_TLS_KEYSTORE_PASSWORD=store\nRPC_TLS_KEY_PASSWORD=\n')
            with self.assertRaises(R.Refused):
                R.parse_manifest(path)

    def test_symlink_and_public_private_file_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.fixture(root)
            path = self.write(root, data)
            (root / 'private.dat').chmod(0o644)
            with self.assertRaises(R.Refused):
                R.parse_manifest(path)
            (root / 'private.dat').chmod(0o600)
            (root / 'alias.json').symlink_to(path)
            with self.assertRaises(R.Refused):
                R.parse_manifest(root / 'alias.json')


class SourceArchiveTests(unittest.TestCase):
    def test_exact_clean_head_tar_stream_is_hashed_without_archive_files(self):
        commands = []
        class Process:
            def __init__(self, output):
                self.stdout = io.BytesIO(output)
            def wait(self, timeout=None): return 0
            def poll(self): return 0
            def kill(self): raise AssertionError('Unexpected kill')
        def git(arguments, **kwargs):
            commands.append(arguments)
            if arguments[1] == 'status': return Process(b'')
            if arguments[1] == 'rev-parse': return Process(b'c' * 40 + b'\n')
            self.assertEqual(arguments, ['git', '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', 'HEAD'])
            return Process(b'synthetic canonical tar byte stream')
        with patch.object(R.subprocess, 'Popen', side_effect=git), patch.object(R.threading, 'Timer'):
            revision, digest = R.current_source()
        self.assertEqual(revision, 'c' * 40)
        self.assertEqual(digest, R.hashlib.sha256(b'synthetic canonical tar byte stream').hexdigest())
        self.assertEqual(sum(command[1] == 'status' for command in commands), 2)
        self.assertEqual(sum(command[1] == 'rev-parse' for command in commands), 2)

    def test_dirty_source_fails_before_archive_or_docker(self):
        process = unittest.mock.Mock()
        process.stdout = io.BytesIO(b'?? unpublished-source.py\n')
        process.wait.return_value = process.poll.return_value = 0
        with patch.object(R.subprocess, 'Popen', return_value=process) as calls, patch.object(R.threading, 'Timer'):
            with self.assertRaises(R.Refused): R.current_source()
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(calls.call_args.args[0], ['git', 'status', '--porcelain', '--untracked-files=all'])

class BeforeIoTests(unittest.TestCase):
    def test_missing_ci_custody_refuses_before_process_or_file_reads(self):
        with patch.dict(os.environ, {}, clear=True), patch('sys.argv', ['runner', '--manifest', '/missing/manifest.json']), \
                patch.object(R.subprocess, 'Popen') as process, patch.object(R, 'parse_manifest') as parse, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(R.main(), 1)
            process.assert_not_called()
            parse.assert_not_called()
            self.assertNotIn('/missing', output.getvalue())

    def test_compose_has_private_network_and_no_published_ports_or_bind_mounts(self):
        source = (ROOT / 'compose.sso-rpc-acceptance.yaml').read_text()
        self.assertNotRegex(source, r'(?m)^\s*(ports|volumes|external|build):')
        self.assertIn('rpc-acceptance: {internal: true}', source)
        self.assertNotIn('/var/run/docker.sock', source)
        self.assertIn('RPC_ACCEPTANCE_AUTH_IMAGE', source)
        self.assertIn('RPC_ACCEPTANCE_USER_IMAGE', source)
        self.assertIn('RPC_ACCEPTANCE_SSO_IMAGE', source)


if __name__ == '__main__':
    unittest.main()
