"""Offline admission tests; no Docker, Gradle, database or model calls."""
import ast
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / 'scripts/run-assistant-process-ci.sh').read_text()
BODY = TEXT.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
TREE = ast.parse(BODY)

def definitions(*names):
    nodes = [node for node in TREE.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    scope = dict(Path=Path, re=re, os=os, json=json, tarfile=tarfile, hashlib=hashlib, ROOT=Path('/work/synthetic'), HOST='unix:///run/inner-docker/docker.sock')
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'assistant-proof-functions', 'exec'), scope)
    return scope

class ProcessAdmission(unittest.TestCase):
    def test_host_and_wrong_socket_refused_before_any_subprocess(self):
        funcs = definitions('need', 'guard')
        env = dict(CI='true', ARMONEY_DISPOSABLE_CI='true', ARMONEY_ASSISTANT_PROCESS_ISOLATED='true',
                   DOCKER_HOST=funcs['HOST'], GITHUB_WORKSPACE='/work/synthetic', ASSISTANT_PROCESS_EXPECTED_ARCHIVE_SHA256='a' * 64)
        original = Path.resolve
        def resolve(path):
            return funcs['ROOT'] if path.as_posix() == '/work/synthetic' else original(path)
        with patch.object(Path, 'resolve', resolve):
            funcs['guard'](env)
            for change in ({'CI': 'false'}, {'DOCKER_HOST': 'unix:///var/run/docker.sock'}, {'DOCKER_CONTEXT': 'host'},
                           {'GITHUB_WORKSPACE': '/home/live'}, {'ARMONEY_ASSISTANT_PROCESS_ISOLATED': 'false'}):
                with self.subTest(change=change), self.assertRaises(RuntimeError):
                    funcs['guard'](dict(env, **change))

    def test_exact_checker_scope_and_no_funding_attestation(self):
        funcs = definitions('need', 'checker_result')
        record = dict(result='passed', evidence='real-Java-bank-and-CSharp-private-RPC',
                      model='synthetic-response-text-only-not-model-quality', positive_turns=4, owners=2,
                      http_requests=60, funding_or_transfers=False, managed_provider_authority='not_tested_here')
        self.assertEqual(funcs['checker_result'](json.dumps(record)), record)
        for key, value in [('funding_or_transfers', True), ('owners', 1), ('model', 'production-model'), ('managed_provider_authority', 'verified'), ('http_requests', 151)]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                funcs['checker_result'](json.dumps(dict(record, **{key: value})))

    def test_source_archive_rejects_links_and_traversal(self):
        funcs = definitions('need', 'safe_extract')
        with tempfile.TemporaryDirectory() as temp:
            for name, kind in [('safe/regular', tarfile.REGTYPE), ('../escape', tarfile.REGTYPE), ('safe/link', tarfile.SYMTYPE)]:
                archive = Path(temp) / 'source.tar'
                with tarfile.open(archive, 'w') as data:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    info.size = 0
                    data.addfile(info, io.BytesIO())
                if name == 'safe/regular':
                    funcs['safe_extract'](archive, Path(temp) / 'output')
                else:
                    with self.assertRaises(RuntimeError):
                        funcs['safe_extract'](archive, Path(temp) / 'output')

    def test_engine_shape_denies_wrong_image_host_bind_ports_network_and_capabilities(self):
        funcs = definitions('need', 'Runtime')
        runtime = funcs['Runtime'].__new__(funcs['Runtime'])
        runtime.project = 'assistant-qa-' + 'a' * 32
        volume = runtime.project + '_ledger-db'
        image = 'sha256:' + 'b' * 64
        runtime.volumes = {volume: 'owned-created-at'}
        runtime.image_defaults = lambda spec: dict(User='', Entrypoint=['docker-entrypoint.sh'], Cmd=['postgres'])
        funcs['docker'] = lambda *args: json.dumps([dict(Mountpoint='/var/lib/docker/volumes/' + volume + '/_data')])
        spec = dict(image=image, volumes=[dict(type='volume', source=volume, target='/var/lib/postgresql/data')])
        row = dict(Image=image, Config=dict(User='', Entrypoint=['docker-entrypoint.sh'], Cmd=['postgres']),
                   HostConfig=dict(Privileged=False, NetworkMode=runtime.project + '_bank', ReadonlyRootfs=False,
                                   Binds=[volume + ':/var/lib/postgresql/data:rw'], Tmpfs=None),
                   NetworkSettings=dict(Networks={runtime.project + '_bank': {}}),
                   Mounts=[dict(Type='volume', Name=volume, Source='/var/lib/docker/volumes/' + volume + '/_data', Destination='/var/lib/postgresql/data', RW=True)])
        runtime.shape(row, spec)
        cases = []
        for field, value in [('Privileged', True), ('PortBindings', {'5432/tcp': [{'HostPort': '5432'}]}), ('NetworkMode', 'host'), ('CapAdd', ['NET_ADMIN']), ('Binds', ['/var/run/docker.sock:/var/lib/postgresql/data:rw'])]:
            changed = copy.deepcopy(row); changed['HostConfig'][field] = value; cases.append(changed)
        changed = copy.deepcopy(row); changed['Image'] = 'sha256:' + 'c' * 64; cases.append(changed)
        changed = copy.deepcopy(row); changed['Mounts'][0]['Type'] = 'bind'; cases.append(changed)
        for changed in cases:
            with self.assertRaises(RuntimeError):
                runtime.shape(changed, spec)

    def test_fixture_has_no_published_ports_external_volumes_or_provider_credentials(self):
        config = json.loads((ROOT / 'compose.assistant-process-acceptance.yaml').read_text())
        self.assertEqual(len(config['services']), 13)
        self.assertTrue(config['networks']['bank']['internal'])
        for row in config['services'].values():
            self.assertFalse(row.get('ports') or row.get('build') or row.get('privileged') or row.get('network_mode'))
            self.assertNotIn('OPENAI_API_KEY', row.get('environment', {}))
        assistant = config['services']['ai-assistant-service']
        self.assertNotIn('INTERNAL_AUTH_KEY', assistant['environment'])
        self.assertEqual(len(assistant['volumes']), 2)
        self.assertTrue(all(mount['read_only'] and '/ca/' not in mount['source'] for mount in assistant['volumes']))
        self.assertIn("'operator', 'stage'", BODY)
        self.assertNotIn("'operator', 'embed'", BODY)
        self.assertIn("b'SyntheticModelText' not in assembly.read()", BODY)
        self.assertIn("report['cleanup_verified'] = False", BODY)
        self.assertIn('exec python3', TEXT)

    def test_actual_canonical_git_archive_matches_across_autocrlf_defaults_and_rejects_mismatch(self):
        funcs = definitions('need', 'canonical_source')
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / 'repo'; repo.mkdir()
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            (repo / 'text.txt').write_bytes(b'first\r\nsecond\r\n')
            (repo / '.gitattributes').write_bytes(b'*.txt text\n')
            subprocess.run(['git', '-C', str(repo), '-c', 'core.autocrlf=false', 'add', '.'], check=True, capture_output=True)
            subprocess.run(['git', '-C', str(repo), '-c', 'user.name=Synthetic CI', '-c', 'user.email=ci@example.invalid', 'commit', '-qm', 'fixture'], check=True)
            revision = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
            archives = []
            for value in ('true', 'false'):
                path = Path(temp) / (value + '.tar')
                subprocess.run(['git', '-C', str(repo), '-c', 'core.autocrlf=' + value, '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', '--output=' + str(path), revision], check=True)
                archives.append(path.read_bytes())
            self.assertEqual(archives[0], archives[1])
            with tarfile.open(fileobj=io.BytesIO(archives[0])) as data:
                self.assertEqual(data.extractfile('text.txt').read(), b'first\nsecond\n')
            expected = hashlib.sha256(archives[0]).hexdigest()
            calls = []
            def command(args):
                calls.append(args)
                subprocess.run(args, cwd=repo, check=True, capture_output=True)
            funcs['command'] = command
            output = Path(temp) / 'inner.tar'
            self.assertEqual(funcs['canonical_source'](output, revision, expected), expected)
            with self.assertRaises(RuntimeError):
                funcs['canonical_source'](output, revision, 'a' * 64)
            self.assertEqual(calls[0][1:5], ['-c', 'core.autocrlf=false', '-c', 'core.eol=lf'])
        host = (ROOT / 'infra/local-ci/Start-AssistantProof.ps1').read_text()
        self.assertIn('-c core.autocrlf=false -c core.eol=lf archive --format=tar', host)
        self.assertLess(BODY.index('= canonical_source('), BODY.index("phase = 'BUILD_JAVA'"))

if __name__ == '__main__':
    unittest.main()
