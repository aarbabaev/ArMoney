"""Render synthetic Compose config and exercise only its fixed password wrapper."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOCKER = shutil.which('docker')
BASH = shutil.which('bash')
if os.name == 'nt':
    BASH = str(Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/bin/bash.exe')

@unittest.skipUnless(DOCKER, 'Docker Compose CLI required; no daemon is used')
class RuntimeConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        empty = Path(cls.temp.name) / 'empty.env'
        empty.write_text('')
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith(('DOCKER_', 'COMPOSE_', 'KAFKA_', 'PAYMENT_', 'LEDGER_', 'INTERNAL_AUTH_', 'LOCAL_DB_'))}
        env.update(INTERNAL_AUTH_KEY='synthetic-config-only-service-key', LOCAL_DB_PASSWORD='synthetic-config-only',
                   KAFKA_SECRETS_DIR='C:/synthetic-kafka' if os.name == 'nt' else '/synthetic-kafka')
        command = [DOCKER, 'compose', '--env-file', str(empty), '-f', str(ROOT / 'compose.yaml'),
                   '-f', str(ROOT / 'compose.payment-saga.yaml'), 'config', '--format', 'json']
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise AssertionError('Synthetic Compose configuration did not render')
        cls.config = json.loads(result.stdout)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_only_payment_and_ledger_join_existing_kafka_network(self):
        self.assertEqual(self.config['networks']['saga-kafka']['name'], 'armoney-kafka-local_kafka')
        self.assertTrue(self.config['networks']['saga-kafka']['external'])
        members = {name for name, service in self.config['services'].items() if 'saga-kafka' in service.get('networks', {})}
        self.assertEqual(members, {'payment-service', 'ledger-service'})
        for name in members:
            service = self.config['services'][name]
            self.assertEqual(set(service['networks']), {'bank', 'saga-kafka'})
            self.assertFalse(service.get('ports'))
            self.assertEqual(service['user'], '1000:1000')
            self.assertEqual(service['entrypoint'], ['/bin/sh', '-ec'])

    def test_admission_and_recovery_defaults_match_implemented_settings(self):
        payment = self.config['services']['payment-service']['environment']
        ledger = self.config['services']['ledger-service']['environment']
        self.assertEqual(payment['PAYMENT_KAFKA_SAGA_ENABLED'], 'false')
        self.assertEqual(payment['PAYMENT_SAGA_RECOVERY_FENCED'], 'false')
        self.assertEqual(ledger['LEDGER_KAFKA_ENABLED'], 'true')
        self.assertEqual(ledger['LEDGER_RECOVERY_FENCED'], 'false')
        for env in (payment, ledger):
            self.assertNotIn('KAFKA_SSL_KEY_PASSWORD', env)
            self.assertIn('KAFKA_BOOTSTRAP_SERVERS', env)

    def test_only_three_individual_readonly_application_credentials_are_mounted(self):
        for role in ('payment', 'ledger'):
            volumes = self.config['services'][role + '-service']['volumes']
            self.assertEqual(len(volumes), 3)
            self.assertEqual({v['target'] for v in volumes}, {'/run/kafka-secrets/' + n for n in ('password', 'keystore.p12', 'truststore.p12')})
            for volume in volumes:
                self.assertEqual(volume['type'], 'bind')
                self.assertTrue(volume['read_only'])
                self.assertFalse(volume['bind'].get('create_host_path', False))
                self.assertIn('/' + role + '/', volume['source'].replace('\\', '/'))

    @unittest.skipUnless(BASH and Path(BASH).exists(), 'Bash required for wrapper regression')
    def test_actual_shell_wrapper_executes_valid_password_and_rejects_injection(self):
        script = self.config['services']['payment-service']['command'][0]
        self.assertEqual(script, self.config['services']['ledger-service']['command'][0])
        # Compose config serializes dollar escapes for round-tripping. Shell
        # receives one dollar after Compose's command interpolation.
        script = script.replace('$$', '$')
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            password = directory / 'password'
            witness = directory / 'started'
            launcher = directory / 'launcher.sh'
            launcher.write_text('test "$KAFKA_SSL_KEY_PASSWORD" = "$KAFKA_SSL_TRUSTSTORE_PASSWORD" && test "$KAFKA_SSL_KEY_PASSWORD" = "$KAFKA_SSL_KEYSTORE_PASSWORD" || exit 1\n: > ' + shlex.quote(witness.as_posix()) + '\n')
            script = script.replace('/run/kafka-secrets/password', shlex.quote(password.as_posix()))
            script = script.replace('exec /opt/service/bin/start-service', 'exec sh ' + shlex.quote(launcher.as_posix()))
            for value, success in [('a' * 43, True), ('', False), ('a' * 129, False), ('$(touch ' + witness.as_posix() + ')', False), ('a' * 32 + '\nb', False)]:
                with self.subTest(value_length=len(value)):
                    password.write_text(value)
                    witness.unlink(missing_ok=True)
                    result = subprocess.run([BASH, '-c', script], capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(witness.exists(), success)
                    self.assertFalse(result.stdout)

if __name__ == '__main__':
    unittest.main()
