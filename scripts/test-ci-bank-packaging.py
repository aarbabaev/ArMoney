"""Offline provenance regressions; no Gradle or Docker execution."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('affected', ROOT / 'scripts/run-affected-gradle.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
REVISION = 'a' * 40

class Packaging(unittest.TestCase):
    def test_rejects_wrong_revision_dirty_source_and_invalid_hash(self):
        for expected, outputs in [('bad', []), (REVISION, ['b' * 40, '']),
                                  (REVISION, [REVISION, ' M compose.yaml'])]:
            with self.subTest(expected=expected, outputs=outputs):
                with patch.object(m.subprocess, 'check_output', side_effect=outputs):
                    with self.assertRaises(ValueError):
                        m.assert_revision(expected)

    def test_fresh_marker_only_after_successful_checks_and_all_distributions(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / 'source-revision'
            marker.write_text('stale')
            with patch.object(m, 'MARKER', marker), patch.object(m, 'assert_revision') as revision:
                with patch.object(m.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'gradle')):
                    with self.assertRaises(subprocess.CalledProcessError):
                        m.run('[]', 'true', 'Dockerfile.ci', REVISION)
                self.assertFalse(marker.exists())
                with patch.object(m.subprocess, 'run'), patch.object(m.Path, 'is_file', return_value=False):
                    with self.assertRaises(ValueError):
                        m.run('[]', 'true', 'Dockerfile.ci', REVISION)
                self.assertFalse(marker.exists())
                with patch.object(m.subprocess, 'run') as gradle, patch.object(m.Path, 'is_file', return_value=True):
                    m.run('[]', 'true', 'Dockerfile.ci', REVISION)
                self.assertEqual(marker.read_text(), REVISION + '\n')
                self.assertEqual(len([x for x in gradle.call_args.args[0] if x.endswith(':installDist')]), 6)
                revision.assert_called_with(REVISION)

    def test_no_fixture_run_cannot_reuse_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / 'source-revision'
            marker.write_text('stale')
            with patch.object(m, 'MARKER', marker), patch.object(m, 'assert_revision'):
                m.run('[]', 'false', 'Dockerfile.ci', REVISION)
            self.assertFalse(marker.exists())

    def test_source_drift_after_gradle_cannot_publish_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / 'source-revision'
            with patch.object(m, 'MARKER', marker), patch.object(m.subprocess, 'run'):
                with patch.object(m, 'assert_revision', side_effect=[None, ValueError('source changed')]):
                    with self.assertRaises(ValueError):
                        m.run('[]', 'true', 'Dockerfile.ci', REVISION)
            self.assertFalse(marker.exists())

    def test_arbitrary_dockerfile_is_rejected_before_gradle(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(m, 'MARKER', Path(temp) / 'source-revision'):
                with patch.object(m.subprocess, 'run') as gradle:
                    with self.assertRaises(ValueError):
                        m.run('[]', 'true', '/external/Dockerfile', REVISION)
                    gradle.assert_not_called()

    def test_context_only_allows_named_artifacts_and_default_source_build_is_preserved(self):
        rules = (ROOT / 'Dockerfile.ci.dockerignore').read_text().splitlines()
        expected = ['**', '!.gradle/', '!.gradle/ci-bank-source-revision',
                    '!infra/', '!infra/runtime/', '!infra/runtime/java-security.properties']
        for service in ('app-gateway', 'auth-service', 'user-service', 'wallet-service', 'payment-service', 'ledger-service'):
            expected.extend(['!' + service + '/', '!' + service + '/build/',
                             '!' + service + '/build/install/', '!' + service + '/build/install/' + service + '/',
                             '!' + service + '/build/install/' + service + '/**'])
        self.assertEqual(rules, expected)
        self.assertEqual((ROOT / 'compose.yaml').read_text().count('dockerfile: ${BANK_DOCKERFILE:-Dockerfile}'), 6)
        self.assertIn('./gradlew --no-daemon', (ROOT / 'Dockerfile').read_text())
        self.assertNotIn('gradlew', (ROOT / 'Dockerfile.ci').read_text())

    def test_sms_only_packages_explicit_distribution_with_provenance(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / 'source-revision'
            with patch.object(m, 'MARKER', marker), patch.object(m, 'assert_revision') as revision:
                with patch.object(m.subprocess, 'run') as gradle, patch.object(m.Path, 'is_file', return_value=True) as artifact:
                    m.run('["sms-sandbox"]', 'false', 'Dockerfile.ci', REVISION, 'true')
                self.assertEqual(gradle.call_args.args[0], ['./gradlew', '--no-daemon', ':sms-sandbox:check', ':sms-sandbox:installDist'])
                artifact.assert_called_once()
                self.assertEqual(revision.call_args_list, [unittest.mock.call(REVISION), unittest.mock.call(REVISION)])
                self.assertEqual(marker.read_text(), REVISION + '\n')

    def test_sms_missing_failed_or_drifted_distribution_never_gets_marker(self):
        for failure in ('missing', 'gradle', 'drift'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                marker = Path(temp) / 'source-revision'
                marker.write_text('stale')
                revisions = [None, ValueError('source changed')] if failure == 'drift' else [None, None]
                build_error = subprocess.CalledProcessError(1, 'gradle') if failure == 'gradle' else None
                with patch.object(m, 'MARKER', marker), patch.object(m, 'assert_revision', side_effect=revisions):
                    with patch.object(m.subprocess, 'run', side_effect=build_error), patch.object(m.Path, 'is_file', return_value=failure != 'missing'):
                        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                            m.run('[]', 'false', 'Dockerfile.ci', REVISION, 'true')
                self.assertFalse(marker.exists())

    def test_sms_selection_is_strict_and_combines_with_bank_distributions(self):
        with self.assertRaises(ValueError):
            m.command('[]', 'false', 'yes')
        combined = m.command('[]', 'true', 'true')
        self.assertEqual(combined.count(':sms-sandbox:installDist'), 1)
        self.assertEqual(len([task for task in combined if task.endswith(':installDist')]), 7)

    def test_sms_context_provenance_and_runtime_preserve_normal_sandbox(self):
        rules = (ROOT / 'Dockerfile.sms-ci.dockerignore').read_text().splitlines()
        self.assertEqual(rules, ['**', '!.gradle/', '!.gradle/ci-bank-source-revision',
            '!infra/', '!infra/runtime/', '!infra/runtime/java-security.properties',
            '!sms-sandbox/', '!sms-sandbox/build/', '!sms-sandbox/build/install/',
            '!sms-sandbox/build/install/sms-sandbox/', '!sms-sandbox/build/install/sms-sandbox/**'])
        packaged = (ROOT / 'Dockerfile.sms-ci').read_text()
        normal = (ROOT / 'sms-sandbox/Dockerfile').read_text().split('FROM eclipse-temurin:21-jre\n', 1)[1]
        for line in normal.splitlines():
            if line and not line.startswith('COPY --from=build'):
                self.assertIn(line, packaged)
        self.assertIn('COPY --chown=bank:bank sms-sandbox/build/install/sms-sandbox/ ./', packaged)
        self.assertIn('test "${#CI_SOURCE_REVISION}" -eq 40', packaged)
        self.assertIn('test "$(cat /tmp/ci-bank-source-revision)" = "$CI_SOURCE_REVISION"', packaged)
        self.assertNotIn('gradlew', packaged)
        compose = (ROOT / 'compose.sms.yaml').read_text()
        self.assertIn('dockerfile: ${SMS_SANDBOX_DOCKERFILE:-sms-sandbox/Dockerfile}', compose)
        self.assertIn('CI_SOURCE_REVISION: ${BANK_SOURCE_REVISION:-}', compose)
        self.assertIn('test: ["CMD", "/opt/service/bin/sms-sandbox", "health"]', compose)
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        self.assertIn('SMS_SANDBOX_DOCKERFILE: Dockerfile.sms-ci', workflow)
        self.assertIn('NEED_SMS_IMAGE: ${{ needs.impact.outputs.sms }}', workflow)
        self.assertIn('docker compose -p "$project" -f compose.sms.yaml up --build -d', workflow)
        self.assertIn('python3 scripts/sms-sandbox-smoke.py --project "$project" --base-url http://127.0.0.1:18026', workflow)
        self.assertIn('docker compose -p "$SMS_TEST_PROJECT" -f compose.sms.yaml down --volumes', workflow)

if __name__ == '__main__':
    unittest.main()
