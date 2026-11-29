"""Actual bounded subprocess diagnostics; no Docker, network or builds."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sso_build', ROOT / 'sso-service/provider/rpc-acceptance/build-manual.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
R = B.R

class DiagnosticsTests(unittest.TestCase):
    def runner(self):
        value = R.Runner.__new__(R.Runner)
        value.manual = None
        value.environment = dict(os.environ)
        return value

    def test_nonzero_exit_retains_only_finite_metadata(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', "import sys;print('PRIVATE_SENTINEL');sys.exit(7)"])
        self.assertEqual(error.exception.metadata['exit_code'], 7)
        self.assertNotIn('PRIVATE_SENTINEL', str(error.exception))

    def test_timeout_is_distinct(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', 'import time;time.sleep(10)'], timeout=0.05)
        self.assertTrue(error.exception.metadata['timeout'])

    def test_output_overflow_keeps_original_limit(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', "import sys;sys.stdout.write('x'*140000)"])
        self.assertTrue(error.exception.metadata['output_overflow'])
        self.assertFalse(error.exception.metadata['timeout'])

    def test_build_diagnostics_only_retains_closed_category(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable,'-c',"import sys;print('PRIVATE_SENTINEL Could not resolve all files');sys.exit(1)"],build_diagnostics=True)
        self.assertEqual(error.exception.metadata['build_failure_category'],'dependency_resolution')
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(error.exception.metadata))
        self.assertEqual(R.classify_build_output([b'PRIVATE_SENTINEL',b'']), 'unclassified')
        self.assertEqual(R.classify_build_output([b'Downloading from https://services.gradle.org/distributions/gradle-8.14.3-bin.zip failed: timeout',b'']), 'wrapper_distribution_timeout')
        self.assertEqual(R.classify_build_stage([b'Downloading https://services.gradle.org/distributions/gradle-8.14.3-bin.zip',b'']), 'gradle_wrapper_distribution')
        self.assertEqual(R.classify_build_stage([b'RUN bash sso-service/provider/package-provider.sh',b'> Task :test']), 'provider_tests')
        self.assertEqual(R.classify_build_stage([b'PRIVATE_SENTINEL arbitrary-task',b'']), 'unclassified')

    def test_failed_child_receipts_are_closed_and_do_not_copy_private_fields(self):
        payload={'phase':'synthetic_rpc_bundle','status':'not_verified','checkpoint':'pki','category':'ValueError','private':'PRIVATE_SENTINEL'}
        script="import sys;print('PRIVATE_SENTINEL');print("+repr(json.dumps(payload))+");sys.exit(1)"
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable,'-c',script],child_diagnostics=True)
        self.assertEqual(error.exception.metadata['child_receipts'],[{'phase':'synthetic_rpc_bundle','status':'not_verified','checkpoint':'pki','category':'ValueError'}])
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(error.exception.metadata))
        self.assertEqual(R.sanitized_child_receipts([b'{"phase":{},"status":[]}\n',b'']),[])

    def test_wrapper_admission_failure_emits_fixed_json_without_external_calls(self):
        import subprocess
        value=subprocess.run(['bash',str(ROOT/'scripts/run-sso-rpc-acceptance.sh')],cwd=ROOT,env={**os.environ,'CI':'false'},capture_output=True)
        self.assertNotEqual(value.returncode,0)
        self.assertEqual(json.loads(value.stdout),{'phase':'rpc_acceptance_wrapper','status':'not_verified','checkpoint':'admission','category':'command_failed'})

    def test_checkpoint_and_terminal_failure_replace_pending_report(self):
        with tempfile.TemporaryDirectory() as directory:
            B.report = Path(directory) / 'report.json'
            B.result = {'status':'pending', 'github_ci_green':False}
            B.checkpoint('images','SSO','docker_build')
            self.assertEqual(json.loads(B.report.read_text())['role'], 'SSO')
            B.failed(R.CommandFailure(9, output_overflow=True))
            value = json.loads(B.report.read_text())
            self.assertEqual(value['status'], 'not_verified')
            self.assertEqual(value['operation'], 'docker_build')
            self.assertEqual(value['failure']['exit_code'],9)
            self.assertTrue(value['failure']['output_overflow'])
            B.failed(ValueError('PRIVATE_SENTINEL'))
            self.assertNotIn('PRIVATE_SENTINEL', B.report.read_text())
            self.assertEqual(json.loads(B.report.read_text())['failure'], {'exception_class':'ValueError'})
            B.report = None

if __name__ == '__main__':
    unittest.main()
