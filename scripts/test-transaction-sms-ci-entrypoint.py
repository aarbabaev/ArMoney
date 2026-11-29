"""Exercise the entrypoint's actual child cancellation without Docker or funding."""
import ast
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'scripts/run-transaction-sms-ci.sh').read_text()
BODY = SOURCE.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
TREE = ast.parse(BODY)

def functions():
    names = {'bounded_acceptance', 'acceptance_process'}
    tree = ast.Module(body=[node for node in TREE.body if isinstance(node, ast.FunctionDef) and node.name in names], type_ignores=[])
    scope = {'subprocess': subprocess, 'signal': signal, 'ROOT': ROOT, 'os': os}
    exec(compile(tree, 'entrypoint-functions', 'exec'), scope)
    return scope

class Entrypoint(unittest.TestCase):
    def test_preflight_rejects_context_and_unreviewed_image_pins(self):
        pins = next(ast.literal_eval(node.value) for node in TREE.body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'PINS' for target in node.targets))
        scope = {'ROOT': Path('/work/synthetic'), 'HOST': 'unix:///run/inner-docker/docker.sock',
                 'Path': Path, 're': __import__('re'), 'PINS': pins}
        tree = ast.Module(body=[node for node in TREE.body if isinstance(node, ast.FunctionDef)
                               and node.name in {'need', 'preflight'}], type_ignores=[])
        exec(compile(tree, 'entrypoint-preflight', 'exec'), scope)
        env = {'CI': 'true', 'ARMONEY_DISPOSABLE_CI': 'true', 'ARMONEY_SMS_ACCEPTANCE_ISOLATED': 'true',
               'DOCKER_HOST': scope['HOST'], 'GITHUB_WORKSPACE': '/work/synthetic'}
        self.assertEqual(scope['preflight'](env), pins)
        for change in ({'DOCKER_CONTEXT': 'host'}, {'SMS_CI_PYTHON_IMAGE': 'python:latest'},
                       {'SMS_CI_POSTGRES_IMAGE': 'postgres@sha256:' + 'a' * 64}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                scope['preflight'](dict(env, **change))

    def test_host_guard_precedes_all_subprocesses(self):
        previous = Path.cwd()
        try:
            os.chdir(ROOT)
            with patch.dict(os.environ, {}, clear=True), patch('subprocess.run') as run:
                with self.assertRaises(SystemExit) as failure:
                    exec(compile(BODY, 'entrypoint', 'exec'), {'__name__': '__main__'})
                self.assertEqual(failure.exception.code, 1)
                run.assert_not_called()
        finally:
            os.chdir(previous)

    @unittest.skipIf(os.name == 'nt', 'POSIX signal behavior requires Linux/Git Bash Python')
    def test_timeout_allows_real_child_finally_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            witness = Path(temp) / 'cleanup'
            program = "import time,pathlib\ntry:\n time.sleep(60)\nfinally:\n pathlib.Path(" + repr(str(witness)) + ").write_text('cleaned')\n"
            code, _, timeout, cancelled, forced = functions()['bounded_acceptance']([sys.executable, '-c', program], timeout=0.4, grace=2)
            self.assertTrue(witness.exists())
            self.assertTrue(timeout)
            self.assertFalse(cancelled or forced)
            self.assertNotEqual(code, 0)

    @unittest.skipIf(os.name == 'nt', 'POSIX signals require Linux')
    def test_sigterm_cancellation_allows_cleanup_witness(self):
        import time
        with tempfile.TemporaryDirectory() as temp:
            witness = Path(temp) / 'cleanup'
            ready = Path(temp) / 'ready'
            program = "import time,pathlib\npathlib.Path(" + repr(str(ready)) + ").touch()\ntry:\n time.sleep(60)\nfinally:\n pathlib.Path(" + repr(str(witness)) + ").touch()\n"
            definitions = '\n'.join(ast.unparse(node) for node in TREE.body if isinstance(node, ast.FunctionDef) and node.name in {'bounded_acceptance', 'acceptance_process'})
            harness = 'import subprocess,signal,pathlib,json,os\nROOT=pathlib.Path.cwd()\n' + definitions + '\nprint(json.dumps(bounded_acceptance(' + repr([sys.executable, '-c', program]) + ',timeout=30,grace=2)))'
            child = subprocess.Popen([sys.executable, '-c', harness], stdout=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 3
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                child.terminate()
                output, _ = child.communicate(timeout=4)
                code, _, timeout, cancelled, forced = json.loads(output)
                self.assertTrue(witness.exists() and cancelled)
                self.assertFalse(timeout or forced)
                self.assertNotEqual(code, 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    @unittest.skipIf(os.name == 'nt', 'POSIX signals require Linux')
    def test_unresponsive_child_is_killed_and_cannot_pass(self):
        program = 'import signal,time; signal.signal(signal.SIGINT,signal.SIG_IGN); time.sleep(60)'
        code, _, timeout, cancelled, forced = functions()['bounded_acceptance']([sys.executable, '-c', program], timeout=0.4, grace=0.2)
        self.assertTrue(timeout and forced)
        self.assertFalse(cancelled)
        self.assertNotEqual(code, 0)

    def test_report_is_persisted_before_launch_and_interruption_forces_false_cleanup(self):
        self.assertLess(BODY.index("with output.open('x'"), BODY.index('code, stdout, timed_out, cancelled, forced ='))
        self.assertIn("'cleanup': False", BODY)
        self.assertIn("'custody': marker", BODY)
        self.assertIn('not interrupted and code == 0', BODY)
        self.assertIn('need(success)', BODY)

if __name__ == '__main__':
    unittest.main()
