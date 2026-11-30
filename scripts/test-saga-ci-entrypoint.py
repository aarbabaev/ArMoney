"""Exercise the entrypoint's actual child cancellation without Docker or funding."""
import ast
import contextlib
import importlib.util
import io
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
SOURCE = (ROOT / 'scripts/run-saga-ci.sh').read_text()
BODY = SOURCE.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
TREE = ast.parse(BODY)
SAGA_SPEC = importlib.util.spec_from_file_location('saga_diagnostics', ROOT / 'scripts/saga-smoke.py')
SAGA = importlib.util.module_from_spec(SAGA_SPEC)
SAGA_SPEC.loader.exec_module(SAGA)

def functions():
    names = {'bounded_acceptance', 'acceptance_process'}
    tree = ast.Module(body=[node for node in TREE.body if isinstance(node, ast.FunctionDef) and node.name in names], type_ignores=[])
    scope = {'subprocess': subprocess, 'signal': signal, 'root': ROOT}
    exec(compile(tree, 'entrypoint-functions', 'exec'), scope)
    return scope

class Entrypoint(unittest.TestCase):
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
            harness = 'import subprocess,signal,pathlib,json\nroot=pathlib.Path.cwd()\n' + definitions + '\nprint(json.dumps(bounded_acceptance(' + repr([sys.executable, '-c', program]) + ',timeout=30,grace=2)))'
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
        self.assertLess(BODY.index("with output.open('x'"), BODY.index('returncode, stdout, timed_out, cancelled, forced ='))
        self.assertIn("'cleanup_verified': False", BODY)
        self.assertIn("'custody': marker", BODY)
        self.assertIn("'cleanup_verified': not interrupted", BODY)
        self.assertIn('need(not interrupted and returncode == 0', BODY)


class StaleDiagnostics(unittest.TestCase):
    def test_actual_boundary_marker_failure_keeps_original_substep_after_restore(self):
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.report={};events=[]
        smoke.scenario_pair=lambda *args:('synthetic-owner',{})
        smoke.drain=lambda:None;smoke.change=lambda action,roles:events.append(action)
        smoke.submit=lambda *args:({'id':'00000000-0000-0000-0000-000000000001','status':'PENDING'},0)
        smoke.begin_fixture=lambda *args:None;smoke.end_fixture=lambda:events.append('end')
        smoke.read_boundary=lambda:SAGA.need(False)
        smoke.eventually=lambda action,**kw:action()
        try:smoke.boundary_case('payment','published',stale=True)
        except SAGA.Failed as error:report=SAGA.closed_failure(error)
        else:self.fail('Expected original marker failure')
        value=report['stale_diagnostic']
        self.assertEqual(value,{'substep':'MARKER','assertion_category':'MARKER','service_role':'payment','last_retry_category':'NONE'})
        self.assertIn('end',events);self.assertEqual(events[-1],'start')
        self.assertIn('boundary_case',[v['function']for v in report['saga_diagnostic']['trace']])
    def test_actual_expiry_retry_failure_class_is_closed_and_preserved(self):
        for error,expected in ((SAGA.Failed('private-canary'),'SAGA_GUARD'),(SAGA.K.Failed('private-canary'),'KAFKA_GUARD')):
            SAGA.stale_checkpoint('EXPIRY','payment')
            smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke)
            def action():raise error
            with patch.object(SAGA.time,'monotonic',side_effect=[0,1]):
                with self.assertRaises(SAGA.Failed)as caught:smoke.eventually(action,seconds=0)
            value=SAGA.closed_failure(caught.exception)
            self.assertEqual(value['stale_diagnostic']['last_retry_category'],expected);self.assertNotIn('private-canary',json.dumps(value))
    def test_unknown_or_private_stale_context_is_not_published(self):
        for changed in ({'substep':'private-canary'}, {'extra':'private-canary'}, {'last_retry_category':[]}, {'service_role':'private-canary'}):
            error=SAGA.Failed('private-canary');error.stale_context={'substep':'EXPIRY','assertion_category':'EXPIRY','service_role':'payment','last_retry_category':'NONE',**changed}
            self.assertNotIn('stale_diagnostic',SAGA.closed_failure(error));self.assertNotIn('private-canary',json.dumps(SAGA.closed_failure(error)))


class ConcurrentDiagnostics(unittest.TestCase):
    def test_actual_exception_retains_thread_local_clause_after_other_worker_changes(self):
        import concurrent.futures,threading
        barrier=threading.Barrier(2)
        def fail(role,clause):
            SAGA.load_step('ADMIT_PENDING');SAGA.inventory_clause(clause,role);barrier.wait()
            try:SAGA.need(False)
            except SAGA.Failed as error:return error
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(fail,'payment-a','BANK_IMAGE');b=pool.submit(fail,'ledger-b','BANK_MOUNTS')
            errors=[a.result(),b.result()]
        SAGA.load_step('RESTORE_HANDLERS');SAGA.inventory_clause('COMPLETE_GRAPH')
        for error,role,clause in zip(errors,('payment-a','ledger-b'),('BANK_IMAGE','BANK_MOUNTS')):
            value=SAGA.closed_failure(error)['saga_diagnostic']
            self.assertEqual(value['substep'],'ADMIT_PENDING');self.assertEqual(value['inventory_clause'],clause);self.assertEqual(value['service_role'],role)
            self.assertLessEqual(len(value['trace']),6)
    def test_private_canary_and_unknown_diagnostic_fields_never_publish(self):
        error=SAGA.Failed('private-token-phone-body')
        error.load_context={'substep':'private-token-phone-body','inventory_clause':'private-token-phone-body','service_role':'private-token-phone-body','body':'private-token-phone-body'}
        value=SAGA.closed_failure(error)['saga_diagnostic']
        self.assertEqual(value,{'substep':'UNKNOWN','inventory_clause':'NONE','service_role':'NONE','trace':[]})
        self.assertNotIn('private-token',json.dumps(SAGA.closed_failure(error)))
    def test_real_guard_trace_has_only_six_static_function_line_frames(self):
        SAGA.load_step('ASSERT_PAYMENTS');SAGA.inventory_clause('BANK_IMAGE','payment-a')
        try:SAGA.need(False)
        except SAGA.Failed as error:value=SAGA.closed_failure(error)['saga_diagnostic']
        self.assertTrue(value['trace'])
        for frame in value['trace']:
            self.assertEqual(set(frame),{'function','line'});self.assertIn(frame['function'],SAGA.DIAGNOSTIC_FUNCTIONS);self.assertIs(type(frame['line']),int)


class SetupDiagnostics(unittest.TestCase):
    def smoke(self):
        smoke = SAGA.SagaSmoke.__new__(SAGA.SagaSmoke)
        smoke.report = {'phase': 'KAFKA_SETUP', 'core': {}, 'full_boundary_matrix': {}, 'cleanup_verified': False}
        smoke.kafka = SAGA.K.Smoke.__new__(SAGA.K.Smoke)
        smoke.kafka.env = {}
        smoke.kafka.phase = 'prepare'
        return smoke

    def test_fake_docker_storage_failure_retains_only_finite_format_metadata(self):
        smoke = self.smoke()
        canary = 'synthetic-secret-canary@example.invalid'
        result = subprocess.CompletedProcess([], 1, '',
            'ARMONEY_KAFKA_FORMAT_STAGE=STORAGE_TOOL\nOutOfMemoryError\n' + canary)
        with patch.object(SAGA.K.subprocess, 'run', return_value=result) as run, contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SAGA.K.Failed):
                smoke.setup_call('FORMAT_NODE', lambda: smoke.kafka.docker('compose', 'run', 'kafka-controller-1'),
                                 'kafka-controller-1', 'format')
        run.assert_called_once()
        self.assertEqual(smoke.report['kafka_setup'], {'step': 'FORMAT_NODE', 'node': 'kafka-controller-1', 'status': 'FAILED'})
        failure = smoke.report['failure']
        self.assertEqual(failure['exit_code'], 1)
        self.assertEqual(failure['format_stage'], 'STORAGE_TOOL')
        self.assertEqual(failure['storage_tool_category'], 'OOM')
        self.assertNotIn(canary, json.dumps(smoke.report))

    def test_real_python_child_timeout_is_distinct_from_outer_acceptance_timeout(self):
        smoke = self.smoke()
        original_run = subprocess.run
        def python_fixture(*args, **kwargs):
            # Exercise real TimeoutExpired conversion without launching Docker.
            return original_run([sys.executable, '-c', 'import time; time.sleep(5)'],
                                capture_output=True, text=True, timeout=kwargs['timeout'])
        with patch.object(SAGA.K.subprocess, 'run', side_effect=python_fixture), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SAGA.K.Failed):
                smoke.setup_call('START_QUORUM', lambda: smoke.kafka.docker('compose', 'up', timeout=0.05),
                                 kafka_phase='initial-start')
        self.assertEqual(smoke.report['failure']['timeout_category'], 'COMMAND_TIMEOUT')
        self.assertEqual(smoke.report['failure']['exit_code'], -1)
        self.assertEqual(smoke.report['failure']['errors'], ['TimeoutException'])
        self.assertEqual(smoke.report['kafka_setup']['step'], 'START_QUORUM')

    def test_unknown_or_injected_exception_prose_is_not_a_report_channel(self):
        for error in (RuntimeError('synthetic-secret-canary'),
                      SAGA.K.Failed('Docker failure: phase=format operation=secret-canary subcommand=run principal=admin node=none exit=1 errors=secret-canary format_stage=secret-canary format_reason=secret-canary')):
            failure = SAGA.closed_failure(error)
            self.assertNotIn('secret-canary', json.dumps(failure))
            self.assertEqual(failure['operation'], 'unknown')

    def test_primary_setup_failure_survives_cleanup_failure_and_business_never_runs(self):
        smoke = self.smoke()
        primary = SAGA.K.Failed('ISR convergence timed out')
        smoke.prepare = lambda: smoke.setup_call('WAIT_ISR', lambda: (_ for _ in ()).throw(primary), kafka_phase='topics')
        smoke.run_core = lambda: self.fail('business/funding reached after setup failure')
        smoke.cleanup = lambda: (_ for _ in ()).throw(OSError('synthetic-private-path'))
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SAGA.K.Failed) as raised:
            SAGA.execute_suite(smoke, 'full')
        self.assertIs(raised.exception, primary)
        record = json.loads(output.getvalue().splitlines()[-1])
        self.assertEqual(record['failure']['timeout_category'], 'CONVERGENCE_TIMEOUT')
        self.assertEqual(record['cleanup_failure']['failure_class'], 'OS_ERROR')
        self.assertFalse(record['cleanup_verified'])
        self.assertEqual(record['core'], {})
        self.assertNotIn('synthetic-private-path', output.getvalue())

    def test_cleanup_failure_after_success_still_fails_the_suite(self):
        smoke = self.smoke()
        smoke.prepare = lambda: None
        smoke.run_core = lambda: None
        smoke.cleanup = lambda: (_ for _ in ()).throw(OSError('synthetic-private-path'))
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(OSError):
            SAGA.execute_suite(smoke, 'core')
        self.assertEqual(smoke.report['cleanup_failure']['failure_class'], 'OS_ERROR')

    def test_isr_timeout_retains_the_last_closed_probe_failure(self):
        smoke = self.smoke()
        smoke.kafka = SAGA.DiagnosedKafka.__new__(SAGA.DiagnosedKafka)
        smoke.kafka.env = {}
        result = subprocess.CompletedProcess([], 1, '', 'SSLHandshakeException synthetic-secret-canary')
        def convergence():
            try:
                smoke.kafka.docker('compose', 'run', 'kafka-client')
            except SAGA.K.Failed:
                raise SAGA.K.Failed('ISR convergence timed out') from None
        with patch.object(SAGA.K.subprocess, 'run', return_value=result), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SAGA.K.Failed):
                smoke.setup_call('WAIT_ISR', convergence, kafka_phase='topics')
        self.assertEqual(smoke.report['failure']['timeout_category'], 'CONVERGENCE_TIMEOUT')
        self.assertEqual(smoke.report['last_kafka_command_failure']['errors'], ['SSLHandshakeException'])
        self.assertEqual(smoke.report['last_kafka_command_failure']['exit_code'], 1)
        self.assertNotIn('synthetic-secret-canary', json.dumps(smoke.report))

if __name__ == '__main__':
    unittest.main()
