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


class HttpProbeLifecycle(unittest.TestCase):
    def fixture(self,directory,barrier=None,network_started=None,network_release=None,removed=None,bad_image=False,bad_owner=False,timeout=False,cleanup_fail=False):
        import threading
        from types import SimpleNamespace
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.project='armoney-saga-test-'+'a'*32;smoke.token='a'*32
        smoke.control_lock=threading.RLock();smoke.http_owned={};smoke.known={};smoke.owned=True
        smoke.compose_path=Path(directory)/'compose.json';smoke.compose_path.write_text('immutable');smoke.compose_hash=SAGA.hashlib.sha256(smoke.compose_path.read_bytes()).digest()
        image='sha256:'+'b'*64;smoke.marker={'images':{'curl':image}};smoke.kafka=SimpleNamespace(project='armoney-kafka-test-'+'a'*32,env={})
        should_timeout=timeout
        defaults={'User':'curl_user','Entrypoint':['curl'],'Env':['PATH=/usr/bin']};rows={};calls=[];counter=[0]
        def docker(*args,input=None,timeout=90,check=True):
            calls.append((args,input,timeout))
            if args[:2]==('image','inspect'):value=json.dumps([{'Config':defaults}])
            elif args[0]=='ps':value='\n'.join(rows) if '--no-trunc' in args else ''
            elif args[0]=='create':
                counter[0]+=1;identity=f'{counter[0]:064x}';labels={args[i+1].split('=',1)[0]:args[i+1].split('=',1)[1] for i,v in enumerate(args) if v=='--label'};name=args[args.index('--name')+1];command=list(args[args.index(image)+1:])
                if bad_owner:labels['com.docker.compose.project']='foreign-project'
                rows[identity]={'Id':identity,'Name':'/'+name,'Image':'sha256:'+'c'*64 if bad_image else image,'Config':dict(defaults,Labels=labels,Cmd=command,OpenStdin=True,Tty=False),'HostConfig':{'ReadonlyRootfs':True,'CapDrop':['ALL'],'SecurityOpt':['no-new-privileges:true'],'Memory':64*1024**2,'PidsLimit':32,'AutoRemove':False,'NetworkMode':smoke.project+'_bank'},'NetworkSettings':{'Networks':{smoke.project+'_bank':{}},'Ports':{}},'Mounts':[],'State':{'Running':False,'ExitCode':0}}
                value=identity
            elif args[0]=='inspect':value=json.dumps([rows[args[1]]])
            elif args[0]=='start':
                if network_started:network_started.set()
                if barrier:barrier.wait(timeout=3)
                if network_release:self.assertTrue(network_release.wait(timeout=3))
                if should_timeout:raise subprocess.TimeoutExpired(['docker','start'],1)
                value='{}\n202'
            elif args[0]=='rm':
                if cleanup_fail:raise SAGA.Failed('private-cleanup-canary')
                rows.pop(args[-1]);value=''
                if removed:removed.set()
            else:raise AssertionError('Unexpected fake control operation')
            return subprocess.CompletedProcess(args,0,value,'')
        smoke.docker=docker
        return smoke,rows,calls
    def test_eight_network_requests_overlap_and_configuration_is_stdin_only(self):
        import concurrent.futures,threading
        with tempfile.TemporaryDirectory()as directory:
            smoke,rows,calls=self.fixture(directory,barrier=threading.Barrier(8))
            with concurrent.futures.ThreadPoolExecutor(max_workers=8)as pool:results=list(pool.map(lambda _:smoke.http_probe('PRIVATE_CONFIG_CANARY'),range(8)))
            self.assertEqual(len(results),8);self.assertFalse(rows);self.assertFalse(smoke.http_owned)
            for args,data,seconds in calls:
                self.assertNotIn('PRIVATE_CONFIG_CANARY',str(args));self.assertNotIn('--rm',args)
                if data is not None:self.assertEqual(args[0],'start');self.assertEqual(data,'PRIVATE_CONFIG_CANARY')
                self.assertLessEqual(seconds,90)
    def test_list_to_inspect_snapshot_blocks_concurrent_probe_removal(self):
        import threading
        with tempfile.TemporaryDirectory()as directory:
            started=threading.Event();release_network=threading.Event();listed=threading.Event();release_snapshot=threading.Event();removed=threading.Event();errors=[]
            smoke,rows,calls=self.fixture(directory,network_started=started,network_release=release_network,removed=removed)
            def snapshot(complete):listed.set();self.assertTrue(release_snapshot.wait(timeout=3));return 'fully-inspected'
            smoke.inventory_snapshot=snapshot
            def request():
                try:smoke.http_probe('PRIVATE_CONFIG_CANARY')
                except BaseException as e:errors.append(e)
            http=threading.Thread(target=request);http.start();self.assertTrue(started.wait(timeout=3))
            inventory=threading.Thread(target=smoke.inventory);inventory.start();self.assertTrue(listed.wait(timeout=3));release_network.set()
            self.assertFalse(removed.wait(timeout=.05));release_snapshot.set();http.join(timeout=3);inventory.join(timeout=3)
            self.assertFalse(http.is_alive());self.assertFalse(inventory.is_alive());self.assertFalse(errors);self.assertTrue(removed.is_set())
    def test_unowned_actor_is_not_started_or_removed(self):
        with tempfile.TemporaryDirectory()as directory:
            smoke,rows,calls=self.fixture(directory,bad_owner=True)
            with self.assertRaises(SAGA.Failed):smoke.http_probe('PRIVATE_CONFIG_CANARY')
            self.assertFalse(any(args[0] in ('start','rm')for args,_,_ in calls));self.assertTrue(smoke.http_owned)

    def test_exit_admission_failure_records_container_code_before_cleanup(self):
        with tempfile.TemporaryDirectory()as directory:
            smoke,rows,calls=self.fixture(directory);original=smoke.docker;started=[False]
            def inspect_failed_exit(*args,**kwargs):
                value=original(*args,**kwargs)
                if args[0]=='start':started[0]=True
                if args[0]=='inspect' and started[0]:
                    data=json.loads(value.stdout);data[0]['State']['ExitCode']=17;value.stdout=json.dumps(data);SAGA.http_fact(command_category='DOCKER_INSPECT',returncode=0)
                return value
            smoke.docker=inspect_failed_exit;SAGA.http_begin('payment-a')
            try:
                try:smoke.http_probe('PRIVATE_CONFIG_CANARY')
                except SAGA.Failed as error:failure=SAGA.closed_failure(error)
                else:self.fail('Container nonzero exit must fail')
                self.assertEqual(failure['http_failure']['stage'],'EXIT_ADMIT');self.assertEqual(failure['http_failure']['container_exit_code'],17);self.assertFalse(rows);self.assertNotIn('PRIVATE_',json.dumps(failure))
            finally:SAGA._DIAGNOSTIC.http_context=None

    def test_listed_container_inspect_failure_reports_only_closed_reason(self):
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.resources=lambda:(['a'*64],[],[])
        def disappeared(*args,**kw):raise SAGA.Failed('PRIVATE_INSPECT_STDERR_CANARY')
        smoke.docker=disappeared
        try:smoke.inventory_once()
        except SAGA.Failed as error:report=SAGA.closed_failure(error)
        else:self.fail('Expected missing listed container guard')
        self.assertEqual(report['inventory_reason'],'INSPECT_LISTED_CONTAINER');self.assertNotIn('PRIVATE_INSPECT_STDERR_CANARY',json.dumps(report))

    def test_single_deadline_clips_controls_and_expiry_retains_known_actor(self):
        with tempfile.TemporaryDirectory()as directory:
            smoke,rows,calls=self.fixture(directory);clock=[0];original=smoke.docker
            def elapsed(*args,**kwargs):
                result=original(*args,**kwargs)
                if args[0]=='start':clock[0]=46
                return result
            smoke.docker=elapsed
            with patch.object(SAGA.time,'monotonic',side_effect=lambda:clock[0]):
                try:smoke.http_probe('PRIVATE_CONFIG_CANARY')
                except SAGA.Failed as error:value=SAGA.closed_failure(error)
                else:self.fail('Expired operation must fail')
            self.assertFalse(value['http_cleanup_verified']);self.assertTrue(smoke.http_owned);self.assertFalse(any(args[0]=='rm'for args,_,_ in calls));self.assertFalse(hasattr(SAGA._DIAGNOSTIC,'http_deadline'))
            SAGA._DIAGNOSTIC.http_deadline=100
            try:
                result=subprocess.CompletedProcess([],0,'','')
                with patch.object(SAGA.time,'monotonic',side_effect=[60,70]),patch.object(SAGA.subprocess,'run',return_value=result)as command:
                    SAGA.SagaSmoke.docker(smoke,'inspect','known',timeout=90);SAGA.SagaSmoke.docker(smoke,'inspect','known',timeout=90)
                self.assertEqual([v.kwargs['timeout']for v in command.call_args_list],[40,30])
            finally:del SAGA._DIAGNOSTIC.http_deadline

    def test_unknown_actor_never_starts_and_timeout_cleanup_uncertainty_fails_closed(self):
        for bad,timeout,cleanup in ((True,False,False),(False,True,False),(False,True,True)):
            with tempfile.TemporaryDirectory()as directory:
                smoke,rows,calls=self.fixture(directory,bad_image=bad,timeout=timeout,cleanup_fail=cleanup)
                try:smoke.http_probe('PRIVATE_CONFIG_CANARY')
                except BaseException as error:failure=SAGA.closed_failure(error)
                else:self.fail('Expected fail-closed probe operation')
                if bad:self.assertFalse(any(args[0]=='start' for args,_,_ in calls))
                if cleanup or bad:self.assertFalse(failure['http_cleanup_verified']);self.assertTrue(smoke.http_owned)
                else:self.assertFalse(rows)
                self.assertNotIn('PRIVATE_CONFIG_CANARY',json.dumps(failure));self.assertFalse(hasattr(SAGA._DIAGNOSTIC,'http_deadline'))


class HttpRetryDiagnostics(unittest.TestCase):
    def test_actual_http_503_predicate_deadline_preserves_status_role_and_no_stale_next_retry(self):
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.env={'SAGA_INTERNAL_KEY':'PRIVATE_HEADER_CANARY'};smoke.inventory=lambda:None
        responses=[]
        def response(config):
            responses.append(config);return subprocess.CompletedProcess([],0,'{"private":"PRIVATE_BODY_CANARY"}\n503','')
        smoke.http_probe=response
        with patch.object(SAGA.time,'monotonic',side_effect=[0,1]):
            try:smoke.eventually(lambda:smoke.http('GET','user-service','/health/ready'),lambda value:value[0]==200,seconds=0)
            except SAGA.Failed as error:failure=SAGA.closed_failure(error)
            else:self.fail('Readiness must remain nonPASS')
        retry=failure['retry_failure'];self.assertEqual(retry['category'],'PREDICATE_NOT_MET');self.assertEqual(retry['http']['http_status'],503);self.assertEqual(retry['http']['target_role'],'user-service');self.assertEqual(len(responses),1)
        self.assertNotIn('PRIVATE_',json.dumps(failure));self.assertIsNone(SAGA._DIAGNOSTIC.http_context)
        with patch.object(SAGA.time,'monotonic',side_effect=[0,1]):
            try:smoke.eventually(lambda:False,seconds=0)
            except SAGA.Failed as error:next_failure=SAGA.closed_failure(error)
        self.assertIsNone(next_failure['retry_failure']['http'])
    def test_actual_cli_nonzero_and_timeout_snapshots_survive_later_cleanup_context(self):
        from types import SimpleNamespace
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.kafka=SimpleNamespace(env={})
        for timeout in (False,True):
            SAGA.http_begin('payment-a');SAGA.http_fact(stage='ATTACH')
            result=subprocess.CompletedProcess([],7,'PRIVATE_STDOUT_CANARY','PRIVATE_STDERR_CANARY')
            side=subprocess.TimeoutExpired(['PRIVATE_ARG_CANARY'],1) if timeout else None
            with patch.object(SAGA.subprocess,'run',return_value=result,side_effect=side)as command:
                try:smoke.docker('start','--attach','--interactive','known')
                except BaseException as error:
                    SAGA.http_fact(stage='REMOVE',command_category='DOCKER_LIST',returncode=0)
                    failure=SAGA.closed_failure(error)
                else:self.fail('Expected real command guard')
            self.assertEqual(command.call_count,1);http=failure['http_failure'];self.assertEqual(http['stage'],'ATTACH');self.assertEqual(http['command_category'],'DOCKER_START')
            self.assertEqual(http['returncode'],None if timeout else 7);self.assertEqual(http['timeout_category'],'SUBPROCESS_TIMEOUT' if timeout else 'NONE');self.assertNotIn('PRIVATE_',json.dumps(failure))
            SAGA._DIAGNOSTIC.http_context=None
    def test_eventual_deadline_keeps_last_actual_cli_failure_after_http_context_clears(self):
        from types import SimpleNamespace
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.env={'SAGA_INTERNAL_KEY':'PRIVATE_HEADER_CANARY'};smoke.kafka=SimpleNamespace(env={});smoke.inventory=lambda:None
        def failed_probe(config):
            SAGA.http_fact(stage='ATTACH')
            try:return SAGA.SagaSmoke.docker(smoke,'start','--attach','known')
            except SAGA.Failed as error:error.http_cleanup_verified=False;raise
        smoke.http_probe=failed_probe;result=subprocess.CompletedProcess([],7,'PRIVATE_STDOUT_CANARY','PRIVATE_STDERR_CANARY')
        with patch.object(SAGA.subprocess,'run',return_value=result)as command,patch.object(SAGA.time,'monotonic',side_effect=[0,1]):
            try:smoke.eventually(lambda:smoke.http('GET','ledger-b','/health/ready'),lambda value:value[0]==200,seconds=0)
            except SAGA.Failed as error:failure=SAGA.closed_failure(error)
            else:self.fail('Expected deadline failure')
        self.assertEqual(command.call_count,1);retry=failure['retry_failure'];self.assertEqual(retry['category'],'SAGA_GUARD');self.assertEqual(retry['http']['stage'],'ATTACH');self.assertEqual(retry['http']['returncode'],7);self.assertEqual(retry['http']['target_role'],'ledger-b');self.assertFalse(failure['http_cleanup_verified']);self.assertIsNone(SAGA._DIAGNOSTIC.http_context);self.assertNotIn('PRIVATE_',json.dumps(failure))

    def test_closed_http_and_retry_reject_unknown_fields_types_and_private_canaries(self):
        SAGA.http_begin('user-service');valid=SAGA.validated_http(SAGA._DIAGNOSTIC.http_context)
        for change in ({'raw':'PRIVATE_CANARY'},{'http_status':True},{'http_status':999},{'command_category':['PRIVATE_CANARY']},{'stage':'PRIVATE_CANARY'},{'target_role':'PRIVATE_CANARY'},{'returncode':False}):
            error=SAGA.Failed('PRIVATE_CANARY');error.http_failure={**valid,**change};error.retry_failure={'category':'SAGA_GUARD','http':error.http_failure}
            failure=SAGA.closed_failure(error);self.assertNotIn('http_failure',failure);self.assertNotIn('retry_failure',failure);self.assertNotIn('PRIVATE_CANARY',json.dumps(failure))
        SAGA._DIAGNOSTIC.http_context=None


class StaleDiagnostics(unittest.TestCase):
    def snapshot_failure(self, token=None, event='00000000-0000-0000-0000-000000000002', marked=None, payload_hash='PRIVATE_HASH_CANARY', original=None):
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke);smoke.report={};queries=[];cleanup=[]
        smoke.scenario_pair=lambda *args:('PRIVATE_OWNER_CANARY',{})
        smoke.drain=lambda:None;smoke.change=lambda *args:None
        smoke.submit=lambda *args:({'id':'00000000-0000-0000-0000-000000000001','status':'PENDING'},0)
        smoke.begin_fixture=lambda *args:None
        smoke.end_fixture=lambda:cleanup.append(SAGA.stale_checkpoint('RESTORE','payment'))
        smoke.read_boundary=lambda:{'hash':'PRIVATE_HASH_CANARY'}
        smoke.eventually=lambda action,**kw:action()
        snapshot={'event':event,'token':token,'marked':marked,'hash':payload_hash,'attempts':1}
        def sql(db,query):queries.append((db,query));return json.dumps(snapshot)
        smoke.sql=sql
        real_need=SAGA.need
        def guard(ok):
            if not ok and original is not None:raise original
            return real_need(ok)
        with patch.object(SAGA,'need',side_effect=guard):
            try:smoke.boundary_case('payment','published',stale=True)
            except Exception as error:failure=error
            else:self.fail('Original strict snapshot guard must fail')
        self.assertEqual(len(queries),1);self.assertEqual(queries[0][0],'payment-db')
        self.assertTrue(queries[0][1].startswith('SELECT json_build_object('))
        self.assertNotIn('; ',queries[0][1]);self.assertEqual(len(cleanup),1)
        return failure,SAGA.closed_failure(failure)

    def test_null_token_witness_uses_existing_read_and_preserves_original_guard(self):
        error,report=self.snapshot_failure()
        self.assertIsInstance(error,SAGA.Failed)
        self.assertEqual(report['stale_diagnostic'],{'substep':'SNAPSHOT','assertion_category':'SNAPSHOT','service_role':'payment','last_retry_category':'NONE','snapshot_witness':{'token_is_null':True,'marked_is_null':True,'hash_matches_marker':True,'event_is_canonical':True}})
        self.assertNotIn('PRIVATE_',json.dumps(report))

    def test_snapshot_witness_preserves_failure_identity_before_cleanup(self):
        original=SAGA.Failed('PRIVATE_ERROR_CANARY')
        error,report=self.snapshot_failure(original=original)
        self.assertIs(error,original);self.assertEqual(report['stale_diagnostic']['substep'],'SNAPSHOT')
        self.assertNotIn('PRIVATE_',json.dumps(report))

    def test_nonnull_invalid_token_and_invalid_event_remain_failures(self):
        for changes,expected in (({'token':'PRIVATE_TOKEN_CANARY'},True),({'event':'PRIVATE_EVENT_CANARY'},False)):
            error,report=self.snapshot_failure(**changes)
            self.assertIsInstance(error,SAGA.Failed)
            witness=report['stale_diagnostic']['snapshot_witness']
            self.assertEqual(witness['event_is_canonical'],expected)
            self.assertEqual(witness['token_is_null'],'token' not in changes)
            self.assertNotIn('PRIVATE_',json.dumps(report))

    def test_hash_and_marked_guard_still_fails_with_closed_facts(self):
        for changes in ({'payload_hash':'PRIVATE_DIFFERENT_HASH_CANARY'},{'marked':'PRIVATE_MARKED_CANARY'}):
            error,report=self.snapshot_failure(token='00000000-0000-0000-0000-000000000003',**changes)
            self.assertIsInstance(error,SAGA.Failed)
            witness=report['stale_diagnostic']['snapshot_witness']
            self.assertFalse(witness['token_is_null'])
            self.assertEqual(witness['hash_matches_marker'],'payload_hash' not in changes)
            self.assertEqual(witness['marked_is_null'],'marked' not in changes)
            self.assertNotIn('PRIVATE_',json.dumps(report))

    def test_snapshot_witness_schema_rejects_extra_private_or_nonboolean_fields(self):
        base={'substep':'SNAPSHOT','assertion_category':'SNAPSHOT','service_role':'payment','last_retry_category':'NONE'}
        valid={'token_is_null':True,'marked_is_null':True,'hash_matches_marker':True,'event_is_canonical':True}
        for change in ({'raw':'PRIVATE_CANARY'},{'token_is_null':1},{'event_is_canonical':'PRIVATE_CANARY'}):
            error=SAGA.Failed('PRIVATE_CANARY');error.stale_context={**base,'snapshot_witness':{**valid,**change}}
            self.assertNotIn('stale_diagnostic',SAGA.closed_failure(error))
            self.assertNotIn('PRIVATE_',json.dumps(SAGA.closed_failure(error)))
        for malformed in (None,[],{}, {'token_is_null':True}):
            error=SAGA.Failed('PRIVATE_CANARY');error.stale_context={**base,'snapshot_witness':malformed}
            self.assertIsNone(SAGA.stale_diagnostic(error))
        error=SAGA.Failed('PRIVATE_CANARY');error.stale_context=base
        self.assertEqual(SAGA.stale_diagnostic(error),base)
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


class StalePaymentLedgerIsolation(unittest.TestCase):
    LEDGERS=('ledger-a','ledger-b')
    BROKERS=('kafka-broker-1','kafka-broker-2','kafka-broker-3')

    def fixture(self, failures=None, role='payment', phase='published', stale=True):
        smoke=SAGA.SagaSmoke.__new__(SAGA.SagaSmoke)
        smoke.report={'full_boundary_matrix':{}};smoke.fixture={'id':'synthetic-fixture'}
        events=[];running={name:True for name in self.LEDGERS};counts={};failures=failures or {}
        isolated=stale and role=='payment' and phase=='published'
        marker={'hash':'synthetic-hash','topic':'synthetic-topic','partition':0,'offset':0}
        def record(name, detail=None):
            events.append((name,detail));counts[name]=counts.get(name,0)+1
            error=failures.get(name+':'+str(counts[name]),failures.get(name))
            if error is not None:raise error
        def assay(name):
            if isolated:self.assertEqual(running,dict.fromkeys(self.LEDGERS,False),name)
            record(name)
        def change(action, roles):
            record('change',(action,roles))
            if action=='stop' and roles==self.LEDGERS:
                running['ledger-a']=False
                record('ledger_stop')
                running['ledger-b']=False
            elif action=='start':
                if roles==self.BROKERS:record('broker_start')
                if roles==('payment-a','payment-b'):record('payment_start')
                for ledger in roles:
                    if ledger in running:
                        record('ledger_start_'+ledger)
                        running[ledger]=True
        def submit(*args):
            record('submit');return {'id':'00000000-0000-0000-0000-000000000001','status':'PENDING'},0
        def read_boundary(suffix=''):
            assay('ack' if suffix else 'marker');return marker
        def sql(db, query):
            if query.startswith('SELECT json_build_object('):
                assay('snapshot')
                return json.dumps({'event':'00000000-0000-0000-0000-000000000002','token':'00000000-0000-0000-0000-000000000003','hash':marker['hash'],'marked':None,'attempts':1})
            if query.startswith('CREATE TABLE'):assay('audit_create');return ''
            if query.startswith('DROP TRIGGER'):record('audit_drop');return ''
            if 'lease_until<clock_timestamp()' in query:assay('natural_expiry');return 't'
            if 'IS NOT NULL AND EXISTS' in query:assay('peer_marked');return 't'
            if query.startswith('SELECT json_build_array('):
                assay('snapshot_stable' if counts.get('snapshot_before_ack') else 'snapshot_before_ack');return 'stable'
            if query.startswith('SELECT coalesce(json_agg('):
                assay('audit_stable' if counts.get('audit_before_ack') else 'audit_before_ack');return 'history'
            if query.startswith('SELECT payload_hash'):return marker['hash']
            if query.startswith('SELECT status'):return 'COMPLETED'
            if query.startswith('SELECT count(*) FROM transfers'):return '1'
            self.fail('Unexpected synthetic fixture query')
        def terminal(*args):
            if isolated:self.assertEqual(running,dict.fromkeys(self.LEDGERS,True))
            record('terminal');return {'status':'COMPLETED'}
        def offsets(*args):
            record('offsets');return {'synthetic-topic:0':{'end':1,'committed':0 if counts['offsets']==1 else 1}}
        def eventually(action, predicate=lambda value:True, **kwargs):
            record('wait',kwargs.get('seconds'));value=action();self.assertTrue(predicate(value));return value
        smoke.scenario_pair=lambda *args:('synthetic-owner',{})
        smoke.drain=lambda:record('drain');smoke.change=change;smoke.submit=submit
        smoke.begin_fixture=lambda *args:record('begin_fixture')
        smoke.end_fixture=lambda:record('end_fixture')
        smoke.read_boundary=read_boundary;smoke.sql=sql;smoke.eventually=eventually
        smoke.group_offsets=offsets;smoke.release_fixture=lambda:assay('release')
        smoke.terminal=terminal;smoke.caught_up=lambda group:record('caught_up',group)
        smoke.assert_payment=lambda *args:record('assert_payment')
        smoke.inventory=lambda:record('inventory')
        smoke.docker=lambda *args:subprocess.CompletedProcess([],0,json.dumps([{'State':{'Running':True,'ExitCode':137}}]),'')
        return smoke,events,running

    def test_order_isolate_after_admission_before_broker_restart_and_restore_before_financial_checks(self):
        smoke,events,running=self.fixture();smoke.boundary_case('payment','published',stale=True)
        names=[name for name,_ in events]
        for before,after in (('submit','ledger_stop'),('ledger_stop','broker_start'),('broker_start','begin_fixture'),('audit_stable','ledger_start_ledger-a'),('ledger_start_ledger-a','ledger_start_ledger-b'),('ledger_start_ledger-b','terminal'),('terminal','assert_payment')):
            self.assertLess(names.index(before),names.index(after))
        self.assertEqual([value for name,value in events if name=='wait'],[100,SAGA.STALE_LEASE_WAIT_SECONDS,SAGA.STALE_PEER_WAIT_SECONDS,SAGA.STALE_RELEASE_WAIT_SECONDS])
        self.assertEqual(running,dict.fromkeys(self.LEDGERS,True))
        self.assertEqual(smoke.report['full_boundary_matrix']['stale-lease-services'],['payment'])

    def test_both_ledgers_restore_after_partial_stop_setup_ack_audit_or_fixture_failure(self):
        for point in ('ledger_stop','broker_start','begin_fixture','ack','audit_stable','end_fixture:1','end_fixture:2','audit_drop','payment_start'):
            with self.subTest(point=point):
                original=SAGA.Failed('synthetic failure')
                smoke,events,running=self.fixture({point:original})
                with self.assertRaises(SAGA.Failed) as caught:smoke.boundary_case('payment','published',stale=True)
                self.assertIs(caught.exception,original)
                self.assertEqual(running,dict.fromkeys(self.LEDGERS,True))
                names=[name for name,_ in events]
                self.assertIn('ledger_start_ledger-a',names);self.assertIn('ledger_start_ledger-b',names)
                self.assertNotIn('terminal',names);self.assertNotIn('stale-lease-services',smoke.report['full_boundary_matrix'])

    def test_each_restore_failure_still_attempts_both_and_cannot_pass(self):
        for ledger in self.LEDGERS:
            with self.subTest(ledger=ledger):
                original=SAGA.Failed('synthetic restore failure')
                smoke,events,_=self.fixture({'ledger_start_'+ledger:original})
                with self.assertRaises(SAGA.Failed) as caught:smoke.boundary_case('payment','published',stale=True)
                self.assertIs(caught.exception,original)
                names=[name for name,_ in events]
                self.assertIn('ledger_start_ledger-a',names);self.assertIn('ledger_start_ledger-b',names)
                self.assertNotIn('terminal',names);self.assertNotIn('stale-lease-services',smoke.report['full_boundary_matrix'])

    def test_original_failure_survives_all_owned_cleanup_and_restore_failures(self):
        original=SAGA.Failed('synthetic primary failure')
        failures={point:SAGA.Failed('synthetic cleanup failure') for point in ('audit_drop','end_fixture','payment_start','ledger_start_ledger-a')}
        failures['ack']=original
        smoke,events,_=self.fixture(failures)
        with self.assertRaises(SAGA.Failed) as caught:smoke.boundary_case('payment','published',stale=True)
        self.assertIs(caught.exception,original)
        names=[name for name,_ in events]
        for point in ('audit_drop','end_fixture','payment_start','ledger_start_ledger-a','ledger_start_ledger-b'):self.assertIn(point,names)
        self.assertNotIn('terminal',names)

    def test_snapshot_primary_and_four_boolean_witness_survive_cleanup_failures(self):
        original=SAGA.Failed('synthetic snapshot failure')
        failures={point:SAGA.Failed('synthetic cleanup failure') for point in ('end_fixture','payment_start','ledger_start_ledger-a')}
        smoke,events,_=self.fixture(failures)
        real_sql=smoke.sql
        def null_snapshot(db,query):
            value=real_sql(db,query)
            if query.startswith('SELECT json_build_object('):
                snapshot=json.loads(value);snapshot['token']=None;return json.dumps(snapshot)
            return value
        smoke.sql=null_snapshot
        real_need=SAGA.need
        def guard(ok):
            if not ok:raise original
            return real_need(ok)
        with patch.object(SAGA,'need',side_effect=guard):
            with self.assertRaises(SAGA.Failed) as caught:smoke.boundary_case('payment','published',stale=True)
        self.assertIs(caught.exception,original)
        witness=SAGA.closed_failure(original)['stale_diagnostic']['snapshot_witness']
        self.assertEqual(witness,{'token_is_null':True,'marked_is_null':True,'hash_matches_marker':True,'event_is_canonical':True})
        names=[name for name,_ in events]
        for point in ('end_fixture','payment_start','ledger_start_ledger-a','ledger_start_ledger-b'):self.assertIn(point,names)
        self.assertNotIn('terminal',names)

    def test_partial_stop_primary_survives_broker_and_both_restore_failures(self):
        original=SAGA.Failed('synthetic partial stop failure')
        failures={point:SAGA.Failed('synthetic restore failure') for point in ('broker_start','ledger_start_ledger-a','ledger_start_ledger-b')}
        failures['ledger_stop']=original
        smoke,events,_=self.fixture(failures)
        with self.assertRaises(SAGA.Failed) as caught:smoke.boundary_case('payment','published',stale=True)
        self.assertIs(caught.exception,original)
        names=[name for name,_ in events]
        for point in ('broker_start','ledger_start_ledger-a','ledger_start_ledger-b'):self.assertIn(point,names)
        self.assertNotIn('begin_fixture',names)

    def test_other_boundary_roles_and_phases_keep_original_change_sequence(self):
        cases=(('payment','consumed',False),('payment','published',False),('ledger','consumed',False),('ledger','published',False),('ledger','published',True))
        for role,phase,stale in cases:
            with self.subTest(role=role,phase=phase,stale=stale):
                smoke,events,_=self.fixture(role=role,phase=phase,stale=stale)
                smoke.boundary_case(role,phase,stale=stale)
                changes=[detail for name,detail in events if name=='change']
                pair=('payment-a','payment-b') if role=='payment' else self.LEDGERS
                expected=[('stop',self.BROKERS),('stop',pair),('start',self.BROKERS)] if role=='payment' else [('stop',pair)]
                if stale:expected.append(('start',(pair[0],)))
                expected.append(('start',pair))
                self.assertEqual(changes,expected)
                self.assertIn('assert_payment',[name for name,_ in events])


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
