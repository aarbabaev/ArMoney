"""Offline ownership/manifest regressions. Never calls Docker or network services."""
import contextlib
import ast
import inspect
import textwrap
import importlib.util
import io
import tarfile
import json
import os
from pathlib import Path
import tempfile
import subprocess
import stat
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('sso_rpc_runner', ROOT / 'sso-service/provider/rpc-acceptance/run-acceptance.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


class PackagedOwnedClosureTests(unittest.TestCase):
    def fixture(self):
        cid='a'*64;network='b'*64;image='sha256:'+'c'*64
        actor={'Id':cid,'Image':image,'Config':{'Labels':{'com.docker.compose.project':'owned','com.docker.compose.service':'sso-service'}},'RestartCount':0,'State':{'Running':True,'Pid':10,'OOMKilled':False,'ExitCode':0,'StartedAt':'2026-11-30T01:00:00.000000000Z','FinishedAt':'2026-11-30T01:01:00.000000000Z'},'NetworkSettings':{'Networks':{'owned_rpc-acceptance':{'NetworkID':network,'IPAddress':'172.22.0.5','EndpointID':'d'*64}}}}
        net={'Id':network,'Internal':True,'Labels':{'com.docker.compose.project':'owned','com.docker.compose.network':'rpc-acceptance'},'IPAM':{'Config':[{'Subnet':'172.22.0.0/24'}]},'Containers':{cid:{'IPv4Address':'172.22.0.5/24'}}}
        adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.runner=Mock();adapter.runner.data={'images':{'SSO':image}};adapter.runner.project='owned';adapter.runner.closure_bindings={};adapter.runner.closure_profiles={};adapter.runner.terminal_closures={};adapter.runner.source_identity=('s'*40,'h'*64);adapter.mode=None;adapter.runner.phase='packaged_setup';adapter.runner.cases=list(R.RUNTIME_CASES);adapter.runner.baseline_sso_identity=cid;adapter.runner.cid.return_value=cid
        adapter.closure_inspect=lambda kind,identifier,end:actor if kind=='container' else net
        adapter.daemon_identity=lambda end:'owned-daemon'
        adapter.deadline=R.time.monotonic()+900
        def stop(*args):actor['State'].update(Running=False,Pid=0,ExitCode=143);net['Containers']={}
        adapter.mutate=Mock(side_effect=stop);adapter.remote=Mock(return_value={'result':'REFUSED'})
        return adapter,actor,net
    def sealed(self):
        adapter,actor,net=self.fixture();adapter.runner.closure_profiles['a'*64]={'listener_expected':True,'listener_positive':True}
        adapter.stop(5);adapter.stopped(5);adapter.seal_terminal()
        return adapter,actor,net
    def test_baseline_without_profile_persists_only_live_admitted_immutable_profile_for_handoff(self):
        previous,actor,net=self.fixture();self.assertEqual({},previous.runner.closure_profiles)
        previous.stop(5);previous.stopped(5);previous.seal_terminal()
        profile=previous.runner.closure_profiles['a'*64]
        with self.assertRaises(TypeError):profile['listener_positive']=False
        net['Containers']={'d'*64:{'IPv4Address':'172.22.0.5/24'}}
        successor=R.PackagedAdapter.__new__(R.PackagedAdapter);successor.runner=previous.runner;successor.mode=None;successor.deadline=R.time.monotonic()+900;successor.closure_inspect=previous.closure_inspect;successor.daemon_identity=previous.daemon_identity;successor.remote=Mock();successor.mutate=Mock()
        successor.stop(5);self.assertEqual({'process_exited':True,'rpc_closed':True},successor.stopped(5));successor.remote.assert_not_called();successor.mutate.assert_not_called()
        for change in (lambda a:a['State'].update(FinishedAt='2026-11-30T01:02:00.000000000Z'),lambda a:a.update(Id='e'*64)):
            baseline,actor,network=self.fixture();baseline.stop(5);baseline.stopped(5);baseline.seal_terminal();change(actor)
            with self.assertRaises(Exception):baseline.terminal_handoff('a'*64,R.time.monotonic()+5)
        for missing_case in (True,False):
            baseline,actor,network=self.fixture()
            if missing_case:baseline.runner.cases=[]
            else:actor['State'].update(Running=False,Pid=0)
            with self.assertRaises(Exception):baseline.stop(5)
            self.assertEqual({},baseline.runner.closure_profiles)

    def test_two_phase_terminal_handoff_allows_old_ip_reuse_without_foreign_socket(self):
        previous,actor,net=self.sealed();record=previous.runner.terminal_closures['a'*64]
        with self.assertRaises(TypeError):record['project']='foreign'
        net['Containers']={'d'*64:{'IPv4Address':'172.22.0.5/24'}}
        successor=R.PackagedAdapter.__new__(R.PackagedAdapter);successor.runner=previous.runner;successor.mode=None;successor.deadline=R.time.monotonic()+900;successor.closure_inspect=previous.closure_inspect;successor.daemon_identity=previous.daemon_identity;successor.remote=Mock();successor.mutate=Mock()
        successor.stop(5);self.assertEqual({'process_exited':True,'rpc_closed':True},successor.stopped(5))
        successor.remote.assert_not_called();successor.mutate.assert_not_called()
    def test_new_start_retires_terminal_token_before_recreation_attempt(self):
        from types import SimpleNamespace
        adapter,actor,net=self.sealed();adapter.mutate=Mock(side_effect=R.CommandFailure(7))
        with self.assertRaises(R.CommandFailure):adapter.start(SimpleNamespace(value=(True,True)),30)
        self.assertNotIn('a'*64,adapter.runner.terminal_closures)
        adapter.remote.reset_mock();actor['Id']='e'*64;adapter.runner.cid.return_value='e'*64
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.remote.assert_not_called()

    def test_terminal_fingerprint_source_daemon_profile_and_endpoint_tamper_reject(self):
        changes=(lambda a,r,n:a['State'].update(StartedAt='2026-11-30T01:00:01.000000000Z'),lambda a,r,n:a['State'].update(FinishedAt='2026-11-30T01:02:00.000000000Z'),lambda a,r,n:a.update(RestartCount=1),lambda a,r,n:a['State'].update(Running=True,Pid=10),lambda a,r,n:n['Containers'].update({'a'*64:{'IPv4Address':'172.22.0.8/24'}}),lambda a,r,n:setattr(r,'source_identity',('changed','changed')),lambda a,r,n:r.closure_profiles['a'*64].update(listener_expected=False))
        for change in changes:
            adapter,actor,net=self.sealed();change(actor,adapter.runner,net)
            with self.assertRaises(Exception):adapter.terminal_handoff('a'*64,R.time.monotonic()+5)
        adapter,actor,net=self.sealed();adapter.daemon_identity=lambda end:'foreign-daemon'
        with self.assertRaises(Exception):adapter.terminal_handoff('a'*64,R.time.monotonic()+5)
    def test_unsealed_actor_reallocation_still_rejects_and_expired_handoff_never_probes(self):
        adapter,actor,net=self.fixture();adapter.stop(5);adapter.stopped(5);net['Containers']={'d'*64:{'IPv4Address':'172.22.0.5/24'}}
        adapter.remote.reset_mock()
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.remote.assert_not_called();self.assertEqual({},adapter.runner.terminal_closures)
        adapter,actor,net=self.sealed()
        with self.assertRaises(Exception):adapter.terminal_handoff('a'*64,R.time.monotonic()-1)

    def test_live_admission_repeat_stop_and_only_owned_saved_numeric_probe(self):
        adapter,actor,net=self.fixture();adapter.stop(5);adapter.stop(5)
        self.assertEqual({'process_exited':True,'rpc_closed':True},adapter.stopped(5))
        args=adapter.remote.call_args;self.assertEqual('stopped_socket',args.args[0]);self.assertEqual('172.22.0.5',args.kwargs['closure_ip']);self.assertIn('closure_deadline',args.kwargs)
        self.assertNotIn('address',repr(R.closed_packaged_failure({'packaged_states':{}})))
    def test_wrong_live_identity_image_role_network_subnet_and_pid_never_stop(self):
        mutations=[lambda a,n:a.update(Image='foreign'),lambda a,n:a['Config']['Labels'].update({'com.docker.compose.service':'other'}),lambda a,n:a['State'].update(Pid=0),lambda a,n:n.update(Internal=False),lambda a,n:n['Labels'].update({'com.docker.compose.project':'foreign'}),lambda a,n:n['IPAM']['Config'][0].update(Subnet='192.168.0.0/24'),lambda a,n:a['NetworkSettings']['Networks']['owned_rpc-acceptance'].update(IPAddress='172.22.0.5?private')]
        for mutate in mutations:
            adapter,actor,net=self.fixture();mutate(actor,net)
            with self.assertRaises(Exception):adapter.stop(5)
            adapter.mutate.assert_not_called();adapter.remote.assert_not_called()
    def test_stopped_identity_reallocation_pid_and_missing_cache_fail_without_probe(self):
        for mutate in (lambda a,n:a['State'].update(Pid=1),lambda a,n:a['State'].update(ExitCode=137),lambda a,n:a.update(Image='foreign'),lambda a,n:n['Containers'].update({'d'*64:{'IPv4Address':'172.22.0.5/24'}}),lambda a,n:n.update(Id='e'*64)):
            adapter,actor,net=self.fixture();adapter.stop(5);mutate(actor,net)
            with self.assertRaises(Exception):adapter.stopped(5)
            adapter.remote.assert_not_called()
        adapter,actor,net=self.fixture();actor['State'].update(Running=False,Pid=0)
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.mutate.assert_not_called()
    def test_connected_unknown_or_malformed_result_vetoes_physical_proof_without_private_fields(self):
        for result in ('CONNECTED','OTHER','PRIVATE_CANARY',None):
            adapter,actor,net=self.fixture();adapter.stop(5);adapter.remote.return_value={'result':result}
            with self.assertRaises(R.Refused):adapter.stopped(5)
            self.assertEqual('SOCKET_RESULT',adapter.substep);adapter.remote.assert_called_once()
            safe=R.closed_packaged_failure({'packaged_substep':adapter.substep,'packaged_socket_result':adapter.socket_result,'raw':'PRIVATE_CANARY'})
            self.assertNotIn('PRIVATE',repr(safe))
            if result in ('CONNECTED','OTHER'):self.assertEqual(result,safe['packaged_socket_result'])
    def test_physical_proof_with_finite_negative_supplements_never_claims_tcp_refusal(self):
        for result in ('REFUSED','TIMEOUT','HOST_UNREACHABLE','NETWORK_UNREACHABLE','WOULD_BLOCK'):
            adapter,actor,net=self.fixture();adapter.stop(5);adapter.remote.return_value={'result':result}
            self.assertEqual({'process_exited':True,'rpc_closed':True},adapter.stopped(5))
            self.assertEqual('process_and_endpoint_removed',adapter.closure_proof);self.assertEqual(result,adapter.socket_result);adapter.remote.assert_called_once()
    def test_noop_or_unknown_actor_and_profile_mismatch_fail_before_socket(self):
        adapter,actor,net=self.fixture();adapter.mutate=Mock();adapter.stop(5)
        with self.assertRaises(Exception):adapter.stopped(5)
        adapter.remote.assert_not_called()
        for change in (lambda a,n:a['State'].update(OOMKilled=True),lambda a,n:a['State'].pop('Pid'),lambda a,n:n.update(Containers=None)):
            adapter,actor,net=self.fixture();adapter.stop(5);change(actor,net)
            with self.assertRaises(Exception):adapter.stopped(5)
            adapter.remote.assert_not_called()
        adapter,actor,net=self.fixture();adapter.runner.baseline_sso_identity='e'*64
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.mutate.assert_not_called()
        adapter,actor,net=self.fixture();adapter.runner.closure_profiles['a'*64]={'listener_expected':True,'listener_positive':False}
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.mutate.assert_not_called()
    def test_client_only_does_not_fabricate_listener_positive_but_mode_mismatch_rejects(self):
        from types import SimpleNamespace
        adapter,actor,net=self.fixture();adapter.mode=SimpleNamespace(value=(True,False));adapter.runner.closure_profiles['a'*64]={'listener_expected':False,'listener_positive':False}
        adapter.stop(5);self.assertFalse(adapter.runner.closure_bindings['a'*64]['listener_positive']);adapter.stopped(5)
        adapter.mode=SimpleNamespace(value=(True,True))
        with self.assertRaises(Exception):adapter.stopped(5)

    def test_remote_commandfailure_identity_and_closed_metadata_survive(self):
        adapter,actor,net=self.fixture();adapter.stop(5);original=R.CommandFailure(7);original.metadata['stderr_category']='packaged_socket_timeout';adapter.remote.side_effect=original
        with self.assertRaises(R.CommandFailure) as caught:adapter.stopped(5)
        self.assertIs(original,caught.exception);self.assertEqual('REMOTE_ADMISSION',adapter.substep);self.assertEqual('TIMEOUT',adapter.socket_result)
        self.assertEqual(7,R.closed_runtime_failure(original)['exit_code']);self.assertEqual('packaged_socket_timeout',R.closed_runtime_failure(original)['stderr_category'])
    def test_failed_new_admission_cannot_reuse_previous_socket_result(self):
        adapter,actor,net=self.fixture();adapter.stop(5);adapter.stopped(5);self.assertEqual('REFUSED',adapter.socket_result)
        net['Internal']=False
        with self.assertRaises(Exception):adapter.stopped(5)
        self.assertIsNone(adapter.socket_result)

    def test_cached_binding_is_immutable_and_new_stopped_actor_cannot_adopt_old_ip(self):
        adapter,actor,net=self.fixture();adapter.stop(5)
        binding=adapter.runner.closure_bindings['a'*64]
        with self.assertRaises(TypeError):binding['address']='172.22.0.6'
        adapter.runner.cid.return_value='e'*64;actor['Id']='e'*64
        with self.assertRaises(Exception):adapter.stop(5)
        adapter.remote.assert_not_called()

    def test_deadline_expiry_does_not_probe(self):
        adapter,actor,net=self.fixture();adapter.stop(5)
        with self.assertRaises(Exception):adapter.stopped(0)
        adapter.remote.assert_not_called()
    def test_numeric_socket_accepts_only_refused_and_always_fixed_port(self):
        import socket,ipaddress,errno,time
        node=next(n for n in ast.parse(R.PACKAGED_REMOTE).body if isinstance(n,ast.FunctionDef) and n.name=='stopped_socket')
        def need(value):
            if not value:raise ValueError('rejected')
        scope={'socket':socket,'ipaddress':ipaddress,'errno':errno,'time':time,'need':need,'sys':__import__('sys')};mapping=next(n for n in ast.parse(R.PACKAGED_REMOTE).body if isinstance(n,ast.FunctionDef) and n.name=='stopped_socket_result');exec(compile(ast.Module(body=[mapping,node],type_ignores=[]),'<stopped_socket>','exec'),scope)
        self.assertEqual('WOULD_BLOCK',scope['stopped_socket_result'](errno.EAGAIN))
        for bad in (True,'PRIVATE_CANARY',999999):self.assertEqual('OTHER',scope['stopped_socket_result'](bad))
        for result in (0,errno.ECONNREFUSED,errno.ETIMEDOUT,errno.EHOSTUNREACH,errno.ENETUNREACH,errno.EAGAIN):
            connection=Mock();connection.connect_ex.return_value=result
            with patch.object(socket,'socket',return_value=connection):self.assertEqual({'result':scope['stopped_socket_result'](result)},scope['stopped_socket']('172.22.0.5',time.monotonic()+2))
            connection.connect_ex.assert_called_once_with(('172.22.0.5',9090));connection.close.assert_called_once()
        for error in (socket.gaierror('PRIVATE_CANARY'),socket.timeout('PRIVATE_CANARY'),OSError('PRIVATE_CANARY')):
            connection=Mock();connection.connect_ex.side_effect=error
            with patch.object(socket,'socket',return_value=connection),contextlib.redirect_stderr(io.StringIO()) as stream:
                with self.assertRaises(type(error)) as caught:scope['stopped_socket']('172.22.0.5',time.monotonic()+2)
            self.assertIs(error,caught.exception);self.assertNotIn('PRIVATE',stream.getvalue());connection.connect_ex.assert_called_once();connection.close.assert_called_once()
        for address in ('sso-service','127.0.0.1:9090','172.22.0.5?x','::1'):
            with patch.object(socket,'socket') as create:
                with self.assertRaises(Exception):scope['stopped_socket'](address,time.monotonic()+2)
                create.assert_not_called()

class PackagedFixedDeleteTests(unittest.TestCase):
    def helper(self):
        import http.client,threading,uuid,time
        node=next(node for node in ast.parse(R.PACKAGED_REMOTE).body if isinstance(node,ast.FunctionDef) and node.name=='delete_victim')
        def need(value):
            if not value:raise ValueError('rejected')
        scope={'http':__import__('http'),'threading':threading,'uuid':uuid,'time':time,'need':need}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<fixed_delete>','exec'),scope)
        return scope['delete_victim']
    def binding(self):return {'iss':'https://fixture.local:8443/sso/realms/armoney','sub':'11111111-1111-4111-8111-111111111111','sid':'22222222-2222-4222-8222-222222222222'}
    def test_fixed_delete_once_without_body_only_bound_victim_paths(self):
        import http.client,time
        for operation,kind,field in (('remove_session','sessions','sid'),('remove_user','users','sub')):
            connection=Mock();connection.getresponse.return_value.status=204
            with patch.object(http.client,'HTTPConnection',return_value=connection) as create:
                self.helper()(operation,self.binding(),'synthetic-admin-token',time.monotonic()+2)
            self.assertEqual(('sso-service',8080),create.call_args.args);self.assertLessEqual(create.call_args.kwargs['timeout'],2)
            connection.request.assert_called_once_with('DELETE','/sso/admin/realms/armoney/'+kind+'/'+self.binding()[field],headers={'Authorization':'Bearer synthetic-admin-token','Connection':'close'})
            connection.getresponse.return_value.read.assert_not_called();connection.close.assert_called()
    def test_wrong_operation_realm_uuid_expiry_and_redirect_fail_closed(self):
        import http.client,time
        for operation,binding,deadline in (('DELETE',self.binding(),time.monotonic()+5),('remove_user',dict(self.binding(),iss='https://other.invalid'),time.monotonic()+5),('remove_user',dict(self.binding(),sub='../master'),time.monotonic()+5),('remove_session',dict(self.binding(),sid=self.binding()['sid']+'?x=1'),time.monotonic()+5),('remove_user',self.binding(),time.monotonic()-1)):
            with patch.object(http.client,'HTTPConnection') as create:
                with self.assertRaises(Exception):self.helper()(operation,binding,'synthetic-token',deadline)
                create.assert_not_called()
        for status in (200,301,302,307,401,404,503):
            connection=Mock();connection.getresponse.return_value.status=status
            with patch.object(http.client,'HTTPConnection',return_value=connection):
                with self.assertRaises(ValueError):self.helper()('remove_user',self.binding(),'synthetic-token',time.monotonic()+5)
            connection.request.assert_called_once();connection.close.assert_called()
    def test_frozen_provisioner_still_rejects_delete_before_connection(self):
        import http.client
        spec=importlib.util.spec_from_file_location('unchanged_provisioner_delete',ROOT/'scripts/provision-production-provider-fixture.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
        with patch.object(http.client,'HTTPConnection') as connection:
            with self.assertRaises(Exception):p.Transport().request('DELETE','/sso/admin/realms/armoney/users/invalid')
            connection.assert_not_called()
        self.assertIn("if op!='policy':need(actor=='victim')",R.PACKAGED_REMOTE)
        self.assertIn("matched[0].get('userId')==binding['sub'] and matched[0].get('username')==target['username']",R.PACKAGED_REMOTE)

class PackagedFixedReadinessTests(unittest.TestCase):
    def helper(self):
        import urllib.request,urllib.error,time
        node=next(node for node in ast.parse(R.PACKAGED_REMOTE).body if isinstance(node,ast.FunctionDef) and node.name=='fixed_ready')
        scope={'urllib':__import__('urllib'),'time':time,'C':type('Core',(),{'NoRedirect':type('NoRedirect',(urllib.request.HTTPRedirectHandler,),{'redirect_request':lambda *args:None})})}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<fixed_ready>','exec'),scope)
        return scope['fixed_ready']
    def test_exact_fixed_probe_uses_no_proxy_no_redirect_status_only_and_remaining_cap(self):
        import urllib.request,time
        function=self.helper()
        for status in (200,201,302,400,503):
            response=Mock();response.status=status;response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
            opener=Mock();opener.open.return_value=response
            with patch.object(urllib.request,'build_opener',return_value=opener) as build:
                self.assertEqual(status==200,function(time.monotonic()+2))
            handlers=build.call_args.args;self.assertEqual({},handlers[0].proxies);self.assertIsNone(handlers[1].redirect_request(None,None,None,None,None,None))
            self.assertEqual(('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready',),opener.open.call_args.args)
            self.assertGreater(opener.open.call_args.kwargs['timeout'],0);self.assertLessEqual(opener.open.call_args.kwargs['timeout'],2)
            response.read.assert_not_called();response.__exit__.assert_called_once();opener.open.assert_called_once()
        self.assertNotIn('wire.request',ast.get_source_segment(R.PACKAGED_REMOTE,next(n for n in ast.parse(R.PACKAGED_REMOTE).body if isinstance(n,ast.FunctionDef) and n.name=='fixed_ready')))
    def test_actual_frozen_core_rejects_probe_origin_before_http(self):
        spec=importlib.util.spec_from_file_location('frozen_ready_origin',ROOT/'sso-service/provider/acceptance-fixture/test_production_provider_acceptance.py')
        core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
        wire=core.Wire.__new__(core.Wire);wire.data={key:'https://fixture.local:8443' for key in ('origin','gateway_origin','controller_origin')};wire.opener=Mock()
        with self.assertRaises(core.Rejected):wire.request('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready')
        wire.opener.open.assert_not_called()

    def test_expiry_and_transport_exception_are_false_without_retry(self):
        import urllib.request,time
        function=self.helper()
        with patch.object(urllib.request,'build_opener') as build:self.assertFalse(function(time.monotonic()-1));build.assert_not_called()
        opener=Mock();opener.open.side_effect=TimeoutError('PRIVATE_CANARY')
        with patch.object(urllib.request,'build_opener',return_value=opener):self.assertFalse(function(time.monotonic()+5))
        opener.open.assert_called_once();self.assertLessEqual(opener.open.call_args.kwargs['timeout'],3)

class PackagedTlsFailureDiagnosticsTests(unittest.TestCase):
    def test_optional_direction_is_bounded_backward_compatible_and_never_success(self):
        base=dict(self.failure(),mode='MISSING_CLIENT_CERT',stage='HANDSHAKE',failure_class='SOCKET_EXCEPTION')
        self.assertIsNotNone(R.parse_tls_failure(json.dumps(base).encode(),'MISSING_CLIENT_CERT'))
        for direction in ('READ','WRITE','UNKNOWN'):
            row=dict(base,io_direction=direction)
            parsed=R.parse_tls_failure(json.dumps(row).encode(),'MISSING_CLIENT_CERT')
            self.assertEqual(direction,parsed['io_direction'])
            adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.deadline=R.time.monotonic()+30;adapter.runner=Mock();adapter.runner.compose=['docker','compose'];adapter.runner.data={'packaged_tls_modes':{'MISSING_CLIENT_CERT':{}}};adapter.runner.cid.return_value='a'*64;adapter.mutate=Mock()
            adapter.runner.call.side_effect=[b'1',json.dumps(row).encode()]
            with self.assertRaises(R.Refused):adapter.tls('MISSING_CLIENT_CERT',10)
            self.assertEqual(1,adapter.tls_exit_code);self.assertEqual(direction,adapter.tls_failure['io_direction'])
            self.assertEqual(direction,R.closed_packaged_failure({'packaged_tls_mode':'MISSING_CLIENT_CERT','packaged_tls_failure':parsed})['packaged_tls_failure']['io_direction'])
        for row in (dict(base,io_direction='PRIVATE_CANARY'),dict(base,io_direction=True),dict(base,io_direction='READ',stage='CONNECT'),dict(base,io_direction='READ',failure_class='IO'),dict(base,io_direction='READ',extra='PRIVATE_CANARY'),dict(base,io_direction='READ',status='accepted')):
            self.assertIsNone(R.parse_tls_failure(json.dumps(row).encode(),'MISSING_CLIENT_CERT'))
        duplicate=json.dumps(dict(base,io_direction='READ')).replace('"io_direction": "READ"','"io_direction":"READ","io_direction":"WRITE"')
        self.assertIsNone(R.parse_tls_failure(duplicate.encode(),'MISSING_CLIENT_CERT'))
    def failure(self):return {'phase':'packaged_tls','mode':'TRUSTED','status':'not_verified','stage':'CONTEXT','failure_class':'FILE_MISSING'}
    def test_nonzero_wait_reads_only_closed_failure_and_still_rejects(self):
        adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.deadline=R.time.monotonic()+30;adapter.runner=Mock();adapter.runner.compose=['docker','compose'];adapter.runner.data={'packaged_tls_modes':{'TRUSTED':{}}};adapter.runner.cid.return_value='a'*64;adapter.mutate=Mock()
        adapter.runner.call.side_effect=[b'1',json.dumps(self.failure()).encode()]
        with self.assertRaises(R.Refused):adapter.tls('TRUSTED',10)
        self.assertEqual('TLS_WAIT',adapter.substep);self.assertEqual(1,adapter.tls_exit_code);self.assertEqual('FILE_MISSING',adapter.tls_failure['failure_class'])
        self.assertEqual(2,adapter.runner.call.call_count);self.assertEqual(['docker','logs','a'*64],adapter.runner.call.call_args_list[-1].args[0])
    def test_eof_socket_classes_are_closed_non_success_diagnostics(self):
        for category in ('EOF_EXCEPTION','SOCKET_EXCEPTION'):
            row=dict(self.failure(),failure_class=category)
            self.assertEqual(category,R.parse_tls_failure(json.dumps(row).encode(),'TRUSTED')['failure_class'])
            adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.deadline=R.time.monotonic()+30;adapter.runner=Mock();adapter.runner.compose=['docker','compose'];adapter.runner.data={'packaged_tls_modes':{'TRUSTED':{}}};adapter.runner.cid.return_value='a'*64;adapter.mutate=Mock()
            adapter.runner.call.side_effect=[b'1',json.dumps(row).encode()]
            with self.assertRaises(R.Refused):adapter.tls('TRUSTED',10)
            self.assertEqual(1,adapter.tls_exit_code);self.assertEqual(category,adapter.tls_failure['failure_class'])
            self.assertIsNone(R.parse_tls_failure(json.dumps(dict(row,failure_class=category+'_PRIVATE_CANARY')).encode(),'TRUSTED'))
    def test_failure_schema_unknown_duplicate_private_mode_mismatch_never_retained(self):
        good=self.failure();self.assertIsNotNone(R.parse_tls_failure(json.dumps(good).encode(),'TRUSTED'))
        for bad in (dict(good,mode='WRONG_HOSTNAME'),dict(good,stage='PRIVATE_CANARY'),dict(good,failure_class='PRIVATE_CANARY'),dict(good,extra='PRIVATE_CANARY'),dict(good,status='accepted')):
            self.assertIsNone(R.parse_tls_failure(json.dumps(bad).encode(),'TRUSTED'))
        self.assertIsNone(R.parse_tls_failure(b' '*513,'TRUSTED'))
        raw=json.dumps(good).replace('"stage": "CONTEXT"','"stage":"CONTEXT","stage":"LOAD"').encode();self.assertIsNone(R.parse_tls_failure(raw,'TRUSTED'))
        load=dict(good,mode='UNKNOWN',stage='LOAD');self.assertIsNotNone(R.parse_tls_failure(json.dumps(load).encode(),'TRUSTED'))
        self.assertNotIn('PRIVATE',repr(R.closed_packaged_failure({'packaged_tls_mode':'TRUSTED','packaged_tls_failure':{'mode':'TRUSTED','stage':'PRIVATE_CANARY','failure_class':'IO'}})))

class PackagedPeerAttemptDiagnosticsTests(unittest.TestCase):
    def test_original_restart_deadline_retains_last_attempt_then_resets_on_next_success(self):
        clock=[0.0];failure=R.CommandFailure(7);failure.metadata.update(packaged_peer_http_status=401,stderr_category='unclassified')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'peer.properties').write_bytes(b'mode=peer\n')
            runner=Mock();runner.directory=root;runner.data={'inject':{'auth-service':{'peer.properties':'peer.properties'}}}
            adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.runner=runner;adapter.deadline=900;adapter.mutate=Mock();adapter.remote=Mock(side_effect=failure)
            with patch.object(R.time,'monotonic',side_effect=lambda:clock[0]),patch.object(R.time,'sleep',side_effect=lambda _:clock.__setitem__(0,31)):
                with self.assertRaises(R.Refused):adapter.restart_peer(30)
            self.assertTrue(adapter.peer_deadline_exhausted);self.assertEqual(401,adapter.peer_last_attempt['http_status']);self.assertEqual(7,adapter.peer_last_attempt['exit_code']);adapter.remote.assert_called_once()
            clock[0]=0;adapter.remote=Mock(return_value={'peer_ready':True})
            with patch.object(R.time,'monotonic',side_effect=lambda:clock[0]):adapter.restart_peer(30)
            self.assertFalse(adapter.peer_deadline_exhausted);self.assertEqual({},adapter.peer_last_attempt);adapter.remote.assert_called_once()
    def test_actual_nonzero_child_preserves_only_fixed_same_http_marker_and_command_metadata(self):
        import sys
        runner=R.Runner.__new__(R.Runner);runner.manual=None;runner.environment=dict(os.environ)
        with self.assertRaises(R.CommandFailure) as caught:runner.call([sys.executable,'-c',"import sys;sys.stderr.write('ARMONEY_PACKAGED_PEER_HTTP=403\\nPRIVATE_CANARY');sys.exit(7)"])
        safe=R.packaged_command_facts(caught.exception.metadata)
        self.assertEqual(403,safe['http_status']);self.assertEqual(7,safe['exit_code']);self.assertNotIn('PRIVATE',repr(safe))
        for raw in (b'ARMONEY_PACKAGED_PEER_HTTP=999',b'private ARMONEY_PACKAGED_PEER_HTTP=403',b'ARMONEY_PACKAGED_PEER_HTTP=403\nARMONEY_PACKAGED_PEER_HTTP=401',b'ARMONEY_PACKAGED_PEER_HTTP=PRIVATE_CANARY'):
            self.assertIsNone(R.peer_http_status((b'',raw)))
    def test_closed_local_trace_filters_foreign_paths_unknown_functions_and_private_values(self):
        try:R.require(False)
        except Exception as error:trace=R.packaged_trace(error)
        self.assertTrue(trace);self.assertTrue(all(frame['function']=='require' for frame in trace))
        value=R.closed_packaged_failure({'packaged_failure_trace':trace,'peer_deadline_exhausted':True,'peer_last_attempt':{'exit_code':7,'http_status':503,'raw':'PRIVATE_CANARY'}})
        self.assertNotIn('PRIVATE',repr(value));self.assertEqual(503,value['peer_last_attempt']['http_status'])
        for bad in ([{'function':'PRIVATE_CANARY','line':1}],[{'function':'require','line':True}],trace*9):
            self.assertNotIn('packaged_failure_trace',R.closed_packaged_failure({'packaged_failure_trace':bad}))
        scope={};exec(compile("def remote():\n raise RuntimeError('PRIVATE_CANARY')",'C:/private/run-acceptance.py','exec'),scope)
        try:scope['remote']()
        except Exception as error:self.assertEqual([],R.packaged_trace(error))

class PackagedFailureFactsTests(unittest.TestCase):
    def runner(self):
        runner=R.Runner.__new__(R.Runner);runner.data={'packaged_victim':{},'packaged_tls_modes':{},'built_sources':{},'images':{},'source_revision':'a'*40,'source_archive_sha256':'b'*64};runner.cases=list(R.RUNTIME_CASES);runner.execution_kind='manual-owned-dind';runner.victim_enrolled=True
        return runner
    def test_preclose_failure_snapshot_preserves_original_and_cleanup_even_on_snapshot_failure(self):
        for broken in (False,True):
            events=[];original=R.CommandFailure(7)
            class Adapter:
                substep='PEER_READY'
                def __init__(self,*args):pass
                def setup(self):events.append('setup');raise original
                def failure_facts(self):
                    events.append('snapshot')
                    if broken:raise RuntimeError('PRIVATE_CANARY')
                    return {'packaged_substep':'PEER_READY','packaged_snapshot_timing':'before_adapter_close','packaged_states':{'packaged-peer':{'state':'exited','exit_code':7,'oom_killed':False,'private':'PRIVATE_CANARY'}}}
                def close(self):events.append('close');raise RuntimeError('PRIVATE_CLEANUP')
            with patch.object(R,'PackagedAdapter',Adapter),patch.object(R,'verify_source'),self.assertRaises(R.CommandFailure) as caught:list(self.runner().execute_packaged())
            self.assertIs(original,caught.exception);self.assertEqual(['setup','snapshot','close'],events)
            safe=R.closed_runtime_failure(original)
            self.assertEqual(safe['packaged_substep'],'PEER_READY');self.assertNotIn('PRIVATE',repr(safe));self.assertEqual(7,safe['exit_code'])
    def test_body_success_close_failure_is_captured_with_truthful_timing(self):
        original=R.CommandFailure(7);events=[]
        class Adapter:
            substep='CLOSED_SOCKET'
            def __init__(self,*args):pass
            def setup(self):pass
            def start(self,*args):pass
            def budget(self,*args):return 1
            def close(self):events.append('close');raise original
            def safe_failure_facts(self,timing):events.append('snapshot');return {'packaged_substep':self.substep,'packaged_snapshot_timing':timing}
        with patch.object(R,'PackagedAdapter',Adapter),patch.object(R,'verify_source'),self.assertRaises(R.CommandFailure) as caught:list(self.runner().execute_packaged())
        self.assertIs(original,caught.exception);self.assertEqual(events,['close','snapshot'])
        facts=R.closed_runtime_failure(original);self.assertEqual('CLOSED_SOCKET',facts['packaged_substep']);self.assertEqual('during_adapter_close_failure',facts['packaged_snapshot_timing'])
    def test_close_preserves_first_socket_failure_and_attempts_all_teardown(self):
        adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.runner=Mock();adapter.runner.compose=['docker','compose'];adapter.runner.call.return_value=b''
        adapter.stop=Mock();original=R.CommandFailure(7)
        def stopped(*args):adapter.substep='CLOSED_SOCKET';raise original
        adapter.stopped=stopped;adapter.mutate=Mock(side_effect=R.CommandFailure(8))
        with self.assertRaises(R.CommandFailure) as caught:adapter.close()
        self.assertIs(original,caught.exception);self.assertEqual('CLOSED_SOCKET',adapter.substep);self.assertEqual(2,adapter.mutate.call_count);adapter.runner.call.assert_called_once()
    def test_socket_fixed_markers_preserve_failure_and_exclude_private_details(self):
        import socket,sys,time
        node=next(n for n in ast.parse(R.PACKAGED_REMOTE).body if isinstance(n,ast.FunctionDef) and n.name=='closed_socket')
        scope={'socket':socket,'sys':sys,'time':time};exec(compile(ast.Module(body=[node],type_ignores=[]),'<closed_socket>','exec'),scope)
        for error,label in ((socket.gaierror('PRIVATE_CANARY'),'name_resolution'),(socket.timeout('PRIVATE_CANARY'),'timeout'),(OSError('PRIVATE_CANARY'),'other')):
            connection=Mock();connection.connect_ex.side_effect=error
            with patch.object(socket,'socket',return_value=connection),contextlib.redirect_stderr(io.StringIO()) as stream:
                with self.assertRaises(type(error)) as caught:scope['closed_socket'](time.monotonic()+2)
            self.assertIs(error,caught.exception);self.assertNotIn('PRIVATE',stream.getvalue());connection.close.assert_called_once()
            self.assertEqual('packaged_socket_'+label,R.command_stderr_category((b'',stream.getvalue().encode())))
        with patch.object(socket,'socket') as create,contextlib.redirect_stderr(io.StringIO()) as stream:
            with self.assertRaises(ValueError):scope['closed_socket'](time.monotonic()-1)
            create.assert_not_called()
        self.assertEqual('packaged_socket_deadline',R.command_stderr_category((b'',stream.getvalue().encode())))

    def test_failed_body_close_final_image_or_budget_never_seals_terminal_handoff(self):
        for stage in ('body','close','image','budget'):
            sealed=Mock();runner=self.runner()
            class Adapter:
                def __init__(self,*args):self.seal_terminal=sealed
                def setup(self):
                    if stage=='body':raise R.Refused()
                def start(self,*args):pass
                def budget(self,cap):
                    if stage=='budget' and cap==.001:raise R.Refused()
                    return 1
                def close(self):
                    if stage=='close':raise R.Refused()
                def failure_facts(self):return {}
                def safe_failure_facts(self,*args):return {}
            if stage=='image':runner.data['built_sources']={'SSO':'expected'};runner.data['images']={'SSO':'expected'};runner.call=Mock(return_value=b'wrong')
            with patch.object(R,'PackagedAdapter',Adapter),patch.object(R,'verify_source'),self.assertRaises(R.Refused):list(runner.execute_packaged())
            sealed.assert_not_called()

    def test_actual_setup_latches_before_each_baseline_mutation(self):
        for failure_index,expected in ((1,'BASELINE_STOP'),(2,'BASELINE_REMOVE'),(3,'TOOLS_START')):
            runner=self.runner();runner.directory=Path('.')
            adapter=R.PackagedAdapter.__new__(R.PackagedAdapter);adapter.runner=runner;adapter.deadline=R.time.monotonic()+30
            runner.cid=Mock(return_value='a'*64);runner.call=Mock(return_value=b'{"Running":true,"Health":{"Status":"healthy"}}')
            calls=[]
            def mutate(*args):
                calls.append(args)
                if len(calls)==failure_index:raise R.CommandFailure(7)
            adapter.mutate=mutate
            with self.assertRaises(R.CommandFailure):adapter.setup()
            self.assertEqual(expected,adapter.substep);self.assertEqual(failure_index,len(calls))

    def test_unknown_metadata_is_never_rendered(self):
        self.assertEqual({},R.closed_packaged_failure({'packaged_substep':'PRIVATE_CANARY','packaged_states':{'other':{'state':'running'}}}))
        value=R.closed_packaged_failure({'packaged_substep':'TOOLS_INJECT','packaged_snapshot_timing':'before_adapter_close','packaged_states':{'packaged-tools':{'state':'running','exit_code':True,'oom_killed':False,'raw':'PRIVATE_CANARY'}}})
        self.assertNotIn('PRIVATE',repr(value));self.assertNotIn('exit_code',value['packaged_states']['packaged-tools'])
    def test_success_does_not_snapshot(self):
        events=[]
        class Adapter:
            def __init__(self,*args):pass
            def setup(self):pass
            def start(self,*args):pass
            def budget(self,*args):return 1
            def close(self):events.append('close')
            def seal_terminal(self):events.append('seal')
            def failure_facts(self):raise AssertionError('Success must not inspect')
        with patch.object(R,'PackagedAdapter',Adapter),patch.object(R,'verify_source'):
            result=next(self.runner().execute_packaged())
        self.assertEqual(result['status'],'scoped_passed');self.assertEqual(events,['close','seal'])

class PackagedCohortLifecycleTests(unittest.TestCase):
    def test_actual_duplex_rejects_missing_duplicate_out_of_order_and_wrong_mode_victim(self):
        import sys,time
        def run(script,packaged,expected=True):
            runner=R.Runner.__new__(R.Runner);runner.manual=None;runner.data={'packaged_victim':{}} if packaged else {};runner.environment=dict(os.environ)
            exchanges=[('VICTIM_ENROLLED',lambda _:None,'VICTIM_ACK')] if expected else []
            with patch.object(R,'verify_source'),patch.object(R.Runner,'cid',return_value='a'*64),patch.object(R.Runner,'stop_duplex_tools'):
                runner.duplex([sys.executable,'-u','-c',"import sys;sys.stdout.reconfigure(newline='\\n');"+script],exchanges,2)
        run("print('VICTIM_ENROLLED');assert input()=='VICTIM_ACK';print('COMPLETE')",True)
        for script,packaged in (("print('COMPLETE')",True),("print('BASELINE_COMPLETE')",True),("print('VICTIM_ENROLLED');assert input()=='VICTIM_ACK';print('VICTIM_ENROLLED');print('COMPLETE')",True),("print('VICTIM_ENROLLED');print('COMPLETE')",False)):
            with self.assertRaises(Exception):run(script,packaged)
    def test_actual_compose_config_removes_only_cohort_from_generated_migration_overlay(self):
        spec=importlib.util.spec_from_file_location('phase_cohort_generator',ROOT/'sso-service/provider/rpc-acceptance/generate-fixture.py')
        g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
        receipt={'version':1,'source_revision':'c'*40,'source_archive_sha256':'b'*64,'roles':{role:{'id':'sha256:'+'a'*64,'source_sha256':'b'*64} for role in g.BUILT}}
        output=g.material(receipt,packaged_tls=True);manifest=g.strict(output['manifest.json'])
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name,body in output.items():(root/name).write_bytes(body)
            base=root/'base.json';base.write_text(json.dumps({'services':{'production-controller':{'image':'python:synthetic-not-pulled','env_file':[str(root/'controller.env')]}}}))
            runner=R.Runner.__new__(R.Runner);runner.directory=root;runner.data=manifest;runner.compose=['docker','compose','--file',str(base)]
            runner.call=Mock(return_value=b'');runner.inject=Mock();runner.release=Mock();runner.ready=Mock()
            with patch.object(R,'verify_source'),patch.object(R.os,'O_NOFOLLOW',getattr(os,'O_NOFOLLOW',0),create=True):runner.restart_phase('migration_delivery',('auth-backend','auth-secondary','production-controller'),R.time.monotonic()+30)
            overlay=Path(runner.compose[-1]);phase=json.loads(overlay.read_bytes())
            self.assertEqual(phase['services']['production-controller']['environment'],{'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED':None,'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS':None})
            # Use generated files and the actual production overlay, restricting only
            # the model to the controller for this no-Engine Compose merge proof.
            phase['services']={'production-controller':phase['services']['production-controller']};overlay.write_text(json.dumps(phase))
            env=dict(os.environ)
            for key in ('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'):env.pop(key,None)
            def config(files):
                result=subprocess.run(['docker','compose',*[arg for file in files for arg in ('--file',str(file))],'config','--format','json'],capture_output=True,env=env,timeout=20)
                self.assertEqual(0,result.returncode,'Compose config-only failed')
                return json.loads(result.stdout)['services']['production-controller']['environment']
            native=config([base]);merged=config([base,overlay])
            keys={'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'}
            self.assertTrue(keys<=set(native))
            self.assertTrue(all(merged.get(key) is None for key in keys))
            # Compose represents explicitly unset values as null in config JSON;
            # null entries do not become container environment variables.
            merged={key:value for key,value in merged.items() if value is not None}
            expected=dict(native);expected.update(g.environment(output['controller-migration.env']))
            for key in keys:expected.pop(key)
            self.assertEqual(expected,merged)
            self.assertTrue(all('config' not in call.args[0] for call in runner.call.call_args_list))

    def test_postbaseline_cannot_recreate_or_register_controller(self):
        source=Path(R.__file__).read_text().split('class PackagedAdapter:',1)[1]
        self.assertNotIn('def enroll_victim',source)
        self.assertNotIn('controller_environment',source)
        source=inspect.getsource(R.Runner.execute)
        self.assertIn("exchanges.insert(1,('VICTIM_ENROLLED'",source)
        self.assertIn("not getattr(self,'victim_enrolled',False)",source)
        self.assertIn('time.monotonic()<self.native_controller_deadline',source)
    def test_victim_signals_are_not_in_default_protocol(self):
        source=inspect.getsource(R.Runner.duplex)
        initial=source[source.index('allowed='):source.index("historical='historical'")]
        self.assertNotIn('VICTIM',initial)
        self.assertIn("if 'packaged_victim' in self.data:allowed.update(('VICTIM_ENROLLED','VICTIM_ACK'))",source)

class RestorationProbeTests(unittest.TestCase):
    def runner(self, wrong=False):
        runner=R.Runner.__new__(R.Runner);runner.project='owned';runner.data={'images':{'DRIVER':'sha256:'+'b'*64}}
        runner.cid=lambda role,**kwargs:'a'*64 if role=='auth-service' else 'c'*64
        row={'Id':'a'*64,'Image':runner.data['images']['DRIVER'],'Config':{'Labels':{'com.docker.compose.project':'owned','com.docker.compose.service':'other' if wrong else 'auth-service'}},'State':{'Running':True}}
        runner.call=Mock(side_effect=[b'false',json.dumps([row]).encode(),b''])
        return runner
    def test_stopped_tools_uses_only_owned_live_driver_with_original_deadline(self):
        runner=self.runner();deadline=R.time.monotonic()+5;runner.restoration_ready(deadline)
        call=runner.call.call_args_list[-1];args=call.args[0]
        self.assertEqual(args[:5],['docker','exec','--user','1000:1000','a'*64])
        self.assertIn('com.arman.bank.sso.acceptance.PrimaryAuthReadinessProbe',args)
        self.assertLessEqual(call.kwargs['timeout'],5)
        self.assertFalse(any('http' in part for part in args))
    def test_wrong_actor_never_executes(self):
        runner=self.runner(True)
        with self.assertRaises(Exception):runner.restoration_ready(R.time.monotonic()+5)
        self.assertEqual(2,runner.call.call_count)
    def test_expired_deadline_never_calls_daemon(self):
        runner=self.runner()
        with self.assertRaises(Exception):runner.restoration_ready(R.time.monotonic()-1)
        runner.call.assert_not_called()
    def test_live_tools_preserves_existing_probe(self):
        runner=self.runner();runner.call=Mock(return_value=b'true');runner.ready=Mock()
        deadline=R.time.monotonic()+5;runner.restoration_ready(deadline)
        runner.ready.assert_called_once_with('http://auth-backend:8080/health/ready',deadline)
class HistoricalLogTests(unittest.TestCase):
    def test_dns_contexts_bind_only_the_same_structured_entry(self):
        entries=[{'msg':'dial tcp: lookup app-gateway on PRIVATE_IP: no such host','request':{'uri':'/v1/auth/sso?PRIVATE_TOKEN'}},
            {'msg':'ordinary PRIVATE_CANARY','request':{'uri':'/fixture/historical-login-notice/v1/outcomes'}},
            {'msg':'dial tcp: lookup production-controller: no such host','request':{'uri':'/fixture/historical-login-notice/v1/bind'}}]
        raw=b'\n'.join(json.dumps(item).encode() for item in entries)
        value=R.historical_failure_markers('acceptance-edge',raw)
        self.assertEqual(value['edge_dns_contexts'],[{'upstream_role':'GATEWAY','request_kind':'OTHER'},{'upstream_role':'CONTROLLER','request_kind':'BIND'}])
        self.assertNotIn('OUTCOMES',repr(value['edge_dns_contexts']));self.assertNotIn('PRIVATE',repr(value))
        self.assertNotIn('app-gateway',repr(value))
    def test_dns_unknown_malformed_ambiguous_and_exact_path_only(self):
        rows=[b'PRIVATE_CANARY no such host',b'{"msg":"no such host"',
            json.dumps({'msg':'lookup production-controller and lookup app-gateway: no such host','request':{'uri':'/fixture/historical-login-notice/v1/outcomes'}}).encode(),
            b'{"msg":"lookup production-controller: no such host","msg":"duplicate"}',
            json.dumps({'msg':'lookup production-controller: no such host','request':{'uri':'/fixture/historical-login-notice/v1/outcomes?PRIVATE'}}).encode()]
        contexts=R.edge_dns_contexts(b'\n'.join(rows))
        self.assertEqual(contexts,[{'upstream_role':'UNKNOWN','request_kind':'OTHER'},{'upstream_role':'CONTROLLER','request_kind':'OTHER'}])
        with self.assertRaises(R.Refused):R.edge_dns_contexts(b' '*32769)
        self.assertEqual(R.edge_dns_contexts(b'not-json private'),[])
    def test_dns_context_count_and_receipt_fields_are_closed(self):
        raw=b'\n'.join(json.dumps({'msg':'lookup '+host+': no such host','request':{'uri':path}}).encode() for host in R.EDGE_DNS_HOSTS.values() for path in [*R.EDGE_DNS_PATHS,'/other'])
        contexts=R.edge_dns_contexts(raw)
        self.assertEqual(len(contexts),8);self.assertEqual(len({tuple(v.values()) for v in contexts}),8)
        value={'phase':'historical_login_notice','status':'not_verified','edge_dns_contexts':contexts,'private':'PRIVATE_CANARY'}
        receipt=R.sanitized_child_receipts([json.dumps(value).encode()+b'\n',b''])[0]
        self.assertEqual(receipt['edge_dns_contexts'],contexts);self.assertNotIn('PRIVATE',repr(receipt))
        for bad in ([{'upstream_role':'PRIVATE','request_kind':'OUTCOMES'}],contexts+[contexts[0]],[dict(contexts[0],raw='PRIVATE')],[contexts[0],contexts[0]]):
            self.assertNotIn('edge_dns_contexts',R.closed_targeted_logs({'edge_dns_contexts':bad}))

    def test_targeted_markers_emit_only_fixed_presence_labels(self):
        raw=b'PRIVATE_CANARY connect: connection refused EOF tls: java.lang.NoClassDefFoundError org.postgresql.util.PSQLException'
        edge=R.historical_failure_markers('acceptance-edge',raw)
        self.assertEqual(edge['edge_proxy_error_ids'],['CONNECTION_REFUSED','UPSTREAM_EOF','TLS_FAILURE'])
        controller=R.historical_failure_markers('production-controller',raw)
        self.assertEqual(controller['controller_fatal_class_ids'],['NO_CLASS_DEF_FOUND','SQL_EXCEPTION'])
        self.assertNotIn('PRIVATE',repr((edge,controller)))
        for service in R.TARGETED_LOG_FIELDS:
            status,field,_=R.TARGETED_LOG_FIELDS[service]
            self.assertEqual(R.historical_failure_markers(service,b'private unknown exception'),{status:'no_known_marker',field:[]})
        for service,body in (('unknown',raw),('acceptance-edge',b' '*32769),('production-controller','PRIVATE')):
            with self.assertRaises(R.Refused):R.historical_failure_markers(service,body)
    def runner(self):
        runner=R.Runner.__new__(R.Runner);runner.project='synthetic-project';runner.compose=['compose'];runner.historical_started=0
        return runner
    def test_unowned_log_target_is_never_read_and_budget_is_not_extended(self):
        runner=self.runner();runner.call=Mock(return_value=b'');runner.cid=Mock(side_effect=R.Refused())
        result=runner.runtime_failure_dependencies()
        self.assertEqual(result['edge_proxy_log_status'],'unavailable');self.assertEqual(result['controller_log_status'],'unavailable')
        self.assertFalse(any('logs' in call.args[0] for call in runner.call.call_args_list))
        runner=self.runner();runner.call=Mock();runner.cid=Mock()
        with patch.object(R.time,'monotonic',side_effect=[0,16,16,16,16]):result=runner.runtime_failure_dependencies()
        self.assertEqual(result['edge_proxy_log_status'],'unavailable');self.assertEqual(result['controller_log_status'],'unavailable')
        runner.call.assert_not_called();runner.cid.assert_called_once_with('sso-service',deadline=15)
    def test_owned_id_admission_calls_are_capped_by_the_same_snapshot_deadline(self):
        runner=self.runner();runner.call=Mock(side_effect=[b'a'*64,b'synthetic-project'])
        with patch.object(R.time,'monotonic',side_effect=[10,11]):
            self.assertEqual(runner.cid('production-controller',deadline=12),'a'*64)
        self.assertEqual([call.kwargs['timeout'] for call in runner.call.call_args_list],[2,1])
        runner.call.reset_mock()
        with patch.object(R.time,'monotonic',return_value=13),self.assertRaises(R.Refused):runner.cid('production-controller',deadline=12)
        runner.call.assert_not_called()

    def test_closed_targeted_sanitizer_drops_raw_unknown_duplicate_and_private_fields(self):
        value={'edge_proxy_log_status':'classified','edge_proxy_error_ids':['UPSTREAM_EOF'],
            'controller_log_status':'unavailable','controller_fatal_class_ids':['PRIVATE_CANARY'],'raw':'PRIVATE_CANARY'}
        result=R.sanitized_child_receipts([json.dumps(dict(value,phase='historical_login_notice',status='not_verified')).encode()+b'\n',b''])[0]
        self.assertEqual(result['edge_proxy_error_ids'],['UPSTREAM_EOF']);self.assertNotIn('controller_fatal_class_ids',result)
        self.assertNotIn('PRIVATE',repr(result))
        self.assertNotIn('edge_proxy_error_ids',R.closed_targeted_logs({'edge_proxy_error_ids':['UPSTREAM_EOF','UPSTREAM_EOF']}))


@unittest.skipUnless(os.name == 'posix', 'private POSIX fixture custody is required')
class ManifestTests(unittest.TestCase):
    def test_actual_generated_packaged_manifest_roundtrip_and_exact_cohort_negatives(self):
        spec=importlib.util.spec_from_file_location('packaged_roundtrip_generator',ROOT/'sso-service/provider/rpc-acceptance/generate-fixture.py')
        generator=importlib.util.module_from_spec(spec);spec.loader.exec_module(generator)
        receipt={'version':1,'source_revision':'c'*40,'source_archive_sha256':'b'*64,'roles':{role:{'id':'sha256:'+'a'*64,'source_sha256':'b'*64} for role in generator.BUILT}}
        output=generator.material(receipt,packaged_tls=True);manifest=generator.strict(output['manifest.json'])
        with tempfile.TemporaryDirectory() as directory,patch.object(R.subprocess,'Popen') as process:
            root=Path(directory);root.chmod(0o700)
            for entries in [*manifest['inject'].values(),*manifest['packaged_tls_modes'].values()]:
                for source in entries.values():output.setdefault(source,b'public synthetic fixture only')
            for name,body in output.items():
                path=root/name;path.write_bytes(body);path.chmod(0o600)
            self.assertEqual(R.parse_manifest(root/'manifest.json'),manifest)
            original=generator.environment(output['controller.env']);targets=json.loads(original['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'])
            variants=[targets[:1],targets+targets[:1],list(reversed(targets)),[targets[0],dict(targets[1],email='unknown@fixture.test')],[dict(targets[0],extra=True),targets[1]]]
            for value in variants:
                changed=dict(original,AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS=json.dumps(value))
                (root/'controller.env').write_bytes(generator.B.env_bytes(changed))
                with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            (root/'controller.env').write_bytes(output['controller.env'])
            changed=dict(original,AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED='false')
            (root/'controller.env').write_bytes(generator.B.env_bytes(changed))
            with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            (root/'controller.env').write_bytes(output['controller.env'])
            migration=generator.environment(output['controller-migration.env']);migration['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED']='true'
            (root/'controller-migration.env').write_bytes(generator.B.env_bytes(migration))
            with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            (root/'controller-migration.env').write_bytes(output['controller-migration.env'])
            wrong=dict(manifest);wrong.pop('packaged_tls_modes');wrong.pop('packaged_victim')
            wrong['inject']=dict(manifest['inject']);wrong['inject']['tools']=dict(manifest['inject']['tools']);wrong['inject']['tools'].pop('packaged-victim.json')
            (root/'manifest.json').write_text(json.dumps(wrong))
            with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            process.assert_not_called()

    def test_generated_historical_manifest_refuses_fake_peer_or_managed_authority(self):
        spec=importlib.util.spec_from_file_location('historical_fixture_generator',ROOT/'sso-service/provider/rpc-acceptance/generate-fixture.py')
        generator=importlib.util.module_from_spec(spec);spec.loader.exec_module(generator)
        receipt={'version':1,'source_revision':'c'*40,'source_archive_sha256':'b'*64,
            'roles':{role:{'id':'sha256:'+'a'*64,'source_sha256':'b'*64} for role in generator.BUILT}}
        output=generator.material(receipt,historical=True)
        manifest=generator.strict(output['manifest.json'])
        with tempfile.TemporaryDirectory() as directory,patch.object(R.subprocess,'Popen') as process:
            root=Path(directory);root.chmod(0o700)
            for entries in manifest['inject'].values():
                for source in entries.values():output.setdefault(source,b'public synthetic file fixture only')
            for name,body in output.items():
                path=root/name;path.write_bytes(body);path.chmod(0o600)
            self.assertEqual(R.parse_manifest(root/'manifest.json')['historical'],{'configuration':'historical.json'})
            provider=generator.environment(output['sso.env']);provider['AUTH_PRIMARY_GRPC_TARGET']='auth-service:9090'
            (root/'sso.env').write_bytes(generator.B.env_bytes(provider))
            with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            (root/'sso.env').write_bytes(output['sso.env'])
            auth=generator.environment(output['auth.env']);auth['ARMONEY_SSO_MANAGED_PAIRS']='[]'
            (root/'auth.env').write_bytes(generator.B.env_bytes(auth))
            with self.assertRaises(R.Refused):R.parse_manifest(root/'manifest.json')
            process.assert_not_called()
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
            'tools': ('provision.json', 'acceptance.json', 'migration.json', 'control.key', 'ca.crt','smtp-sink.crt','smtp-sink.key','login-notice.json'),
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

    def packaged(self,root):
        data=self.fixture(root)
        def write(name,body):
            path=root/name;path.write_bytes(body);path.chmod(0o600);return name
        baseline=json.loads((root/'acceptance.json').read_bytes())
        baseline.update(username='+971501234567',email='baseline@fixture.test')
        write('acceptance.json',json.dumps(baseline).encode())
        victim=dict(baseline,username='+971501234569',email='victim@fixture.test')
        write('packaged-victim.json',json.dumps(victim).encode())
        original='AUTH_PRODUCTION_ACCEPTANCE_USERNAME='+baseline['username']+'\nAUTH_PRODUCTION_ACCEPTANCE_EMAIL='+baseline['email']+'\nDB_URL=synthetic-owning-db\n'
        cohort='AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED=true\nAUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS='+json.dumps([{'username':baseline['username'],'email':baseline['email']},{'username':victim['username'],'email':victim['email']}],separators=(',',':'))+'\n'
        write('controller.env',(original+cohort).encode());data['environments']['CONTROLLER']='controller.env'
        data['environments']['CONTROLLER_MIGRATION']=write('controller-migration.env',b'AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED=true\n')
        write('controller-packaged.env',original.replace(baseline['username'],victim['username']).replace(baseline['email'],victim['email']).encode())
        data['packaged_victim']={'configuration':'packaged-victim.json','controller_environment':'controller-packaged.env'}
        data['inject']['tools']['packaged-victim.json']='packaged-victim.json'
        modes={}
        for mode in ('TRUSTED','MISSING_CLIENT_CERT','UNTRUSTED_CLIENT_CERT','WRONG_HOSTNAME'):
            name=write('packaged-'+mode+'.properties',('mode='+mode+'\ntrust_password='+'a'*64+'\nkey_password='+'b'*64+'\n').encode())
            modes[mode]={'packaged-tls.properties':name,'trust.p12':'private.dat','key.p12':'private.dat'}
        data['packaged_tls_modes']=modes
        return data

    def test_packaged_optional_block_is_closed_and_never_claims_certificate_validity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);data=self.packaged(root)
            self.assertEqual(R.parse_manifest(self.write(root,data)),data)
            for key in ('packaged_victim','packaged_tls_modes'):
                changed=dict(data);changed.pop(key)
                with self.assertRaises(R.Refused):R.parse_manifest(self.write(root,changed))
            data['packaged_tls_modes']['OTHER']=data['packaged_tls_modes']['TRUSTED']
            with self.assertRaises(R.Refused):R.parse_manifest(self.write(root,data))

    def test_packaged_actor_cannot_change_database_authority_or_reuse_baseline_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);data=self.packaged(root)
            controller=root/'controller-packaged.env';original=controller.read_bytes()
            controller.write_bytes(original.replace(b'synthetic-owning-db',b'foreign-db'))
            with self.assertRaises(R.Refused):R.parse_manifest(self.write(root,data))
            controller.write_bytes(original)
            victim=root/'packaged-victim.json';value=json.loads(victim.read_bytes());value['email']='baseline@fixture.test';victim.write_text(json.dumps(value))
            with self.assertRaises(R.Refused):R.parse_manifest(self.write(root,data))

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
            self.assertEqual(set(override['services']),set(R.SERVICES)-{'tools'})
            self.assertNotIn('sms-sandbox',override['services'])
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

class InjectionTests(unittest.TestCase):
    def runner(self):
        value=R.Runner.__new__(R.Runner)
        value.cid=Mock(return_value='a'*64)
        value.call=Mock(return_value=b'')
        return value
    def test_readonly_tmpfs_injection_uses_owned_unprivileged_exec_and_exact_tar(self):
        runner=self.runner();runner.inject_bytes('tools',{'private.dat':b'PRIVATE_SENTINEL'})
        runner.cid.assert_called_once_with('tools')
        args=runner.call.call_args.args[0]
        self.assertEqual(args,['docker','exec','-i','--user','1000:1000','a'*64,'tar','-xf','-','-C','/run/armoney-rpc'])
        self.assertNotIn('PRIVATE_SENTINEL',repr(args))
        with tarfile.open(fileobj=io.BytesIO(runner.call.call_args.kwargs['payload'])) as archive:
            self.assertEqual(archive.getnames(),['private.dat'])
            entry=archive.getmembers()[0]
            self.assertTrue(entry.isfile());self.assertEqual((entry.uid,entry.gid,entry.mode),(1000,1000,0o600))
            self.assertEqual(archive.extractfile(entry).read(),b'PRIVATE_SENTINEL')
    def test_traversal_names_and_nonbytes_are_rejected_before_container_access(self):
        for name in ('.','..','../escape','/absolute','nested/file','bad\\name'):
            runner=self.runner()
            with self.assertRaises(R.Refused):runner.inject_bytes('tools',{name:b'x'})
            runner.cid.assert_not_called();runner.call.assert_not_called()
        runner=self.runner()
        with self.assertRaises(R.Refused):runner.inject_bytes('unowned-service',{'private.dat':b'x'})
        runner.cid.assert_not_called()
        runner=self.runner()
        with self.assertRaises(R.Refused):runner.inject_bytes('tools',{'private.dat':'not-bytes'})
        runner.cid.assert_not_called()


@unittest.skipUnless(os.name=='posix','actual POSIX shell parser contract')
class KeycloakImporterTests(unittest.TestCase):
    def receiver(self,directory,payload):
        # Test construction alone changes the fixed base; runtime script has no target argument.
        script=R.KEYCLOAK_IMPORT.replace('cd /run/armoney-rpc || exit 1','cd '+__import__('shlex').quote(str(directory))+' || exit 1')
        return subprocess.run(['/bin/sh','-c',script],input=payload,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    def test_actual_builtin_shell_roundtrips_all_bytes_and_empty_file_with_0600(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);root.chmod(0o700)
            values={'ready':b'public-ready\n','key.p12':bytes(range(256)),'trust.p12':b'','ca.crt':b'PUBLIC CA\n'}
            result=self.receiver(root,R.keycloak_payload(values))
            self.assertEqual((result.returncode,result.stdout),(0,b''))
            for name,body in values.items():
                path=root/name;self.assertEqual(path.read_bytes(),body)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
    def test_original_three_frame_protocol_remains_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            values={'key.p12':b'x','trust.p12':b'y','ready':b''}
            self.assertEqual(self.receiver(Path(directory),R.keycloak_payload(values)).returncode,0)
    def test_ca_is_runtime_only_and_provider_helper_is_explicit(self):
        compose=(ROOT/'compose.sso-rpc-acceptance.yaml').read_text()
        prepare=compose.split('  sso-prepare:',1)[1].split('  sso-service:',1)[0]
        runtime=compose.split('  sso-service:',1)[1].split('  user-service:',1)[0]
        self.assertNotIn('KC_TRUSTSTORE_PATHS',prepare)
        self.assertIn('KC_TRUSTSTORE_PATHS: /run/armoney-rpc/ca.crt',runtime)
        self.assertIn("/provider-email-witness.py','provider-email-witness.py'",inspect.getsource(R.Runner.execute))
    def test_existing_file_and_symlink_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'key.p12';target.write_bytes(b'original')
            result=self.receiver(root,R.keycloak_payload({'ready':b'x','key.p12':b'new'}))
            self.assertNotEqual(result.returncode,0);self.assertEqual(target.read_bytes(),b'original');self.assertFalse((root/'ready').exists())
            target.unlink();target.symlink_to(root/'missing')
            self.assertNotEqual(self.receiver(root,R.keycloak_payload({'key.p12':b'new'})).returncode,0)
            self.assertFalse((root/'missing').exists())
    def test_malformed_truncated_duplicate_and_traversal_frames_fail_before_ready(self):
        good=R.keycloak_payload({'key.p12':b'x','ready':b''})
        samples=[good.replace(b'ARMONEY_PRIVATE_V1',b'OTHER'),good.replace(b'key.p12',b'../escape'),
            good.replace(b'\\0170',b'\\0777'),good.replace(b'\\0170',b'\\017'),good.replace(b'key.p12',b'ready'),
            good.replace(b'\n1\n',b'\n2\n',1),good[:-5],good+b'extra',good.replace(b'END',b'BAD')]
        for raw in samples:
            with tempfile.TemporaryDirectory() as directory:
                root=Path(directory);result=self.receiver(root,raw)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(list(root.iterdir()),[])
    def test_runtime_scope_and_stdin_only_payload_remain_fixed(self):
        runner=R.Runner.__new__(R.Runner);runner.cid=Mock(return_value='a'*64);runner.call=Mock(return_value=b'')
        runner.inject_bytes('sso-service',{'key.p12':b'PRIVATE_SENTINEL'})
        arguments=runner.call.call_args.args[0]
        self.assertEqual(arguments,['docker','exec','-i','--user','1000:1000','a'*64,'/bin/sh','-c',R.KEYCLOAK_IMPORT])
        self.assertNotIn('PRIVATE_SENTINEL',repr(arguments));self.assertIn('PATH=/__no_external_commands',R.KEYCLOAK_IMPORT)
        for values in ({'other':b'x'},{'key.p12':b'x'*16385},{'ready':'notbytes'}):
            with self.assertRaises(R.Refused):R.keycloak_payload(values)


class InjectionDiagnosticsTests(unittest.TestCase):
    def test_execute_releases_injected_secondary_only_in_historical_before_readiness(self):
        class StopBeforeBusinessWitness(Exception):pass
        for historical in (False,True):
            with self.subTest(historical=historical):
                runner=R.Runner.__new__(R.Runner)
                runner.data={'images':{'SSO':'sha256:'+'a'*64},'built_sources':{},
                    'inject':{service:{} for service in (R.HISTORICAL_SERVICES if historical else R.SERVICES)}}
                if historical:runner.data['historical']={'configuration':'historical.json'}
                runner.compose=['docker','compose'];runner.project='synthetic-sequencing-only';runner.cases=[]
                runner.historical_started=R.time.monotonic();runner.historical_epoch=1234567890123
                events=[];injected=set();released=set()
                def io(arguments,**kwargs):
                    events.append(('io',tuple(arguments)))
                    return b'sha256:'+b'a'*64 if arguments[:3]==['docker','image','inspect'] else b''
                def inject(service,entries):injected.add(service);events.append(('inject',service))
                def release(service):
                    self.assertIn(service,injected)
                    released.add(service);events.append(('release',service))
                    if service=='rpc-probe':raise StopBeforeBusinessWitness()
                def ready(url,*unused):
                    events.append(('ready',url))
                    if url=='http://auth-secondary:8080/health/ready':
                        self.assertIn('auth-secondary',released)
                        raise StopBeforeBusinessWitness()
                runner.call=io;runner.inject=inject;runner.release=release;runner.ready=ready
                runner.wait_for_injection=Mock();runner.source=Mock();runner.tools=Mock()
                with patch.object(R,'verify_source'),self.assertRaises(StopBeforeBusinessWitness):runner.execute()
                if historical:
                    self.assertLess(events.index(('inject','auth-secondary')),events.index(('release','auth-secondary')))
                    self.assertLess(events.index(('release','auth-secondary')),events.index(('ready','http://auth-secondary:8080/health/ready')))
                else:
                    self.assertNotIn('auth-secondary',released)
                    self.assertFalse(any(event==('ready','http://auth-secondary:8080/health/ready') for event in events))
    def test_actual_failed_process_retains_only_closed_service_operation_and_category(self):
        import sys
        runner=R.Runner.__new__(R.Runner);runner.manual=None;runner.environment=dict(os.environ)
        runner.injection_operation('auth-backend','tar_import')
        with self.assertRaises(R.CommandFailure) as caught:
            runner.call([sys.executable,'-c',"import sys;sys.stderr.write('PRIVATE_SENTINEL permission denied');sys.exit(7)"])
        detail=R.closed_runtime_failure(caught.exception)
        self.assertEqual(detail['service'],'auth-backend');self.assertEqual(detail['operation'],'tar_import')
        self.assertEqual(detail['exit_code'],7);self.assertEqual(detail['stderr_category'],'permission_denied')
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(detail))
        raw=json.dumps(dict(detail,phase='sso_rpc_acceptance',status='not_verified',checkpoint='inject',private='PRIVATE_SENTINEL')).encode()
        parsed=R.sanitized_child_receipts([raw,b''])
        self.assertEqual(parsed[0]['service'],'auth-backend');self.assertEqual(parsed[0]['exit_code'],7)
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(parsed))
    def test_all_literal_release_targets_have_manifest_injection_membership(self):
        tree=ast.parse(textwrap.dedent(inspect.getsource(R.Runner.execute)))
        count=0
        for node in ast.walk(tree):
            if not isinstance(node,ast.For) or not isinstance(node.iter,ast.Tuple):continue
            releases=[part for part in ast.walk(node) if isinstance(part,ast.Call) and isinstance(part.func,ast.Attribute) and part.func.attr=='release']
            if releases:
                targets={part.value for part in node.iter.elts if isinstance(part,ast.Constant)}
                self.assertTrue(targets<=set(R.SERVICES));self.assertNotIn('sms-sandbox',targets);count+=1
        self.assertGreaterEqual(count,2)
        source=inspect.getsource(R.Runner.execute)
        self.assertIn("self.ready('http://sms-sandbox:8080/health/ready')",source)
    def test_tools_lifetime_and_duplex_share_original_900_second_cap(self):
        compose=(ROOT/'compose.sso-rpc-acceptance.yaml').read_text()
        self.assertIn("command: ['import time; time.sleep(900)']",compose)
        self.assertIn('rpc-acceptance: {aliases: [sandbox.smtp.mailtrap.io]}',compose)
        source=inspect.getsource(R.Runner.execute)
        self.assertLess(source.index('self.tools_deadline=time.monotonic()+900'),source.index("self.injection_operation('NONE','start_waiting_services')"))
        self.assertIn('self.peer_deadline=min(self.tools_deadline,time.monotonic()+900)',source)

    def test_notice_fields_and_case_vector_extend_without_replacing_baseline_or_migration(self):
        notice=('genuine_login_notice_starttls','login_notice_refresh_replay_exclusion',
                'login_notice_concurrent_event_dedup','managed_cutover_legacy_admission_denied')
        self.assertEqual(R.RUNTIME_CASES[9:13],notice)
        self.assertEqual(R.RUNTIME_CASES[-3:],('genuine_historical_migration_decision','purpose_primary_readback_positive',
            'purpose_primary_outage_ordinary_secondary_healthy'))
        self.assertEqual(len(R.RUNTIME_CASES),16);self.assertEqual(len(set(R.RUNTIME_CASES)),16)
        self.assertTrue({'smtp-sink.crt','smtp-sink.key','login-notice.json'}<=R.ALLOWED_NAMES)
        self.assertNotIn('arbitrary-smtp.json',R.ALLOWED_NAMES)
        runner=R.Runner.__new__(R.Runner);runner.inject_bytes=Mock()
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public.py';source.write_bytes(b'# public helper')
            runner.source(source,'login-notice-witness.py')
        runner.inject_bytes.assert_called_once_with('tools',{'login-notice-witness.py':b'# public helper'},item='login_notice_witness')
        self.assertIn("'login_notice_witness'",repr(R.INJECT_ITEMS))
        execute=inspect.getsource(R.Runner.execute)
        self.assertIn("/login-notice-witness.py','login-notice-witness.py'",execute)

    def test_source_read_failure_keeps_fixed_module_item_and_no_filename(self):
        runner=R.Runner.__new__(R.Runner)
        with self.assertRaises(FileNotFoundError) as caught:
            runner.source(Path('/missing/private-sentinel.py'),'migration-witness.py')
        detail=R.closed_runtime_failure(caught.exception,runner.current_operation)
        self.assertEqual((detail['service'],detail['operation'],detail['item']),('tools','source_read','migration_witness'))
        self.assertNotIn('private-sentinel',json.dumps(detail))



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


class PackagedHookGuards(unittest.TestCase):
    def adapter(self):
        value=R.PackagedAdapter.__new__(R.PackagedAdapter)
        value.deadline=100;value.control_key='C'*64
        value.binding={'iss':'https://fixture.local:8443/sso/realms/armoney','sub':'synthetic-subject','sid':'session-one'}
        return value
    def test_original_phase_budget_never_resets_and_expiry_fails_closed(self):
        adapter=self.adapter()
        with patch.object(R.time,'monotonic',return_value=95):self.assertEqual(adapter.budget(20),5)
        with patch.object(R.time,'monotonic',return_value=100):
            with self.assertRaises(R.Refused):adapter.budget(20)
        with patch.object(R.time,'monotonic',return_value=95),patch.object(R.time,'sleep') as pause:
            with self.assertRaises(R.Refused):adapter.wait_quiescent(6)
            pause.assert_not_called()
    def test_hmac_tag_binds_length_delimited_issuer_subject_session_and_private_key(self):
        adapter=self.adapter();binding=adapter.binding
        tag=R.packaged_binding_tag(adapter.control_key,binding)
        self.assertRegex(tag,r'^[A-Za-z0-9_-]{43}$')
        self.assertNotEqual(tag,R.packaged_binding_tag('D'*64,binding))
        for field in binding:
            self.assertNotEqual(tag,R.packaged_binding_tag(adapter.control_key,dict(binding,**{field:binding[field]+'x'})))
        self.assertNotIn(binding['sub'],tag)
    def test_captured_status_requires_exact_tag_and_closed_status(self):
        adapter=self.adapter();tag=R.packaged_binding_tag(adapter.control_key,adapter.binding)
        for result in ({'state':'INACTIVE','binding_tag':tag},{'state':'REJECTED_UNAVAILABLE','binding_tag':'wrong'},
                       {'state':'ACTIVE','binding_tag':tag,'unknown':True}):
            adapter.remote=Mock(return_value=result)
            with self.assertRaises(R.Refused):adapter.observe_captured_session(1)
    def test_separate_positive_control_must_have_distinct_real_session(self):
        adapter=self.adapter();adapter.remote=Mock(return_value=dict(adapter.binding))
        with self.assertRaises(R.Refused):adapter.typed_observation(10)
        adapter.remote.assert_called_once_with('login',10,actor='control')
    def test_failed_setup_always_closes_owned_helpers_without_receipt(self):
        runner=R.Runner.__new__(R.Runner);runner.data={'packaged_victim':{},'packaged_tls_modes':{}};runner.cases=list(R.RUNTIME_CASES)
        adapter=Mock();adapter.setup.side_effect=R.Refused()
        with patch.object(R,'verify_source'),patch.object(R,'PackagedAdapter',return_value=adapter):
            with self.assertRaises(R.Refused):list(runner.execute_packaged())
        adapter.close.assert_called_once();self.assertEqual(runner.cases,list(R.RUNTIME_CASES))
    def test_remote_source_never_returns_tokens_or_uses_jwt_expiry_as_session_expiry(self):
        compile(R.PACKAGED_REMOTE,'packaged-remote-hook','exec')
        self.assertIn("C.proof(C.introspect(wire,tokens['access_token']),True)",R.PACKAGED_REMOTE)
        self.assertIn("result={key:claims[key] for key in ('iss','sub','sid')}",R.PACKAGED_REMOTE)
        self.assertNotIn("claims['exp']",R.PACKAGED_REMOTE)
        self.assertIn("realm.get(key,0)",R.PACKAGED_REMOTE)
        self.assertIn("delete_victim(op,binding,token,deadline)",R.PACKAGED_REMOTE)
        self.assertIn("need(all(row.get('id')!=binding['sid'] for row in admin.call('GET',user+'/sessions',200,token=token)))",R.PACKAGED_REMOTE)
        self.assertEqual(len(R.RUNTIME_CASES),16)
    def test_malformed_socket_result_cannot_pass_client_only_closed_listener(self):
        adapter=self.adapter();adapter.runner=Mock();adapter.runner.cid.return_value='a'*64;adapter.runner.call.return_value=b'true'
        adapter.remote=Mock(side_effect=[{'ready':True},{'listening':0}]);adapter.mode=None
        with patch.object(R.time,'monotonic',return_value=95):
            with self.assertRaises(R.Refused):adapter.observe(4)
    def test_forced_kill_cannot_pass_graceful_provider_shutdown(self):
        adapter=self.adapter();adapter.runner=Mock();adapter.stopped_id='a'*64
        adapter.runner.cid.return_value=adapter.stopped_id
        adapter.runner.call.return_value=json.dumps({'Running':False,'OOMKilled':False,'ExitCode':137}).encode()
        adapter.remote=Mock(return_value={'listening':False})
        adapter.runner.closure_bindings={}
        with self.assertRaises(Exception):adapter.stopped(10)
        adapter.remote.assert_not_called()
    def test_baseline_failure_prevents_any_packaged_resource_or_identity_setup(self):
        runner=Mock();runner.cases=[]
        with self.assertRaises(R.Refused):R.PackagedAdapter(runner,900)
        runner.call.assert_not_called()


class RunnerHelperCopyRegression(unittest.TestCase):
    def test_real_constructor_keeps_helper_copy_callable_and_custody_identity_separate(self):
        manifest={'source_revision':'a'*40,'source_archive_sha256':'b'*64,'images':{},'environments':{}}
        runner=R.Runner(manifest,Path('/synthetic-private-fixture'))
        self.assertTrue(callable(runner.source))
        self.assertEqual(runner.source_identity,('a'*40,'b'*64))
        source=Mock();source.read_bytes.return_value=b'# public fixture helper\n'
        runner.inject_bytes=Mock()
        runner.source(source,'provision.py')
        runner.inject_bytes.assert_called_once_with('tools',{'provision.py':b'# public fixture helper\n'},item='provisioner')


class FailedChildEvidenceGuards(unittest.TestCase):
    """Synthetic protocol receipts, never packaged/runtime success evidence."""
    def context(self,packaged=True):
        return {'source_revision':'a'*40,'source_archive_sha256':'b'*64,'execution_kind':'manual-owned-dind',
            'image_ids':{role:'sha256:'+'c'*64 for role in ('SSO','AUTH','USER','GATEWAY','SMS','DRIVER','CONTROLLER')},'packaged':packaged}
    def baseline(self):
        context=self.context()
        return {'phase':'sso_rpc_acceptance','status':'scoped_passed','execution_kind':context['execution_kind'],
            'source_revision':context['source_revision'],'source_archive_sha256':context['source_archive_sha256'],
            'github_ci_green':False,'whole_issue_complete':False,'cases':list(R.BASELINE_CASES),'pending':list(R.PENDING)}
    def packaged(self,phase):
        result=self.baseline();result.pop('pending');result.update(phase=phase,cases=list(R.PACKAGED_CASES[phase]),
            image_ids=self.context()['image_ids'],phase_cleanup_complete=True);return result
    def buffers(self,*rows):return ((b'\n'.join(json.dumps(row).encode() for row in rows)+b'\n'),b'')
    def test_historical_receipt_requires_all_ten_cases_and_own_mode(self):
        spec=importlib.util.spec_from_file_location('frozen_historical_witness',ROOT/'sso-service/provider/rpc-acceptance/historical-login-notice-witness.py')
        witness=importlib.util.module_from_spec(spec);spec.loader.exec_module(witness)
        context=dict(self.context(False),historical=True)
        row=self.baseline();row.pop('pending')
        row.update(phase='historical_login_notice',cases={case:'PASS_SCOPED' for case in witness.REQUIRED+witness.OPTIONAL},
            image_ids=context['image_ids'],phase_cleanup_complete=True)
        self.assertEqual(R.validated_success_receipts(self.buffers(row),context),[row])
        self.assertEqual(R.validated_success_receipts(self.buffers(row),self.context(False)),[])
        self.assertEqual(R.validated_success_receipts(self.buffers(self.baseline()),context),[])
        for bad in (dict(row,cases={}),dict(row,phase_cleanup_complete=False),dict(row,github_ci_green=True)):
            self.assertEqual(R.validated_success_receipts(self.buffers(bad),context),[])
        partial=dict(row,cases=dict(row['cases']));partial['cases'][witness.OPTIONAL[-1]]='NOT_RUN'
        self.assertEqual(R.validated_success_receipts(self.buffers(partial),context),[])
        with self.assertRaises(Exception):R.validated_success_receipts((b'',b''),dict(context,packaged=True))
    def test_only_completed_source_bound_ordered_prefix_survives_later_failure(self):
        baseline=self.baseline();first=self.packaged('sso_packaged_setup')
        result=R.validated_success_receipts(self.buffers(baseline,first,{'phase':'sso_packaged_lifecycle','status':'not_verified','private':'PRIVATE_SENTINEL'}),self.context())
        self.assertEqual(result,[baseline,first]);self.assertNotIn('PRIVATE_SENTINEL',repr(result))
    def test_wrong_source_extra_fields_images_and_duplicate_phase_never_preserve_success(self):
        baseline=self.baseline()
        for row in (dict(baseline,source_revision='d'*40),dict(baseline,private='PRIVATE_SENTINEL')):
            self.assertEqual(R.validated_success_receipts(self.buffers(row),self.context()),[])
        bad=self.packaged('sso_packaged_setup');bad['image_ids']={}
        self.assertEqual(R.validated_success_receipts(self.buffers(baseline,bad),self.context()),[baseline])
        self.assertEqual(R.validated_success_receipts(self.buffers(baseline,baseline),self.context()),[])
    def test_unrequested_packaged_mode_and_incomplete_stdout_line_are_rejected(self):
        self.assertEqual(R.validated_success_receipts(self.buffers(self.baseline(),self.packaged('sso_packaged_setup')),self.context(False)),[])
        raw=json.dumps(self.baseline()).encode()
        self.assertEqual(R.validated_success_receipts((raw,b''),self.context()),[])
    def test_real_nonzero_child_stays_failed_even_with_valid_partial_baseline(self):
        import sys
        runner=R.Runner.__new__(R.Runner);runner.manual=None;runner.environment=dict(os.environ)
        program='import sys;print('+repr(json.dumps(self.baseline()))+');sys.exit(7)'
        with self.assertRaises(R.CommandFailure) as caught:
            runner.call([sys.executable,'-c',program],success_context=self.context())
        self.assertEqual(caught.exception.metadata['exit_code'],7)
        self.assertEqual(caught.exception.metadata['validated_success_receipts'],[self.baseline()])


class RuntimeFailureDiagnosticsTests(unittest.TestCase):
    def runner(self):
        runner=R.Runner.__new__(R.Runner);runner.phase='runtime';runner.project='synthetic-owned-project'
        runner.compose=['docker','compose','--project-name',runner.project];runner.current_operation=None
        return runner
    def test_failed_actual_readiness_helper_keeps_exact_target_and_operation(self):
        runner=self.runner();runner.tools=Mock(side_effect=R.CommandFailure(1))
        with self.assertRaises(R.CommandFailure) as caught:runner.ready('http://auth-backend:8080/health/ready')
        detail=R.closed_runtime_failure(caught.exception,runner.current_operation)
        self.assertEqual(detail['service'],'auth-backend');self.assertEqual(detail['operation'],'readiness_http')
        self.assertEqual(detail['exit_code'],1)
    def test_owned_container_snapshot_retains_only_closed_state_health_exit_and_oom(self):
        runner=self.runner();runner.runtime_operation('auth-backend','readiness_http')
        state={'state':'exited','exit':1,'oom':False,'health':'unhealthy','private':'PRIVATE_SENTINEL'}
        runner.call=Mock(side_effect=[b'a'*64,runner.project.encode(),json.dumps(state).encode()])
        result=runner.runtime_failure_state(R.CommandFailure(1))
        self.assertEqual(result,{'container_state':'exited','container_exit_code':1,'container_oom_killed':False,'container_health':'unhealthy'})
        self.assertNotIn('PRIVATE_SENTINEL',repr(result))
        template=runner.call.call_args.args[0][3]
        self.assertIn('.State.Status',template)
        self.assertNotIn('.Log',template);self.assertNotIn('.Env',template);self.assertNotIn('.Error',template)
        raw=json.dumps(dict(result,phase='sso_rpc_acceptance',status='not_verified',service='auth-backend',operation='readiness_http',private='PRIVATE_SENTINEL')).encode()+b'\n'
        retained=R.sanitized_child_receipts([raw,b''])[0]
        self.assertEqual(retained['container_exit_code'],1);self.assertEqual(retained['operation'],'readiness_http')
        self.assertNotIn('PRIVATE_SENTINEL',repr(retained))
    def test_wrong_owner_or_missing_container_is_not_adopted(self):
        runner=self.runner();runner.runtime_operation('sso-service','runtime_up')
        runner.call=Mock(side_effect=[b'a'*64,b'foreign-project'])
        self.assertEqual(runner.runtime_failure_state(R.CommandFailure(1)),{'container_state':'unavailable'})
        self.assertEqual(runner.call.call_count,2)
        runner.call=Mock(return_value=b'')
        self.assertEqual(runner.runtime_failure_state(R.CommandFailure(1)),{'container_state':'missing'})
    def test_prepare_diagnostic_and_sms_readiness_do_not_broaden_injection_targets(self):
        runner=self.runner();runner.phase='provision';runner.tools=Mock(side_effect=R.CommandFailure(1))
        with self.assertRaises(R.CommandFailure):runner.ready('http://sso-service:8080/sso/realms/master')
        self.assertEqual(runner.current_operation['service'],'sso-prepare')
        self.assertIn('sms-sandbox',R.DIAGNOSTIC_SERVICES);self.assertNotIn('sms-sandbox',R.SERVICES)
        with self.assertRaises(R.Refused):runner.inject_bytes('sms-sandbox',{'ready':b'x'})

    def test_auth_user_readiness_matches_the_actual_production_route(self):
        import re
        production=(ROOT/'platform-runtime/src/main/java/com/arman/bank/runtime/ServiceRuntime.java').read_text()
        route=re.search(r'config\.routes\.get\("([^"]*ready)"',production).group(1)
        guard=inspect.getsource(R.Runner.ready);execute=inspect.getsource(R.Runner.execute)
        for service in ('auth-backend','auth-secondary','user-service'):
            self.assertIn('http://'+service+':8080'+route,guard)
        for service in ('auth-backend','user-service'):self.assertIn('http://'+service+':8080'+route,execute)
        self.assertIn("':8080"+route+"'",inspect.getsource(R.Runner.restart_phase))
        self.assertNotIn(':8080/ready',inspect.getsource(R))

    def test_provider_log_classifier_retains_only_static_ids_and_exception_classes(self):
        raw=b'PRIVATE_SENTINEL postgres://private.invalid JDBC Failed to start server in (production) mode java.lang.IllegalStateException: SSO private observation startup unavailable'
        result=R.provider_failure_markers(raw)
        self.assertEqual(result['provider_error_ids'],['KEYCLOAK_START_FAILURE','SSO_OBSERVATION_STARTUP_UNAVAILABLE','GENERIC_JDBC_MARKER'])
        self.assertEqual(result['provider_exception_classes'],['IllegalStateException'])
        self.assertNotIn('PRIVATE_SENTINEL',repr(result));self.assertNotIn('private.invalid',repr(result))
        with self.assertRaises(R.Refused):R.provider_failure_markers(b'x'*131073)

    def test_safe_startup_marker_matches_production_enums_without_retaining_other_text(self):
        import re
        production=(ROOT/'sso-service/provider/src/main/java/com/arman/bank/sso/SsoRpcResources.java').read_text()
        for name,allowed in (('StartupStage',R.PROVIDER_STARTUP_STAGES),('StartupFailureClass',R.PROVIDER_STARTUP_CLASSES)):
            values=re.search('enum '+name+r'\s*\{([^}]+)\}',production).group(1)
            self.assertEqual(set(re.findall('[A-Z][A-Z_]+',values)),allowed)
        result=R.provider_failure_markers(b'PRIVATE_SENTINEL ARMONEY_SSO_RPC_STARTUP stage=MODEL_PREPARE class=CONTEXT_NOT_ACTIVE https://private.invalid')
        self.assertEqual(result['provider_startup_stage'],'MODEL_PREPARE')
        self.assertEqual(result['provider_startup_class'],'CONTEXT_NOT_ACTIVE')
        self.assertEqual(result['provider_log_status'],'classified');self.assertNotIn('PRIVATE_SENTINEL',repr(result))
        raw=json.dumps(dict(result,phase='sso_rpc_acceptance',status='not_verified')).encode()+b'\n'
        retained=R.sanitized_child_receipts([raw,b''])[0]
        self.assertEqual(retained['provider_startup_stage'],'MODEL_PREPARE')
        self.assertEqual(retained['provider_startup_class'],'CONTEXT_NOT_ACTIVE')

    def test_unknown_startup_markers_are_never_copied_into_diagnostics(self):
        for marker in (b'ARMONEY_SSO_RPC_STARTUP stage=PRIVATE_SENTINEL class=IO',
                       b'ARMONEY_SSO_RPC_STARTUP stage=SERVER_OPEN class=PRIVATE_SENTINEL'):
            result=R.provider_failure_markers(marker)
            self.assertNotIn('provider_startup_stage',result);self.assertNotIn('provider_startup_class',result)
            self.assertNotIn('PRIVATE_SENTINEL',repr(result))

    def test_dependency_snapshot_and_provider_stderr_are_read_before_cleanup_without_raw_retention(self):
        runner=self.runner();runner.cid=Mock(return_value='a'*64)
        rows=[{'project':runner.project,'service':'sso-service','state':'exited','exit_code':1,'oom_killed':False,'health':'none'},
              {'project':runner.project,'service':'auth-backend','state':'running','exit_code':0,'oom_killed':False,'health':'none'}]
        raw=b'\n'.join(json.dumps(row).encode() for row in rows)
        runner.call=Mock(side_effect=[b'a'*64+b'\n'+b'b'*64,raw,b'PRIVATE_SENTINEL java.sql.SQLException JDBC'])
        result=runner.runtime_failure_dependencies()
        self.assertEqual(result['dependency_states']['sso-service']['exit_code'],1)
        self.assertEqual(result['dependency_states']['auth-backend']['state'],'running')
        self.assertEqual(result['dependency_states']['auth-service']['state'],'missing')
        self.assertEqual(result['provider_exception_classes'],['SQLException'])
        self.assertTrue(runner.call.call_args.kwargs['combine_output'])
        self.assertNotIn('PRIVATE_SENTINEL',repr(result))
        child=json.dumps(dict(result,phase='sso_rpc_acceptance',status='not_verified',private='PRIVATE_SENTINEL')).encode()+b'\n'
        self.assertEqual(R.sanitized_child_receipts([child,b''])[0]['dependency_states'],result['dependency_states'])

    def test_unowned_dependency_and_unknown_diagnostic_values_are_not_retained(self):
        runner=self.runner();runner.cid=Mock(side_effect=R.Refused())
        runner.call=Mock(side_effect=[b'a'*64,json.dumps({'project':'foreign','service':'sso-service'}).encode()])
        result=runner.runtime_failure_dependencies()
        self.assertTrue(all(value=={'state':'unavailable'} for value in result['dependency_states'].values()))
        source={'unknown-private-service':{'state':'running'},'sso-service':{'state':'PRIVATE_SENTINEL','exit_code':True,'private':'PRIVATE_SENTINEL'}}
        self.assertEqual(R.closed_dependency_states(source),{})

    def test_real_bounded_collector_combines_provider_stderr_only_when_requested(self):
        import sys
        runner=R.Runner.__new__(R.Runner);runner.manual=None;runner.environment=dict(os.environ)
        raw=runner.call([sys.executable,'-c',"import sys;print('public');sys.stderr.write('java.lang.IllegalArgumentException')"],combine_output=True)
        self.assertEqual(R.provider_failure_markers(raw)['provider_exception_classes'],['IllegalArgumentException'])


if __name__ == '__main__':
    unittest.main()
