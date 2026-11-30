"""Synthetic orchestration regressions; no runtime, identity or financial PASS."""
import copy
import importlib.util
from pathlib import Path
import json
import os
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

spec = importlib.util.spec_from_file_location('managed_witness', Path(__file__).with_name('replica-managed-witness.py'))
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


class Witness(unittest.TestCase):
    def test_initial503_exact_static_provenance_and_no_private_response_retention(self):
        from email.message import Message
        core,_=W.drivers()
        auth=b'<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ArMoney migration</title></head><body>Migration request unavailable.</body></html>'
        samples=[({'Content-Type':'text/plain; charset=utf-8'},b'Migration request rejected','GATEWAY_REJECTION'),({'Content-Type':'text/html; charset=utf-8'},auth,'AUTH_UNAVAILABLE'),({'Content-Type':'text/plain; charset=utf-8'},b'Migration request rejected PRIVATE_CANARY','UNKNOWN'),({'Content-Type':'text/html; charset=utf-8'},auth.replace(b'unavailable',b'PRIVATE_CANARY'),'UNKNOWN'),({'Content-Type':'other'},auth,'UNKNOWN')]
        duplicate=Message();duplicate['Content-Type']='text/plain; charset=utf-8';duplicate['Content-Type']='text/plain; charset=utf-8';samples.append((duplicate,b'Migration request rejected','UNKNOWN'))
        for headers,body,expected in samples:
            observation={};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
            def operation():
                response=wire.request('https://fixture.local:8443/migration/legacy')
                core.expected_status(response[0],200)
            with patch.object(core.Wire,'request',return_value=(503,headers,body)) as request:
                with self.assertRaises(core.Rejected) as caught:W.with_initial_migration_status(operation,observation)
            result=W.failure_diagnostic(caught.exception,'migration');self.assertEqual(expected,result['migration_response_provenance'])
            self.assertNotIn('PRIVATE',json.dumps(result));self.assertEqual({},observation);request.assert_called_once()
        for status in (200,404):
            observation={};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
            with patch.object(core.Wire,'request',return_value=(status,samples[0][0],samples[0][1])):wire.request('https://fixture.local:8443/migration/legacy')
            self.assertNotIn('provenance',observation)
        gateway=(Path(__file__).resolve().parents[1]/'app-gateway/src/main/java/com/arman/bank/appgateway/MigrationBrowserProxy.java').read_text()
        authsource=(Path(__file__).resolve().parents[1]/'auth-service/src/main/java/com/arman/bank/authservice/infrastructure/LegacyMigrationBrowserRoutes.java').read_text()
        self.assertIn('contentType("text/plain; charset=utf-8").result("Migration request rejected")',gateway)
        self.assertIn('html(context, 503, "Migration request unavailable.")',authsource)
        self.assertIn('contentType("text/html; charset=utf-8")',authsource)

    def test_initial_migration_same_wire_status_original_exception_once_and_context_reset(self):
        core,_=W.drivers()
        for status in (502,503,404):
            observation={};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
            originals=[]
            def operation():
                response=wire.request('https://fixture.local:8443/migration/legacy')
                try:core.expected_status(response[0],200)
                except core.Rejected as error:originals.append(error);raise
            with patch.object(core.Wire,'request',return_value=(status,{'private':'PRIVATE_CANARY'},b'PRIVATE_CANARY')) as request:
                with self.assertRaises(core.Rejected) as caught:W.with_initial_migration_status(operation,observation)
            self.assertIs(originals[0],caught.exception);request.assert_called_once()
            value=W.failure_diagnostic(caught.exception,'migration');self.assertEqual(status,value['http_status']);self.assertNotIn('PRIVATE',json.dumps(value));self.assertEqual({},observation)
    def test_initial_migration_success_and_other_requests_never_annotate_or_reuse_status(self):
        core,_=W.drivers()
        for status,url,kwargs in ((200,'https://fixture.local:8443/migration/legacy',{}),(503,'https://fixture.local:8443/other',{}),(503,'https://fixture.local:8443/migration/legacy',{'document':{}})):
            observation={'status':502};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory);original=core.Rejected('private')
            def operation():wire.request(url,**kwargs);raise original
            with patch.object(core.Wire,'request',return_value=(status,{},object())) as request:
                with self.assertRaises(core.Rejected):W.with_initial_migration_status(operation,observation)
            self.assertFalse(hasattr(original,'migration_initial_http_status'));self.assertEqual({},observation);request.assert_called_once()
        observation={'status':503};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
        with patch.object(core.Wire,'request',side_effect=TimeoutError('PRIVATE_CANARY')):
            with self.assertRaises(TimeoutError) as caught:W.with_initial_migration_status(lambda:wire.request('https://fixture.local:8443/migration/legacy'),observation)
        self.assertFalse(hasattr(caught.exception,'migration_initial_http_status'));self.assertEqual({},observation)

    def test_v3_is_request_local_purpose_bound_and_keeps_original503(self):
        core,_=W.drivers()
        value={'diagnostic':'NATIVE_DELIVERY_READ_V3','read_stage':'CAPTURE','failure_kind':'DEADLINE','worker_state':'CAPTURED','smtp_health':'HEALTHY','read_purpose':'REGISTRATION_PHONE','challenge_state':'OPEN','outbox_state':'ACCEPTED','attempt_bucket':'NONZERO'}
        self.assertIsNotNone(W.native_delivery_diagnostic(core,json.dumps(dict(value,challenge_state='LOCKED')).encode()))
        self.assertIsNone(W.native_delivery_diagnostic(core,json.dumps(dict(value,challenge_state='LOCKED_UNKNOWN')).encode()))
        for purpose in ('REGISTRATION_PHONE','REGISTRATION_EMAIL',None,True,'PRIVATE_CANARY'):
            wire,opener=self.native_wire(core,json.dumps(value).encode())
            with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{'purpose':purpose})
            result=W.failure_diagnostic(caught.exception,'enroll_recipient')
            self.assertEqual(503,result['http_status']);self.assertEqual(('controller_status',),caught.exception.args)
            if purpose=='REGISTRATION_PHONE':self.assertEqual(value,result['native_delivery_read'])
            else:self.assertNotIn('native_delivery_read',result)
            opener.open.assert_called_once();wire.control_pacer.before_post.assert_called_once()
        for key in ('read_purpose','challenge_state','outbox_state','attempt_bucket'):
            for bad in (dict(value,**{key:'PRIVATE_CANARY'}),{k:v for k,v in value.items() if k!=key}):
                self.assertIsNone(W.native_delivery_diagnostic(core,json.dumps(bad).encode()))
        self.assertIsNone(W.native_delivery_diagnostic(core,json.dumps(dict(value,extra=True)).encode()))
        raw=json.dumps(value).replace('"read_purpose": "REGISTRATION_PHONE"','"read_purpose":"REGISTRATION_PHONE","read_purpose":"REGISTRATION_PHONE"').encode()
        self.assertIsNone(W.native_delivery_diagnostic(core,raw))

    def test_v2_actual_control_preserves_five_closed_fields_and_original_failure(self):
        core,_=W.drivers();value={'diagnostic':'NATIVE_DELIVERY_READ_V2','read_stage':'FENCE','failure_kind':'DEADLINE','worker_state':'TRANSPORT_ACK','smtp_health':'FAILED_AFTER_ACK'}
        wire,opener=self.native_wire(core,json.dumps(value).encode())
        with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{})
        result=W.failure_diagnostic(caught.exception,'enroll_sender')
        self.assertEqual(value,result['native_delivery_read']);self.assertEqual(503,result['http_status'])
        self.assertEqual(('controller_status',),caught.exception.args)
        opener.open.assert_called_once();wire.control_pacer.before_post.assert_called_once()
        for bad in (dict(value,worker_state='PRIVATE_CANARY'),dict(value,smtp_health='UNKNOWN'),dict(value,extra='PRIVATE_CANARY'),{k:v for k,v in value.items() if k!='worker_state'},dict(value,diagnostic='NATIVE_DELIVERY_READ_V1')):
            self.assertIsNone(W.native_delivery_diagnostic(core,json.dumps(bad).encode()))
        raw=b'{"diagnostic":"NATIVE_DELIVERY_READ_V2","diagnostic":"NATIVE_DELIVERY_READ_V2","read_stage":"FENCE","failure_kind":"DEADLINE","worker_state":"ACCEPTED","smtp_health":"HEALTHY"}'
        self.assertIsNone(W.native_delivery_diagnostic(core,raw))
        self.assertIsNone(W.native_delivery_diagnostic(core,b' '*513))

    def test_native_success_body_is_not_parsed_for_diagnostics_or_rewritten(self):
        core,_=W.drivers();wire,opener=self.native_wire(core,b'{"code":"123456","challenge_id":"synthetic"}',200)
        with patch.object(W,'native_delivery_diagnostic',side_effect=AssertionError('Diagnostic parser called on200')) as parser:
            result=wire.control('read_delivery',{})
        self.assertEqual(result,{'code':'123456','challenge_id':'synthetic'});parser.assert_not_called()
        opener.open.assert_called_once();wire.control_pacer.before_post.assert_called_once()
    def test_native_pacer_rejection_has_no_request_or_stale_failure_metadata(self):
        core,_=W.drivers();wire,opener=self.native_wire(core,b'{}')
        original=core.Rejected('deadline');wire.control_pacer.before_post.side_effect=original
        with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{})
        self.assertIs(caught.exception,original);opener.open.assert_not_called()
        self.assertIsNone(W.failure_diagnostic(original,'enroll_recipient')['http_status'])

    def native_wire(self,core,body,status=503):
        import io,urllib.error
        from unittest.mock import Mock
        origin='https://fixture.local:8443';data={'origin':origin,'gateway_origin':origin,'controller_origin':origin,
            'ca_file':'unused','controller_key':'synthetic-control','controller_paths':{'read_delivery':'/fixture/production-provider/read_delivery'}}
        failure=urllib.error.HTTPError(origin+'/fixture/production-provider/read_delivery',status,'PRIVATE_CANARY',{},io.BytesIO(body));self.addCleanup(failure.close)
        opener=Mock();opener.open.side_effect=failure
        with patch.object(core.ssl,'create_default_context'),patch.object(core.urllib.request,'build_opener',return_value=opener):wire=W.native_delivery_wire(core,data)
        wire.control_pacer=Mock();return wire,opener
    def test_real_core_control_throws_same_original_with_closed_actual503_metadata_once(self):
        core,_=W.drivers();value={'diagnostic':'NATIVE_DELIVERY_READ_V1','read_stage':'CAPTURE','failure_kind':'DEADLINE'}
        wire,opener=self.native_wire(core,json.dumps(value).encode());actual=core.Wire.control;original=[]
        def control(instance,*args):
            try:return actual(instance,*args)
            except Exception as error:original.append(error);raise
        with patch.object(core.Wire,'control',control):
            with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{'username':'synthetic','purpose':'REGISTRATION_PHONE'})
        self.assertIs(caught.exception,original[0]);self.assertEqual(caught.exception.args,('controller_status',))
        result=W.failure_diagnostic(caught.exception,'enroll_recipient')
        self.assertEqual(result['http_status'],503);self.assertEqual(result['native_delivery_read'],value)
        opener.open.assert_called_once();wire.control_pacer.before_post.assert_called_once();self.assertIsNone(getattr(wire._control_observation,'value',None))
        self.assertNotIn('PRIVATE',json.dumps(result))
    def test_native_failure_malformed_unknown_duplicate_or_private_body_is_not_retained(self):
        core,_=W.drivers();good={'diagnostic':'NATIVE_DELIVERY_READ_V1','read_stage':'CAPTURE','failure_kind':'DEADLINE'}
        bodies=[b'{}',b'PRIVATE_CANARY',b' '*513,b'{"diagnostic":"NATIVE_DELIVERY_READ_V1","diagnostic":"duplicate"}',
            json.dumps(dict(good,private='PRIVATE_CANARY')).encode(),json.dumps(dict(good,read_stage='PRIVATE_CANARY')).encode(),json.dumps(dict(good,failure_kind='UNKNOWN')).encode()]
        for body in bodies:
            wire,opener=self.native_wire(core,body)
            with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{'username':'synthetic','purpose':'REGISTRATION_PHONE'})
            result=W.failure_diagnostic(caught.exception,'enroll_recipient')
            self.assertEqual(result['http_status'],503);self.assertNotIn('native_delivery_read',result)
            self.assertNotIn('PRIVATE',json.dumps(result));opener.open.assert_called_once()
    def test_native_context_never_adopts_previous_or_unrelated_response(self):
        core,_=W.drivers();wire,opener=self.native_wire(core,b'PRIVATE_CANARY',429)
        with self.assertRaises(core.Rejected) as first:wire.control('read_delivery',{})
        self.assertEqual(W.failure_diagnostic(first.exception,'enroll_recipient')['http_status'],429)
        opener.open.side_effect=OSError('PRIVATE_CANARY')
        with self.assertRaises(core.Rejected) as second:wire.control('read_delivery',{})
        result=W.failure_diagnostic(second.exception,'enroll_recipient')
        self.assertIsNone(result['http_status']);self.assertNotIn('native_delivery_read',result)
        self.assertEqual(opener.open.call_count,2);self.assertEqual(wire.control_pacer.before_post.call_count,2)

    def test_real_core_rejection_from_enrollment_like_path_has_closed_core_frames(self):
        core,_=W.drivers()
        wire=SimpleNamespace(data={'username':'synthetic','email':'synthetic@fixture.test','first_name':'Synthetic','last_name':'Owner','password':'private-synthetic'},
            control=lambda *args:{'version':2,'production_provider_only':True,'operations':sorted(core.OPERATIONS)})
        with patch.object(core,'authorize',return_value=((503,{},b'PRIVATE_CANARY','private'),None,None,None)):
            try:W.enroll(core,wire,time.monotonic()+2)
            except Exception as error:value=W.failure_diagnostic(error,'enroll_recipient')
        self.assertTrue(any(frame.get('module')=='CORE' and frame['function']=='expected_status' for frame in value['trace']))
        self.assertTrue(any(frame.get('module')=='CORE' and frame['function']=='require' for frame in value['trace']))
        self.assertLessEqual(len(value['trace']),6);self.assertEqual(value['exception_type'],'OTHER')
        self.assertNotIn('PRIVATE',json.dumps(value))
    def test_foreign_core_same_basename_is_not_adopted(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'test_production_provider_acceptance.py';scope={}
            exec(compile('def require():\n raise RuntimeError("PRIVATE_CANARY")',str(path),'exec'),scope)
            try:scope['require']()
            except RuntimeError as error:value=W.failure_diagnostic(error,'enroll_recipient')
        self.assertEqual(value['trace'],[]);self.assertNotIn('PRIVATE',json.dumps(value))

    def test_real_nested_failure_records_known_module_checks_without_private_context(self):
        _,migration=W.drivers()
        try:migration.canonical_queries({'PRIVATE_CANARY':'private'}, {})
        except Exception as error:value=W.failure_diagnostic(error,'migration')
        nested=[frame for frame in value['trace'] if frame.get('module')=='MIGRATION_WITNESS']
        self.assertTrue(any(frame['function']=='canonical_queries' for frame in nested))
        self.assertTrue(any(frame['function']=='require' for frame in nested))
        self.assertEqual(value['exception_type'],'OTHER');self.assertNotIn('PRIVATE',json.dumps(value))
        self.assertLessEqual(len(value['trace']),6)
    def test_foreign_same_basename_is_not_adopted_and_nested_trace_remains_six_frames(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'migration-witness.py';scope={}
            exec(compile('def require():\n raise RuntimeError("PRIVATE_CANARY")',str(path),'exec'),scope)
            try:scope['require']()
            except Exception as error:value=W.failure_diagnostic(error,'migration')
            self.assertEqual(value['trace'],[]);self.assertNotIn('PRIVATE',json.dumps(value))
        relative,_=W.NESTED_TRACE_MODULES['MIGRATION_WITNESS'];scope={}
        exec(compile('def require(n):\n if n:return require(n-1)\n raise RuntimeError("PRIVATE_CANARY")',str(W.ROOT/relative),'exec'),scope)
        try:scope['require'](12)
        except Exception as error:value=W.failure_diagnostic(error,'migration')
        self.assertEqual(len(value['trace']),6)
        self.assertTrue(all(frame['module']=='MIGRATION_WITNESS' and frame['function']=='require' for frame in value['trace']))

    def test_provision_failure_retains_closed_stage_http_and_omits_body(self):
        for response,stage in ((503,'create'),(200,'readback')):
            class Refused(Exception):pass
            class Transport:
                def request(self,*args,**kwargs):return response,b'private-token-body'
            class Provisioner:
                def __init__(self,transport):self.transport=transport;self.stage=stage
                def run(self,config):
                    self.transport.request('POST','private-path');raise Refused('private-token')
            fake=SimpleNamespace(Transport=Transport,Provisioner=Provisioner,STAGES={'config','create','readback'},configuration=lambda raw:{})
            with patch.object(W,'module',return_value=fake),patch.object(Path,'read_bytes',return_value=b'{}'):
                try:W.provision_phase({'provision':'private-path'})
                except Refused as error:value=W.failure_diagnostic(error,'provision')
            self.assertEqual(value['provision_stage'],stage);self.assertEqual(value['http_status'],response)
            self.assertNotIn('private',json.dumps(value))

    def test_failure_metadata_never_serializes_private_error_or_unknown_phase(self):
        error=W.urllib.error.HTTPError('https://private.invalid/token',403,'private-token',{},None)
        value=W.failure_diagnostic(error,'historical')
        self.assertEqual(value,{'phase':'historical','exception_type':'HTTPError','http_status':403,'trace':[]})
        self.assertNotIn('private',json.dumps(value))
        self.assertEqual(W.failure_diagnostic(ValueError('private'),'secret')['phase'],'OTHER')

    def setUp(self):
        self.events = []
        self.run = SimpleNamespace(
            inventory=lambda: self.events.append('inventory'),
            marker={'resources': {'containers': {'auth-service': 'a'*64, 'auth-b': 'b'*64}}},
            docker=lambda *args, **kw: self.events.append(args),
            wait=lambda action, seconds: action(),
            snapshots=lambda: {'gateway': {'auth': {'eligible': True}}})
        self.live = SimpleNamespace(
            prepare_purpose=lambda deadline: self.record('positive', {'state': 'purpose_reads_verified'}),
            purpose_outage=lambda deadline: self.record('outage', {'state': 'pinned_outage_verified'}))

    def record(self, event, value):
        self.events.append(event)
        return value

    def test_positive_reads_then_only_primary_stopped_and_restored(self):
        receipt = W.purpose_isolation(self.run, self.live, time.monotonic()+120)
        stops = [event for event in self.events if isinstance(event, tuple) and event[0] == 'stop']
        self.assertEqual(stops, [('stop', '--time', '35', 'a'*64)])
        self.assertLess(self.events.index('positive'), self.events.index(stops[0]))
        self.assertLess(self.events.index(stops[0]), self.events.index('outage'))
        self.assertEqual(self.events[-1], ('start', 'a'*64))
        self.assertFalse(receipt['whole_migration_completion_claimed'])

    def test_primary_restored_on_outage_failure_or_cancellation(self):
        for failure in (W.Rejected(), TimeoutError(), KeyboardInterrupt()):
            self.events.clear()
            def unavailable(deadline):
                raise failure
            self.live.purpose_outage = unavailable
            with self.subTest(failure=type(failure).__name__), self.assertRaises(type(failure)):
                W.purpose_isolation(self.run, self.live, time.monotonic()+120)
            self.assertEqual(self.events[-1], ('start', 'a'*64))

    def test_failed_positive_or_expired_deadline_never_injects_outage(self):
        for result in (None, {'state': 'not_found'}, {'state': 'purpose_reads_verified', 'extra': True}):
            self.events.clear()
            self.live.prepare_purpose = lambda deadline: result
            with self.assertRaises(W.Rejected):
                W.purpose_isolation(self.run, self.live, time.monotonic()+120)
            self.assertFalse(any(isinstance(event, tuple) for event in self.events))
        with self.assertRaises(W.Rejected):
            W.purpose_isolation(self.run, self.live, time.monotonic()-1)

    def test_stop_uncertainty_still_restores_primary(self):
        def docker(*args, **kw):
            self.events.append(args)
            if args[0] == 'stop':
                raise TimeoutError()
        self.run.docker = docker
        with self.assertRaises(TimeoutError):
            W.purpose_isolation(self.run, self.live, time.monotonic()+120)
        self.assertEqual(self.events[-1], ('start', 'a'*64))
        self.assertNotIn('outage', self.events)

    def identities(self):
        return {role: {'identity_id': str(uuid.UUID(int=index+1)), 'phone_number': '+97150123456'+str(index),
                      'tokens': [letter*43 for letter in ('st' if index == 0 else 'r')]}
                for index, role in enumerate(('sender', 'recipient'))}

    def wallet_run(self, identities, preexisting=False, balance=0):
        state = set()
        owners = {value['tokens'][0]: value['identity_id'] for value in identities.values()}
        def http(gateway, method, path, token, body=None):
            self.events.append((gateway, method, path))
            if path == '/v1/auth/me':
                owner = next(value['identity_id'] for value in identities.values() if token in value['tokens'])
                return 200, {'id': owner}
            if path == '/v1/users/me': return 200, {}
            if path.endswith('/balance'): return 200, {'balance_minor': balance, 'currency': 'AED'}
            if method == 'POST': state.add(token); return 202, {}
            wallets = [] if token not in state and not preexisting else [{
                'id': str(uuid.UUID(int=10+len(state))), 'owner_id': owners[token], 'currency': 'AED',
                'status': 'ACTIVE', 'provisioning_status': 'READY'}]
            return 200, {'wallets': wallets}
        self.run.http = http
        return self.run

    def test_sessions_are_checked_on_both_auth_and_gateways_before_fresh_wallets(self):
        identities = self.identities()
        run = self.wallet_run(identities)
        auth_calls = []
        def auth(run, service, token, deadline):
            auth_calls.append((service, token))
            return next(value['identity_id'] for value in identities.values() if token in value['tokens'])
        with patch.object(W, 'auth_identity', auth):
            result = W.prepare_wallets(run, identities, time.monotonic()+120)
        self.assertEqual(len(auth_calls), 6)
        self.assertEqual({service for service, token in auth_calls}, {'auth-service', 'auth-b'})
        self.assertEqual(set(result), {'sender', 'recipient'})
        self.assertNotEqual(result['sender']['wallet_id'], result['recipient']['wallet_id'])

    def test_existing_wallet_or_nonzero_balance_is_not_a_fresh_fixture(self):
        for existing, balance in ((True, 0), (False, 1), (False, False)):
            identities = self.identities()
            run = self.wallet_run(identities, existing, balance)
            def auth(run, service, token, deadline):
                return next(value['identity_id'] for value in identities.values() if token in value['tokens'])
            with self.subTest(existing=existing, balance=balance), patch.object(W, 'auth_identity', auth), self.assertRaises(W.Rejected):
                W.prepare_wallets(run, identities, time.monotonic()+120)

    def test_historical_context_discards_actual_bearer_before_serialization(self):
        target={'origin':'https://fixture.local:8443','email':'historical@example.test',
                'password':'synthetic-password','username':'+971501234568'}
        wire=SimpleNamespace(data=target)
        core=SimpleNamespace(configuration=lambda raw:target,read_private=lambda path:b'{}',
            Wire=lambda config:wire,ControlPacer=lambda deadline:object())
        retained=SimpleNamespace(fields={'original_owner':str(uuid.UUID(int=1)),'original_profile':str(uuid.UUID(int=2)),
            'original_session':'private-actual-bearer','legacy_login':target['email'],'legacy_password':target['password'],
            'phone_number':target['username']})
        migration=SimpleNamespace(provision_historical=lambda *args:retained)
        profile={'version':1,'profile':'replica','source_revision':'a'*40,'source_archive_sha256':'b'*64,
            'roles':{'auth_primary':'auth-service','auth_secondary':'auth-b','peer':'sso-auth-peer'},
            'origins':{'financial':'https://replica.fixture.local:8443','sso':'https://fixture.local:8443'},
            'acceptance':{'sender':'s','recipient':'r','migration':'m'}}
        env={'CI':'true','ARMONEY_DISPOSABLE_CI':'true','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED':'true',
             'DOCKER_HOST':'unix:///run/inner-docker/docker.sock'}
        with patch.object(W,'drivers',return_value=(core,migration)),patch.dict(os.environ,env):
            context=W.prepare_phase(profile,'historical')
        self.assertNotIn('original_session',context)
        self.assertNotIn('private-actual-bearer',json.dumps(context))

    def test_foreign_auth_target_or_expired_identity_validation_never_opens_transport(self):
        for service,deadline in (('sso-auth-peer',time.monotonic()+60),('auth-service',time.monotonic()-1)):
            with self.subTest(service=service),patch.object(W.urllib.request,'build_opener') as opener,self.assertRaises(W.Rejected):
                W.auth_identity(self.run,service,'s'*43,deadline)
            opener.assert_not_called()

    def test_provider_mailbox_cursor_is_bounded_and_message_cache_is_private(self):
        ports=W.ProviderEmailPorts.__new__(W.ProviderEmailPorts)
        ports.config={'recipient':'target@example.test'};ports.deadline=time.monotonic()+30;ports.messages=[]
        raw=b'To: target@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhttps://fixture.local:8443/sso/realms/armoney/login-actions/action-token?key=synthetic\r\n'
        cursors=[]
        def fetch(cursor):cursors.append(cursor);return raw if cursor<4 else b''
        ports.mailbox_fetch=fetch
        for count in range(1,5):self.assertEqual(len(ports.mailbox_messages('target@example.test')),count)
        self.assertEqual(len(ports.mailbox_messages('target@example.test')),4)
        self.assertEqual(cursors,[0,1,2,3,4])
        self.assertNotIn('action-token',repr(ports))
        with self.assertRaises(W.Rejected):ports.mailbox_messages('foreign@example.test')

    def test_provider_mailbox_readiness_rejects_auth_failure_and_existing_message(self):
        ports=W.ProviderEmailPorts.__new__(W.ProviderEmailPorts);ports.deadline=time.monotonic()+30
        ports.mailbox_fetch=lambda cursor:b'existing-message'
        with self.assertRaises(W.Rejected):ports.await_empty_receiver()
        failure=W.urllib.error.HTTPError('https://synthetic.invalid',403,'sanitized',{},None)
        calls=[]
        def denied(cursor):calls.append(cursor);raise failure
        ports.mailbox_fetch=denied
        with self.assertRaises(W.urllib.error.HTTPError):ports.await_empty_receiver()
        self.assertEqual(calls,[0])

    def test_provider_actions_are_stock_and_readback_never_sets_email_verified(self):
        calls=[]
        def call(method,path,expected,body=None,**kwargs):
            calls.append((method,path,body))
            return {'id':str(uuid.UUID(int=1)),'email':'target@example.test','emailVerified':True} if method=='GET' else None
        ports=W.ProviderEmailPorts.__new__(W.ProviderEmailPorts)
        ports.deadline=time.monotonic()+30;ports.admin=SimpleNamespace(call=call)
        ports.provision=SimpleNamespace(REALM='/sso/admin/realms/armoney');ports.subject=str(uuid.UUID(int=1))
        ports.token='private-admin-token';ports.config={'recipient':'target@example.test'}
        ports.trigger_verify_email();self.assertTrue(ports.provider_email_verified())
        self.assertEqual(calls[0],('PUT','/sso/admin/realms/armoney/users/'+ports.subject+'/execute-actions-email',['VERIFY_EMAIL']))
        self.assertEqual(calls[1][0],'GET')
        self.assertNotIn('emailVerified',json.dumps(calls))
        ports.subject=str(uuid.UUID(int=2))
        with self.assertRaises(W.Rejected):ports.provider_email_verified()

    def test_failed_provider_email_preflight_cannot_start_auth_migration_attempt(self):
        target={'origin':'https://fixture.local:8443','email':'target@example.test'}
        core=SimpleNamespace(configuration=lambda raw:target,read_private=lambda path:b'{}',
            Wire=lambda data:SimpleNamespace(data=data),ControlPacer=lambda deadline:object())
        started=[];migration=SimpleNamespace(witness_until_decision=lambda *args:started.append(True))
        profile={'version':1,'profile':'replica','source_revision':'a'*40,'source_archive_sha256':'b'*64,
            'roles':{'auth_primary':'auth-service','auth_secondary':'auth-b','peer':'sso-auth-peer'},
            'origins':{'financial':'https://replica.fixture.local:8443','sso':'https://fixture.local:8443'},
            'acceptance':{'sender':'s','recipient':'r','migration':'m'},'provision':'private-provision','provider_email':'private-mailbox'}
        original={'original_owner':str(uuid.UUID(int=1)),'original_profile':str(uuid.UUID(int=2)),
                  'legacy_login':'target@example.test','phone_number':'+971501234568'}
        env={'CI':'true','ARMONEY_DISPOSABLE_CI':'true','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED':'true',
             'DOCKER_HOST':'unix:///run/inner-docker/docker.sock'}
        with patch.object(W,'drivers',return_value=(core,migration)),patch.dict(os.environ,env),\
             patch.object(W.PreparationPorts,'migration_control',return_value={'state':'bound'}),\
             patch.object(W,'initialize_migration_provider',side_effect=W.Rejected()),self.assertRaises(W.Rejected):
            W.prepare_phase(profile,'migration',original)
        self.assertEqual(started,[])


if __name__ == '__main__':
    unittest.main()
