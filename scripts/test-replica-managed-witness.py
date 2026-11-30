"""Synthetic orchestration regressions; no runtime, identity or financial PASS."""
import copy
import importlib.util
from pathlib import Path
import json
import os
import re
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

spec = importlib.util.spec_from_file_location('managed_witness', Path(__file__).with_name('replica-managed-witness.py'))
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


class Witness(unittest.TestCase):
    def test_initial503_shapes_observe_mime_equivalence_without_reclassifying_unknown_or_retaining_private_bytes(self):
        from email.message import Message
        gateway=b'Migration request rejected'
        auth=b'<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ArMoney migration</title></head><body>Migration request unavailable.</body></html>'
        samples=[({'Content-Type':'text/plain; charset=utf-8'},gateway,'CANONICAL','GATEWAY_STATIC','NONZERO'),
                 ({'Content-Type':'text/plain;charset=UTF-8'},gateway,'EQUIVALENT','GATEWAY_STATIC','NONZERO'),
                 ({'Content-Type':'TEXT/HTML; charset="utf-8"'},b'PRIVATE_CANARY','EQUIVALENT','OTHER','NONZERO'),
                 ({},b'','MISSING','EMPTY','ZERO'),({'Content-Type':'application/json'},b'PRIVATE_CANARY','OTHER','OTHER','NONZERO'),
                 ({'Content-Type':'text/html;charset=UTF-8'},auth,'EQUIVALENT','AUTH_STATIC','NONZERO')]
        duplicate=Message();duplicate['Content-Type']='text/plain';duplicate['Content-Type']='text/html';samples.append((duplicate,gateway,'MULTIPLE','GATEWAY_STATIC','NONZERO'))
        for headers,body,content,kind,length in samples:
            result=W.initial_migration_shape(headers,body)
            self.assertEqual({'content_type_shape':content,'body_shape':kind,'body_length_bucket':length},result)
            self.assertTrue(W.valid_migration_shape(result));self.assertNotIn('PRIVATE',json.dumps(result))
        self.assertEqual('UNKNOWN',W.initial_migration_provenance(samples[1][0],gateway))
        self.assertEqual('UNKNOWN',W.initial_migration_provenance({'Content-Type':'text/html;charset=UTF-8'},auth))
        self.assertIsNone(W.initial_migration_shape({},object()))
        self.assertFalse(W.valid_migration_shape({'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':'NONZERO'}))
    def test_same_initial503_shape_attaches_to_same_failure_then_clears_without_extra_requests(self):
        core,_=W.drivers();observation={};factory=W.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
        error=core.Rejected('PRIVATE_CANARY')
        def operation():wire.request('https://fixture.local:8443/migration/legacy');raise error
        with patch.object(core.Wire,'request',return_value=(503,{},b'')) as request:
            with self.assertRaises(core.Rejected) as caught:W.with_initial_migration_status(operation,observation)
        self.assertIs(error,caught.exception);request.assert_called_once();self.assertEqual({},observation)
        actual=W.failure_diagnostic(error,'migration');self.assertEqual('UNKNOWN',actual['migration_response_provenance'])
        self.assertEqual({'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':'ZERO'},actual['migration_response_shape']);self.assertNotIn('PRIVATE',json.dumps(actual))
        for status in (200,502):
            with patch.object(core.Wire,'request',return_value=(status,{},b'PRIVATE_CANARY')):
                with self.assertRaises(core.Rejected):W.with_initial_migration_status(operation,observation)
            self.assertFalse(hasattr(error,'migration_response_shape'));self.assertEqual({},observation)
    def test_feedback_contract_matches_actual_provider_literals_and_ftl_sibling_structure(self):
        root=Path(__file__).resolve().parents[1]
        source=(root/'sso-service/provider/src/main/java/com/arman/bank/sso/VerificationAction.java').read_text()
        template=(root/'sso-service/themes/armoney/login/armoney-code.ftl').read_text()
        for text in ('If delivery is available, enter the six-digit code.','Code not accepted. Request a new code or try again.','Verification is unavailable. Please try again.'):self.assertIn('"'+text+'"',source)
        self.assertIsNotNone(re.search(r'<p>\$\{verificationMessage\}</p>\s*<form id="armoney-verification" action="\$\{url.loginAction\}" method="post">',template))
    @staticmethod
    def feedback_page(message,extra='',form='armoney-verification'):
        return (200,{},('<html><body><div>'+extra+'<p>'+message+'</p><form id="'+form+'" method="post" action="https://fixture.test/action"></form></div></body></html>').encode(),'https://fixture.test/action')
    def test_first_send_classifies_only_exact_plain_preceding_sibling_and_never_private_echo(self):
        messages={'If delivery is available, enter the six-digit code.':'ACKNOWLEDGED','Code not accepted. Request a new code or try again.':'BRIDGE_REJECTED','Verification is unavailable. Please try again.':'VERIFICATION_UNAVAILABLE'}
        for text,kind in messages.items():self.assertEqual(kind,W.first_send_feedback(self.feedback_page(text)))
        good=self.feedback_page(next(iter(messages)))[2].decode()
        bad=[good.replace('<p>','<p class="echo">'),good.replace('<p>','<p><span>').replace('</p>','</span></p>'),
             good.replace('</p><form','</p>PRIVATE_CANARY<form'),good.replace('</p><form','</p><!--echo--><form'),good.replace('</p><form','</p><!DOCTYPE html><form'),good.replace('</p><form','</p><?xml synthetic?><form'),
             good.replace('<form','<section></section><form'),good.replace('method="post"','method="get"'),
             good.replace('</div>','<form id="armoney-verification" method="post" action="/other"></form></div>'),
             good.replace('</p>','<!--echo--></p>'),good.replace('</p><form','</p></div><div><form'),
             good.replace('If delivery is available, enter the six-digit code.','PRIVATE_CANARY'),
             good.replace('If delivery is available, enter the six-digit code.','x'*257)]
        for raw in bad:
            result=W.first_send_feedback((200,{},raw.encode(),'https://fixture.test/action'))
            self.assertEqual('UNKNOWN',result);self.assertNotIn('PRIVATE',result)
        self.assertEqual('UNKNOWN',W.first_send_feedback(self.feedback_page('PRIVATE_CANARY',extra='<p>'+next(iter(messages))+'</p>')))
        self.assertEqual('UNKNOWN',W.first_send_feedback((503,{},good.encode(),'https://fixture.test/action')))
        self.assertEqual('UNKNOWN',W.first_send_feedback((200,{},b'\xff','https://fixture.test/action')))
    def test_first_email_send_keeps_control_order_and_same_exception_with_closed_feedback_only(self):
        core,_=W.drivers();native={'diagnostic':'NATIVE_DELIVERY_READ_V3','read_stage':'DB_ACCEPTANCE','failure_kind':'DEADLINE','worker_state':'NOT_CLAIMED','smtp_health':'HEALTHY','read_purpose':'REGISTRATION_EMAIL','challenge_state':'ENROLLMENT_MISSING','outbox_state':'NONE','attempt_bucket':'NONE'}
        for status,version,purpose in ((503,'NATIVE_DELIVERY_READ_V3','REGISTRATION_EMAIL'),(503,'NATIVE_DELIVERY_READ_V3','REGISTRATION_PHONE'),(502,'NATIVE_DELIVERY_READ_V3','REGISTRATION_EMAIL'),(503,'NATIVE_DELIVERY_READ_V2','REGISTRATION_EMAIL')):
            calls=[];error=core.Rejected('PRIVATE_CANARY');error.native_control_http_status=status;error.native_delivery_read=dict(native,diagnostic=version,read_purpose=purpose);error.registration_send_feedback={'kind':'PRIVATE_STALE'}
            page=self.feedback_page('Verification is unavailable. Please try again.')
            def control(operation,payload):
                calls.append(('control',operation))
                if operation=='capabilities':return {'version':2,'production_provider_only':True,'operations':sorted(core.OPERATIONS)}
                raise error
            def submit(wire,page,form,fields):calls.append(('submit',form,fields.get('operation')));return self.feedback_page('Verification is unavailable. Please try again.')
            wire=SimpleNamespace(data={key:'synthetic' for key in ('username','email','first_name','last_name','password')},control=control)
            with patch.object(core,'authorize',return_value=(page,None,None,None)),patch.object(core,'submit',side_effect=submit),patch.object(core,'follow',side_effect=lambda wire,page:page):
                with self.assertRaises(core.Rejected) as caught:W.enroll(core,wire,time.monotonic()+10)
            self.assertIs(error,caught.exception)
            self.assertEqual(calls,[('control','capabilities'),('submit','kc-register-form',None),('submit','armoney-verification','send'),('control','read_delivery')])
            eligible=status==503 and version=='NATIVE_DELIVERY_READ_V3' and purpose=='REGISTRATION_EMAIL'
            self.assertEqual(eligible,hasattr(error,'registration_send_feedback'))
            if eligible:
                self.assertEqual({'read_purpose':'REGISTRATION_EMAIL','kind':'VERIFICATION_UNAVAILABLE'},error.registration_send_feedback)
                result=W.failure_diagnostic(error,'enroll_recipient');self.assertEqual(error.registration_send_feedback,result['registration_send_feedback']);self.assertNotIn('PRIVATE',json.dumps(result))
    def test_feedback_cannot_annotate_phone_other_phase_or_reused_pacer_failure(self):
        core,_=W.drivers();native={'diagnostic':'NATIVE_DELIVERY_READ_V3','read_stage':'DB_ACCEPTANCE','failure_kind':'DEADLINE','worker_state':'NOT_CLAIMED','smtp_health':'HEALTHY','read_purpose':'REGISTRATION_EMAIL','challenge_state':'NONE','outbox_state':'NONE','attempt_bucket':'NONE'}
        error=core.Rejected('synthetic');error.native_control_http_status=503;error.native_delivery_read=native;error.registration_send_feedback={'read_purpose':'REGISTRATION_EMAIL','kind':'UNKNOWN'}
        for phase in ('migration','historical','OTHER'):self.assertNotIn('registration_send_feedback',W.failure_diagnostic(error,phase))
        wire,_=self.native_wire(core,b'{}');wire.control_pacer.before_post.side_effect=error
        with self.assertRaises(core.Rejected) as caught:wire.control('read_delivery',{'purpose':'REGISTRATION_EMAIL'})
        self.assertIs(error,caught.exception);self.assertFalse(hasattr(error,'registration_send_feedback'));self.assertNotIn('registration_send_feedback',W.failure_diagnostic(error,'enroll_recipient'))
    def test_feedback_does_not_change_synthetic_success_call_sequence_or_registration_assertions(self):
        # Pure orchestration only: synthetic collaborators do not establish runtime enrollment/financial success.
        core,_=W.drivers();calls=[];page=self.feedback_page('If delivery is available, enter the six-digit code.')
        def control(operation,payload):
            calls.append(operation)
            return {'version':2,'production_provider_only':True,'operations':sorted(core.OPERATIONS)} if operation=='capabilities' else {'code':'314159','challenge_id':str(uuid.uuid4())}
        def submit(wire,page,form,fields):calls.append(form+':'+fields.get('operation','register'));return self.feedback_page('If delivery is available, enter the six-digit code.')
        wire=SimpleNamespace(data={key:'synthetic' for key in ('username','email','first_name','last_name','password')},control=control)
        with patch.object(core,'authorize',return_value=(page,None,None,None)),patch.object(core,'submit',side_effect=submit),patch.object(core,'follow',side_effect=lambda wire,page:page),patch.object(core,'require_phone_transition',side_effect=lambda wire,page:calls.append('phone_transition')),patch.object(core,'await_registration_info',side_effect=lambda wire,page:calls.append('await')),patch.object(core,'outcomes',return_value={'registration_active':True,'projection_acknowledged':True,'bank_session_count':0,'confirmed_event_ids':[]}):
            result=W.enroll(core,wire,time.monotonic()+10)
        self.assertEqual({'state':'genuine_registration_complete'},result)
        self.assertEqual(['capabilities','kc-register-form:register','armoney-verification:send','read_delivery','armoney-verification:verify','phone_transition','armoney-verification:send','read_delivery','armoney-verification:verify','await'],calls)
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
            if path == '/v1/users/me': return 200, {'id':str(uuid.UUID(int=100+list(owners).index(token))), 'identity_id':owners[token]}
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
        self.assertEqual(set(run.initial_profile_ids),{'sender','recipient'})
        self.assertNotEqual(run.initial_profile_ids['sender'],run.initial_profile_ids['recipient'])
        self.assertEqual(len([event for event in self.events if isinstance(event,tuple)and event[2]=='/v1/users/me']),2)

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


class OwnerLeaseGuards(unittest.TestCase):
    def fixture(self, scope='BOTH_UP', lifetime=47):
        clock=[0.0];owners={'sender':'11111111-1111-1111-1111-111111111111','recipient':'22222222-2222-2222-2222-222222222222'}
        original={role:dict(identity_id=owner,phone_number='+97158000000'+str(i),wallet_id=('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'if role=='sender'else'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'),tokens=['held-old'])for i,(role,owner)in enumerate(owners.items())}
        state={'minted':0,'provider':0,'a':0,'b':0,'scope':scope,'wrong_owner':False,'phone_changed':False,'subject_changed':False};calls=[];tokens={};provider_roles={}
        def wire(role,end):return SimpleNamespace(data={'role':role,'origin':'https://fixture.local:8443','email':role+'@example.test'})
        def fresh(wire):return {'role':wire.data['role']},'nonce'
        def provider(wire,form,nonce):
            state['provider']+=1;provider='provider-'+str(state['provider']);provider_roles[provider]=wire.data['role'];return {'access_token':provider}
        def introspect(wire,token):
            role=wire.data['role'];return dict(active=True,iss=wire.data['origin']+'/sso/realms/armoney',sub=owners['recipient']if state['subject_changed']else owners[role],email=wire.data['email'],phone_number='changed'if state['phone_changed']else original[role]['phone_number'])
        core=SimpleNamespace(fresh_code=fresh,token_response=provider,introspect=introspect,proof=lambda *a:None)
        def http(gateway,method,path,token,body=None,**kwargs):
            calls.append((gateway,method,path,token,body,kwargs));clock[0]+=1
            if path=='/v1/auth/sso':
                role=provider_roles[body['access_token']]
                token=chr(97+state['minted'])*43;state['minted']+=1;tokens[token]=owners[role]
                issuer='a'if state['scope']=='PRIMARY_ONLY_OUTAGE'else('a'if state['minted']%2 else'b');state[issuer]+=1
                return 200,dict(token_type='Bearer',expires_in=lifetime,access_token=token)
            if path=='/v1/auth/logout':return 204,None
            return 200,{'id':owners['recipient']if state['wrong_owner']else tokens[token]}
        def snapshots(*args):return {'gateway-g1':{'auth/auth-a:9090':{'started_attempts':state['a']},'auth/auth-b:9090':{'started_attempts':state['b']}}}
        run=SimpleNamespace(http=http,snapshots=snapshots,credentials=copy.deepcopy(original),initial_profile_ids={'sender':'cccccccc-cccc-cccc-cccc-cccccccccccc','recipient':'dddddddd-dddd-dddd-dddd-dddddddddddd'})
        live=SimpleNamespace(run=run,deadline=1000,wire=wire,core=core,initial_provider_bindings={r:('https://fixture.local:8443/sso/realms/armoney',owners[r],r+'@example.test',original[r]['phone_number'])for r in owners},configs={r:wire(r,1000).data for r in owners},purpose={'original':{'immutable':'held'},'captured':{'queries':'held'}})
        return W.OwnerLeases(live,original,1000),clock,state,calls,owners
    def test_genuine_mocked_existing_flow_pair_preserves_identity_and_uses_actual_expires_in(self):
        manager,clock,state,calls,owners=self.fixture();validated=[];before=copy.deepcopy(manager.original);purpose=copy.deepcopy(manager.live.purpose)
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',side_effect=lambda run,service,token,end:(validated.append(service)or owners['sender'])):
            lease=manager.acquire('sender',minimum=22)
        self.assertEqual(len([c for c in calls if c[2]=='/v1/auth/sso']),2);self.assertEqual(lease['expires_at'],49);self.assertEqual(lease['scope'],'BOTH_UP')
        self.assertEqual(manager.events[0]['issuers'],['PRIMARY','SECONDARY']);self.assertEqual(validated,['auth-service','auth-b']*2)
        self.assertEqual(manager.original,before);self.assertEqual(manager.live.purpose,purpose);self.assertNotIn('provider',repr(manager));self.assertTrue(all(c[5]['deadline']==1000 for c in calls))
    def test_primary_outage_never_claims_secondary_issuance_or_validation(self):
        manager,clock,state,calls,owners=self.fixture('PRIMARY_ONLY_OUTAGE');validated=[]
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',side_effect=lambda run,service,token,end:(validated.append(service)or owners['sender'])):
            manager.acquire('sender',scope='PRIMARY_ONLY_OUTAGE')
        self.assertEqual(validated,['auth-service']*2);self.assertEqual(manager.events[0]['issuers'],['PRIMARY']);self.assertEqual(manager.events[0]['validators'],['PRIMARY'])
    def test_wrong_owner_contact_issuer_retarget_and_expired_budget_fail_closed(self):
        for mode in ('owner','phone','issuers','budget'):
            manager,clock,state,calls,owners=self.fixture()
            if mode=='owner':state['wrong_owner']=True
            if mode=='phone':state['phone_changed']=True
            if mode=='issuers':state['scope']='PRIMARY_ONLY_OUTAGE'
            if mode=='budget':clock[0]=1000
            with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',return_value=owners['sender']):
                with self.assertRaises(Exception):manager.acquire('sender')
            if mode in ('phone','budget'):self.assertEqual(calls,[])
        manager,clock,state,calls,owners=self.fixture()
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',return_value=owners['sender']):
            manager.acquire('sender');state['subject_changed']=True
            with self.assertRaises(Exception):manager.acquire('sender')
    def test_time_only_renewal_and_frozen_expiry_do_not_reauthenticate(self):
        manager,clock,state,calls,owners=self.fixture()
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',return_value=owners['sender']):
            lease=manager.acquire('sender');count=state['provider'];self.assertIs(manager.lease('sender'),lease);self.assertEqual(state['provider'],count)
            clock[0]=lease['expires_at']
            with self.assertRaises(Exception):manager.token(lease,0)
            self.assertEqual(state['provider'],count)
            renewed=manager.lease('sender');self.assertIsNot(renewed,lease);self.assertEqual(state['provider'],count+2)
    def test_original_wallet_contact_configuration_and_profile_cannot_be_retargeted(self):
        for mutation in ('wallet','config','purpose'):
            manager,clock,state,calls,owners=self.fixture()
            if mutation=='wallet':manager.run.credentials['sender']['wallet_id']='cccccccc-cccc-cccc-cccc-cccccccccccc'
            if mutation=='config':manager.live.configs['sender']['email']='changed@example.test'
            if mutation=='purpose':manager.live.purpose['original']['immutable']='changed'
            with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)):
                with self.assertRaises(Exception):manager.acquire('sender')
            self.assertEqual(calls,[])
        manager,clock,state,calls,owners=self.fixture();profile=dict(id='cccccccc-cccc-cccc-cccc-cccccccccccc',identity_id=owners['sender'])
        manager.observe('sender','/v1/users/me',profile)
        with self.assertRaises(Exception):manager.observe('sender','/v1/users/me',dict(profile,id='dddddddd-dddd-dddd-dddd-dddddddddddd'))
        with self.assertRaises(Exception):manager.observe('sender','/v1/users/me',dict(profile,identity_id=owners['recipient']))
        wallet=dict(id=manager.original['sender']['wallet_id'],owner_id=owners['sender'],currency='AED');manager.observe('sender','/v1/wallets',{'wallets':[wallet]})
        with self.assertRaises(Exception):manager.observe('sender','/v1/wallets',{'wallets':[dict(wallet,owner_id=owners['recipient'])]})
        with self.assertRaises(Exception):manager.observe('sender','/v1/wallets/'+wallet['id']+'/balance',{'wallet_id':manager.original['recipient']['wallet_id'],'currency':'AED'})

    def test_shared_pacer_accounts_renewal_and_reads_with_zero_initial_credits_and_zero_latency(self):
        manager,clock,state,calls,owners=self.fixture(lifetime=60);events=[];original_before=manager.before_request;original_http=manager.run.http
        def paced(end,cost=1):original_before(end,cost);events.append((clock[0],cost))
        def zero_latency(*args,**kwargs):
            before=clock[0];result=original_http(*args,**kwargs);clock[0]=before;return result
        manager.before_request=paced;manager.run.http=zero_latency
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',return_value=owners['sender']):
            for batch in range(10):
                lease=manager.acquire('sender',minimum=32)
                for read in range(24):manager.before_request(min(1000,lease['expires_at']));manager.token(lease,read%2)
        self.assertEqual(len([event for event in events if event[1]==3]),20)
        self.assertEqual(len([event for event in events if event[1]==1]),340)  # 100 renewal/check admissions +240 business reads.
        credits=0.;last=0.
        for at,cost in events:
            credits=min(20.,credits+(at-last)*1.9)  # Source2/s less nominal0.1/s background; no assumed initial burst.
            self.assertGreaterEqual(credits,cost);credits-=cost;last=at
        self.assertEqual(clock[0],400.)
    def test_shared_pacer_expiry_prevents_next_admission_without_sleeping_past_deadline(self):
        manager,clock,state,calls,owners=self.fixture()
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)):
            with self.assertRaises(Exception):manager.before_request(.5)
        self.assertEqual(clock[0],0);self.assertEqual(calls,[])

    def test_actual_original_provider_token_path_captures_binding_before_any_renewal_without_extra_requests(self):
        from unittest.mock import Mock
        live=object.__new__(W.ReplicaLive);live.initial_provider_bindings={}
        facts=dict(active=True,iss='https://fixture.local:8443/sso/realms/armoney',sub='11111111-1111-1111-1111-111111111111',email='sender@example.test',phone_number='+971580000000')
        wire=SimpleNamespace(data=dict(origin='https://fixture.local:8443',email='sender@example.test',username='+971580000000'))
        live.wire=Mock(return_value=wire);live.custody=Mock();live.core=SimpleNamespace(fresh_code=Mock(return_value=({},'nonce')),token_response=Mock(return_value={'access_token':'PROVIDER'}),introspect=Mock(return_value=facts),proof=Mock())
        self.assertEqual(live.provider_token('sender',100),'PROVIDER');self.assertEqual(live.initial_provider_bindings['sender'],(facts['iss'],facts['sub'],facts['email'],facts['phone_number']))
        self.assertEqual(live.core.fresh_code.call_count,1);self.assertEqual(live.core.token_response.call_count,1);self.assertEqual(live.core.introspect.call_count,1)
        live.core.introspect.return_value=dict(facts,sub='22222222-2222-2222-2222-222222222222')
        with self.assertRaises(Exception):live.provider_token('sender',100)
    def test_missing_original_provider_or_profile_capture_never_learns_first_renewal(self):
        for field in ('initial_provider_bindings','initial_profile_ids'):
            manager,clock,state,calls,owners=self.fixture()
            if field=='initial_provider_bindings':manager.live.initial_provider_bindings={}
            else:manager.run.initial_profile_ids={}
            with self.assertRaises(Exception):W.OwnerLeases(manager.live,manager.original,1000)
            self.assertEqual(calls,[])

    def test_acquisition_in_worker_fails_before_any_authority_or_money_call(self):
        import concurrent.futures
        manager,clock,state,calls,owners=self.fixture()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1)as pool:
            with self.assertRaises(Exception):pool.submit(manager.acquire,'sender').result(timeout=2)
        self.assertEqual(calls,[]);self.assertEqual(state['provider'],0)
    def test_case_deadline_caps_acquisition_and_insufficient_lifetime_is_not_retried(self):
        manager,clock,state,calls,owners=self.fixture(lifetime=10)
        with patch.object(W.time,'monotonic',side_effect=lambda:clock[0]),patch.object(W.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(W,'auth_identity',return_value=owners['sender']):
            with self.assertRaises(Exception):manager.acquire('sender',deadline=100,minimum=22)
        self.assertEqual(state['provider'],2);self.assertTrue(all(c[5]['deadline']==100 for c in calls))
        self.assertEqual(len(manager.issued),2)

    def test_bounded_teardown_uses_raw_tokens_and_records_partial_scope_without_renewal(self):
        manager,clock,state,calls,owners=self.fixture();manager.issued=[('a'*43,200),('b'*43,1),('c'*43,200)];manager.before_request=lambda *a,**k:None
        with patch.object(W.time,'monotonic',return_value=50):
            manager.run.http=lambda *a,**k:(204,None)if a[3]=='a'*43 else(503,None)
            summary=manager.close()
        self.assertEqual(summary['counts'],dict(logout_acknowledged=1,advertised_expiry_elapsed_no_logout=1,logout_unavailable_or_unconfirmed=1,budget_exhausted_no_logout=0));self.assertEqual(state['provider'],0);self.assertNotIn('a'*43,json.dumps(summary))
        with patch.object(W.time,'monotonic',return_value=1000):summary=manager.close()
        self.assertEqual(summary['counts']['advertised_expiry_elapsed_no_logout'],3)

if __name__ == '__main__':
    unittest.main()
