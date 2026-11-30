"""Offline port decisions only. These tests cannot establish runtime acceptance."""
import importlib.util
from pathlib import Path
import time
import unittest
from unittest.mock import Mock,patch
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('historical_live_ports',HERE/'historical-runtime-cases.py')
H=importlib.util.module_from_spec(spec);spec.loader.exec_module(H)

class PinnedFormPostTests(unittest.TestCase):
    def template(self,extra='<NOSCRIPT><INPUT name="continue" TYPE="SUBMIT" VALUE="CONTINUE" /></NOSCRIPT>'):
        return '<HTML><BODY><FORM METHOD="POST" ACTION="'+H.UNSELECTED+'"><INPUT TYPE="HIDDEN" NAME="state" VALUE="fixed-state" /><INPUT TYPE="HIDDEN" NAME="code" VALUE="fixed-code" />'+extra+'</FORM></BODY></HTML>'
    def test_pinned_stock_continue_is_not_a_protocol_field(self):
        form=H.pinned_form_post(self.template())
        self.assertEqual(H.UNSELECTED,form.action)
        self.assertEqual({'state':'fixed-state','code':'fixed-code'},form.fields)
    def test_only_exact_single_context_bound_continue_is_ignored(self):
        for extra in ('<INPUT name="continue" TYPE="HIDDEN" VALUE="CONTINUE" />',
            '<NOSCRIPT><INPUT name="other" TYPE="SUBMIT" VALUE="CONTINUE" /></NOSCRIPT>',
            '<NOSCRIPT><INPUT name="continue" TYPE="SUBMIT" VALUE="other" /></NOSCRIPT>',
            '<INPUT name="continue" TYPE="SUBMIT" VALUE="CONTINUE" />',
            '<NOSCRIPT><INPUT name="continue" TYPE="button" VALUE="CONTINUE" /></NOSCRIPT>',
            '<NOSCRIPT><INPUT name="continue" TYPE="SUBMIT" VALUE="CONTINUE" /><INPUT name="continue" TYPE="SUBMIT" VALUE="CONTINUE" /></NOSCRIPT>',
            '<INPUT TYPE="HIDDEN" NAME="private-canary" VALUE="PRIVATE_CANARY" />',
            '<INPUT TYPE="HIDDEN" NAME="state" VALUE="duplicate" />'):
            with self.subTest(extra=extra),self.assertRaises(Exception):H.pinned_form_post(self.template(extra))
        for html in (self.template()+'<INPUT name="continue" TYPE="SUBMIT" VALUE="CONTINUE" />',self.template()+self.template(),self.template().replace('</FORM>','')):
            with self.assertRaises(Exception):H.pinned_form_post(html)

class PortTests(unittest.TestCase):
    def test_drain_accepts_no_terminal_outcome_as_proof_and_frozen_check_still_rejects_sent_or_exhaustion(self):
        import json
        before=dict(candidate_count=4,intent_count=4,pending_count=0,sent_count=2,excluded_count=2,session_count=4)
        for sent in (2,3):
            ports=self.ports();ports.refusal_origin=0;ports.sink.refusal_count.return_value=1
            H.cache_historical_counts(before);H.historical_count_context.update(baseline=H.historical_count_context['last'],mutation=None)
            ports.admin.call.return_value={'id':ports.subject,'email':ports.current,'emailVerified':False}
            terminal=dict(before,intent_count=5,sent_count=sent)
            ports.wire.request.return_value=(200,{},json.dumps(terminal).encode())
            ports.control('unverify_contact',ports.deadline)
            frame=self.contact_call(before,terminal,lambda:5)
            self.assertTrue(frame.startswith(b'FAIL 87 2 '));self.assertFalse(frame.startswith(b'COMPLETE'))
    def test_phase_expiry_while_pending_drains_leaves_smtp_blocked(self):
        import json
        ports=self.ports();clock=[100.0];ports.deadline=100.1;ports.refusal_origin=0;ports.sink.refusal_count.return_value=1
        ports.require_custody=lambda end:H.require(clock[0]<end)
        ports.admin.call.return_value={'id':ports.subject,'email':ports.current,'emailVerified':False}
        def pending(*args,**kwargs):clock[0]+=.06;return 200,{},json.dumps(self.counts(1)).encode()
        ports.wire.request.side_effect=pending
        with patch.object(H.time,'monotonic',side_effect=lambda:clock[0]),self.assertRaises(H.HistoricalRejected):ports.control('unverify_contact',ports.deadline)
        ports.sink.set_blocked.assert_not_called()

    def counts(self,pending):return dict(candidate_count=5,intent_count=5,pending_count=pending,sent_count=2,excluded_count=1,session_count=5)
    def test_unverify_awaits_new_refusal_then_readback_and_pending_plus_leased_drain_without_unblocking(self):
        ports=self.ports();events=[];clock=[100.0];ports.deadline=110;ports.wire.deadline=110
        ports.sink.set_blocked.return_value=3;ports.sink.refusal_count.side_effect=[3,4]
        ports.control('smtp_block',ports.deadline)
        def admin(method,*args):
            events.append(method)
            self.assertEqual(ports.sink.refusal_count.call_count,2)
            return {'id':ports.subject,'email':ports.current,'emailVerified':False} if method=='GET' else None
        ports.admin.call.side_effect=admin
        import json
        replies=iter([self.counts(2),self.counts(1),self.counts(0)])
        def request(*args,**kwargs):
            value=next(replies);events.append('pending-'+str(value['pending_count']))
            self.assertEqual(ports.sink.set_blocked.call_args_list,[__import__('unittest.mock',fromlist=['call']).call(True)])
            return 200,{},json.dumps(value).encode()
        ports.wire.request.side_effect=request
        with patch.object(H.time,'monotonic',side_effect=lambda:clock[0]),patch.object(H.time,'sleep',side_effect=lambda seconds:clock.__setitem__(0,clock[0]+seconds)):
            ports.control('unverify_contact',ports.deadline)
        self.assertEqual(events,['PUT','GET','pending-2','pending-1','pending-0'])
        self.assertEqual(ports.control_pacer.before_post.call_count,3)
        ports.control('smtp_restore',ports.deadline);ports.sink.set_blocked.assert_called_with(False)
    def test_missing_new_refusal_or_phase_expiry_performs_no_mutation_and_keeps_block(self):
        ports=self.ports();clock=[100.0];ports.deadline=100.1;ports.sink.set_blocked.return_value=3;ports.sink.refusal_count.return_value=3
        ports.require_custody=lambda end:H.require(clock[0]<end)
        ports.control('smtp_block',ports.deadline)
        with patch.object(H.time,'monotonic',side_effect=lambda:clock[0]),patch.object(H.time,'sleep',side_effect=lambda seconds:clock.__setitem__(0,clock[0]+seconds)),self.assertRaises(H.HistoricalRejected):
            ports.control('unverify_contact',ports.deadline)
        ports.admin.call.assert_not_called();ports.wire.request.assert_not_called();ports.sink.set_blocked.assert_called_once_with(True)
    def test_unverify_rejects_boolean_pending_or_wrong_readback_without_unblocking(self):
        import json
        for bad in ('pending_bool','readback'):
            ports=self.ports();ports.refusal_origin=0;ports.sink.refusal_count.return_value=1
            ports.admin.call.return_value={'id':ports.subject,'email':ports.current,'emailVerified':bad=='readback'}
            ports.wire.request.return_value=(200,{},json.dumps(self.counts(False)).encode())
            with self.assertRaises(H.HistoricalRejected):ports.control('unverify_contact',ports.deadline)
            self.assertFalse(any(call.args==(False,) for call in ports.sink.set_blocked.call_args_list))
    def test_change_contact_keeps_exact_existing_call_sequence_without_new_wait_or_reads(self):
        ports=self.ports();ports.control('change_contact',ports.deadline)
        ports.admin.call.assert_called_once_with('PUT',ports.admin.P.REALM+'/users/'+ports.subject,204,{'email':ports.changed_recipient,'emailVerified':False},False)
        ports.sink.refusal_count.assert_not_called();ports.wire.request.assert_not_called()

    def contact_call(self,before,closed,smtp):
        import ast,copy
        path=HERE/'historical-login-notice-witness.py';tree=ast.parse(path.read_text())
        statement=next(node for node in ast.walk(tree) if isinstance(node,ast.Expr) and node.lineno==281)
        function=ast.FunctionDef(name='execute',args=ast.arguments(posonlyargs=[],args=[],kwonlyargs=[],kw_defaults=[],defaults=[]),body=[copy.deepcopy(statement)],decorator_list=[])
        witness=H.load('frozen_contact_require','historical-login-notice-witness.py')
        scope={'require':witness.require,'before':before,'closed':closed,'smtp':smtp,'accepted':5}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[])),str(path),'exec'),scope)
        H.checkpoint(57)
        try:scope['execute']()
        except RuntimeError as error:return H.failure_frame(error)
        self.fail('Expected actual unchanged frozen assertion failure')
    def test_actual_short_circuit_masks_never_turn_old_smtp_cache_into_current_truth(self):
        before=dict(candidate_count=4,intent_count=4,pending_count=0,sent_count=2,excluded_count=2,session_count=4)
        for mask in range(8):
            closed=dict(before,intent_count=5 if mask&1 else 6,excluded_count=3 if mask&2 else 2,sent_count=2 if mask&4 else 1)
            H.cache_historical_counts(before)
            H.historical_count_context.update(baseline=H.historical_count_context['last'],accepted=999,baseline_accepted=5,mutation='CHANGE')
            H.cache_historical_counts(closed);called=[]
            frame=self.contact_call(before,closed,lambda:(called.append(True) or 6))
            self.assertEqual(frame,('FAIL 86 2 %d 0\n'%(300+mask)).encode())
            self.assertEqual(bool(called),mask==7)
    def test_argument_callback_error_cannot_masquerade_as_false_smtp_comparison(self):
        before=dict(candidate_count=4,intent_count=4,pending_count=0,sent_count=2,excluded_count=2,session_count=4)
        closed=dict(before,intent_count=5,excluded_count=3)
        H.cache_historical_counts(before);H.historical_count_context.update(baseline=H.historical_count_context['last'],mutation='UNVERIFY');H.cache_historical_counts(closed)
        def unavailable():raise RuntimeError('PRIVATE_CANARY')
        frame=self.contact_call(before,closed,unavailable)
        self.assertEqual(frame,b'FAIL 57 2 0 0\n')
        self.assertNotIn(b'PRIVATE',frame)
        witness=H.load('callback_frozen_require','historical-login-notice-witness.py')
        def nested_reject():witness.require(False)
        self.assertEqual(self.contact_call(before,closed,nested_reject),b'FAIL 57 2 0 0\n')
    def test_baseline_latches_last_validated_counts_and_control_kind_without_new_snapshot(self):
        H.historical_count_context.update(last=None,baseline=None,accepted=None,baseline_accepted=None,mutation=None)
        first=dict(candidate_count=4,intent_count=4,pending_count=0,sent_count=2,excluded_count=2,session_count=4)
        latest=dict(first,intent_count=5,pending_count=1)
        H.cache_historical_counts(first);H.cache_historical_counts(latest)
        ports=self.ports();ports.sink.snapshot.return_value={'accepted':5,'failed':False}
        ports.smtp_snapshot(ports.deadline);ports.control('smtp_block',ports.deadline)
        self.assertEqual(H.historical_count_context['baseline'],tuple(latest[key] for key in H.HISTORICAL_CONTACT_COUNTS))
        self.assertEqual(H.historical_count_context['baseline_accepted'],5)
        ports.control('change_contact',ports.deadline);self.assertEqual(H.historical_count_context['mutation'],'CHANGE')
        ports.refusal_origin=0;ports.sink.refusal_count.return_value=1
        ports.admin.call.return_value={'id':ports.subject,'email':ports.current,'emailVerified':False}
        ports.wire.request.return_value=(200,{},__import__('json').dumps(first).encode())
        ports.control('unverify_contact',ports.deadline);self.assertEqual(H.historical_count_context['mutation'],'UNVERIFY')
        ports.control('smtp_restore',ports.deadline);self.assertEqual(H.historical_count_context['mutation'],'UNVERIFY')
        ports.control('smtp_block',ports.deadline);self.assertIsNone(H.historical_count_context['mutation'])
        ports.sink.snapshot.assert_called_once()
        for value in ({},dict(first,intent_count=True),dict(first,sent_count=4097),dict(first,pending_count=8),dict(first,private='PRIVATE_CANARY')):
            H.cache_historical_counts(value);self.assertIsNone(H.historical_count_context['last'])

    def test_frozen_witness_hash_and_all_49_callsite_ids_match_exact_source(self):
        import ast,hashlib
        source=(HERE/'historical-login-notice-witness.py').read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(),H.HISTORICAL_WITNESS_SOURCE_SHA256)
        checks=[]
        def visit(node,owner=''):
            if isinstance(node,ast.FunctionDef):owner=node.name
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='require':checks.append((owner,node.lineno))
            for child in ast.iter_child_nodes(node):visit(child,owner)
        visit(ast.parse(source))
        self.assertEqual(len(checks),49);self.assertEqual(H.HISTORICAL_WITNESS_CHECKS,{value:200+index for index,value in enumerate(checks)})
    def test_real_frozen_witness_rejection_maps_innermost_known_check_without_private_values(self):
        witness=H.load('actual_frozen_failure','historical-login-notice-witness.py');H.checkpoint(57)
        try:witness.evidence({'PRIVATE_CANARY':'private'})
        except RuntimeError as error:frame=H.failure_frame(error)
        self.assertEqual(frame,b'FAIL 57 2 200 0\n');self.assertLessEqual(len(frame),64);self.assertNotIn(b'PRIVATE',frame)
    def test_foreign_same_basename_or_unknown_line_does_not_gain_check_authority(self):
        import tempfile
        for known in (False,True):
            with tempfile.TemporaryDirectory() as directory:
                path=HERE/'historical-login-notice-witness.py' if known else Path(directory)/'historical-login-notice-witness.py'
                scope={};exec(compile('def evidence():\n raise RuntimeError("PRIVATE_CANARY")',str(path),'exec'),scope)
                H.checkpoint(57)
                try:scope['evidence']()
                except RuntimeError as error:frame=H.failure_frame(error)
                self.assertEqual(frame,b'FAIL 57 2 0 0\n')

    def test_mixed_controller_posts_share_one_original_phase_pacer_before_four_second_cap(self):
        clock=[100.0];pauses=[];calls=[];phase=1300.0;wire=Mock()
        wire.data={'origin':H.ORIGIN,'controller_key':'synthetic-control'};wire.deadline=360.0
        def pause(seconds):pauses.append(seconds);clock[0]+=seconds
        real_pacer=H.C.ControlPacer
        def make(deadline):
            self.assertEqual(deadline,phase)
            return real_pacer(deadline,clock=lambda:clock[0],pause=pause)
        def request(url,**kwargs):
            calls.append((clock[0],wire.deadline,url.rsplit('/',1)[-1]))
            return 200,{},b'{}'
        wire.request.side_effect=request
        with patch.object(H.C,'ControlPacer',side_effect=make) as factory,patch.object(H.time,'monotonic',side_effect=lambda:clock[0]),patch.object(H.os,'environ',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}):
            ports=H.HistoricalPorts(wire,{'recipient':'a@fixture.test','changed_recipient':'b@fixture.test'},Mock(),{},Mock(),'synthetic',phase)
            for operation in ('bind','observe-token','outcomes','outcomes'):ports.controller(operation,{},phase)
            factory.assert_called_once_with(phase)
        self.assertEqual([item[2] for item in calls],['bind','observe-token','outcomes','outcomes'])
        for previous,current in zip(calls,calls[1:]):self.assertGreaterEqual(current[0]-previous[0],.55-1e-10)
        for now,cap,_ in calls:self.assertEqual(cap,now+4)
        self.assertEqual(wire.deadline,360.0);self.assertEqual(len(pauses),3)
    def test_phase_expiry_prevents_controller_http_and_429_is_not_retried(self):
        ports=self.ports();clock=[100.0]
        ports.deadline=100.5;ports.wire.deadline=100.5
        ports.control_pacer=H.C.ControlPacer(100.5,clock=lambda:clock[0],pause=lambda seconds:clock.__setitem__(0,clock[0]+seconds))
        ports.wire.request.return_value=(200,{},b'{}')
        with patch.object(H.time,'monotonic',side_effect=lambda:clock[0]):
            ports.controller('bind',{},100.5)
            with self.assertRaises(H.C.Rejected):ports.controller('outcomes',{},100.5)
        self.assertEqual(ports.wire.request.call_count,1)
        ports=self.ports();ports.wire.request.return_value=(429,{},b'PRIVATE_CANARY')
        with self.assertRaises(H.HistoricalRejected):ports.controller('outcomes',{},ports.deadline)
        ports.wire.request.assert_called_once();ports.control_pacer.before_post.assert_called_once()

    def test_current_public_call_replaces_stale_controller_stage_without_retaining_url(self):
        response=(502,{},b'PRIVATE_CANARY');wire=Mock();wire.request.return_value=response
        observed=H.observe_wire(wire)
        for suffix,stage in (('/v1/auth/sso',81),('/v1/auth/me',82),('/v1/auth/logout',83),
                ('/sso/realms/armoney/protocol/openid-connect/token',84),('/sso/realms/armoney/protocol/openid-connect/token/introspect',85)):
            H.checkpoint(57);answer=observed.request(H.ORIGIN+suffix,document={})
            self.assertIs(answer,response)
            self.assertEqual(H.failure_frame(RuntimeError('PRIVATE_CANARY')),('FAIL %d 2 0 502\n'%stage).encode())
        for url in ('https://private.invalid/v1/auth/sso',H.ORIGIN+'/v1/auth/sso?PRIVATE_CANARY'):
            H.checkpoint(57);observed.request(url)
            self.assertEqual(H.failure_frame(RuntimeError('PRIVATE_CANARY')),b'FAIL 57 2 0 502\n')

    def test_main_failure_is_a_bounded_integer_frame_not_private_json(self):
        import io
        from types import SimpleNamespace
        output=io.BytesIO();now=time.monotonic();H.checkpoint(58)
        with patch.object(H.os,'environ',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}), \
             patch.object(H,'execute',side_effect=RuntimeError('PRIVATE_CANARY')), \
             patch('sys.argv',['historical-runtime-cases.py','--started',str(now-1),'--deadline',str(now+2)]), \
             patch.object(H.sys,'stdout',SimpleNamespace(buffer=output)):
            self.assertEqual(H.main(),1)
        self.assertEqual(output.getvalue(),b'FAIL 58 2 0 0\n');self.assertLessEqual(len(output.getvalue()),64)
    def test_wire_observer_preserves_response_and_only_closed_status(self):
        response=(503,{'private':'header'},b'PRIVATE_CANARY')
        wire=Mock();wire.request.return_value=response;H.checkpoint(55)
        self.assertIs(H.observe_wire(wire).request('private-url'),response)
        self.assertEqual(H.failure_frame(H.HistoricalRejected()),b'FAIL 55 2 14 503\n')
        self.assertNotIn('PRIVATE',repr(H.failure_frame(RuntimeError('PRIVATE_CANARY'))))
    def test_core_labels_are_exact_known_only_and_unknown_stays_unclassified(self):
        H.checkpoint(59)
        self.assertEqual(H.failure_frame(H.C.Rejected('id_nonce')),b'FAIL 59 1 50 0\n')
        self.assertEqual(H.failure_frame(H.C.Rejected('PRIVATE_CANARY')),b'FAIL 59 1 0 0\n')

    def ports(self):
        ports=H.HistoricalPorts.__new__(H.HistoricalPorts)
        ports.deadline=time.monotonic()+10;ports.wire=Mock();ports.wire.data={'origin':H.ORIGIN,'controller_key':'synthetic-control'}
        ports.wire.deadline=ports.deadline;ports.require_custody=Mock();ports.subject='fixed-subject'
        ports.recipient='a@fixture.test';ports.changed_recipient='b@fixture.test';ports.current=ports.recipient
        ports.control_pacer=Mock();ports.sink=Mock();ports.admin=Mock();ports.admin.P.REALM='/sso/admin/realms/armoney';return ports
    def test_original_phase_cannot_reset_or_overshoot(self):
        now=time.monotonic();H.phase_bound(now-20,now+100)
        for started,end in ((now+1,now+2),(now-1201,now+1),(now-10,now-1)):
            with self.assertRaises(RuntimeError):H.phase_bound(started,end)
    def test_only_private_admin_service_authentication_is_renewed_before_mutation(self):
        admin=H.Admin.__new__(H.Admin);admin.deadline=time.monotonic()+10
        admin.config={'admin_username':'synthetic-admin','admin_password':'synthetic-password'}
        admin.P=Mock();admin.P.BASE='/sso';admin.admin=Mock()
        admin.admin.call.side_effect=[{'access_token':'synthetic-service-token','expires_in':60},
            {'access_token':'synthetic-fresh-service-token','expires_in':60},{}]
        admin.authenticate();admin.service_auth_deadline=0
        self.assertEqual(admin.call('PUT','/sso/admin/realms/armoney',204,{},False),{})
        calls=admin.admin.call.call_args_list
        self.assertEqual([call.args[0] for call in calls],['POST','POST','PUT'])
        self.assertEqual(calls[-1].kwargs['token'],'synthetic-fresh-service-token')
        self.assertNotIn('provider_token',repr(calls))
    def test_controller_has_fixed_authenticated_four_second_closed_route(self):
        ports=self.ports();ports.wire.request.return_value=(200,{},b'{"candidate":true}')
        result=ports.controller('observe-token',{'issuer':'synthetic'},ports.deadline)
        self.assertEqual(result,{'candidate':True})
        args,kwargs=ports.wire.request.call_args
        self.assertEqual(args,(H.ORIGIN+'/fixture/historical-login-notice/v1/observe-token',))
        self.assertEqual(kwargs['headers'],{'X-ArMoney-Production-Acceptance-Key':'synthetic-control'})
        self.assertEqual(ports.wire.deadline,ports.deadline)
        for operation,payload in (('other',{}),('outcomes',{'value':'x'*2048})):
            with self.assertRaises(RuntimeError):ports.controller(operation,payload,ports.deadline)
    def test_observe_uses_introspection_binding_and_never_accepts_other_subject(self):
        ports=self.ports();ports.controller=Mock(return_value={'candidate':True})
        claims={'iss':H.ORIGIN+'/sso/realms/armoney','client_id':'armoney-android','sub':ports.subject,'sid':'session','jti':'original'}
        self.assertEqual(ports.observe_token(claims,ports.deadline),{'candidate':True})
        self.assertEqual(set(ports.controller.call_args.args[1]),{'issuer','client_id','subject','sid','jti'})
        for change in ({'sub':'wrong'},{'azp':'other'},{'jti':''}):
            with self.assertRaises(RuntimeError):ports.observe_token(dict(claims,**change),ports.deadline)
    def test_refusal_barrier_requires_actual_increment(self):
        ports=self.ports();ports.sink.set_blocked.return_value=4
        ports.control('smtp_block',ports.deadline)
        ports.sink.refusal_count.side_effect=[4,5]
        with patch.object(H.time,'sleep') as pause:ports.control('await_smtp_refusal',ports.deadline)
        pause.assert_called_once();self.assertEqual(ports.sink.refusal_count.call_count,2)
    def test_contact_writes_never_install_verified_true(self):
        ports=self.ports();ports.refusal_origin=0;ports.sink.refusal_count.return_value=1
        ports.admin.call.side_effect=lambda method,*args: {'id':ports.subject,'email':ports.current,'emailVerified':False} if method=='GET' else None
        ports.wire.request.return_value=(200,{},__import__('json').dumps(self.counts(0)).encode())
        ports.control('change_contact',ports.deadline);ports.control('unverify_contact',ports.deadline)
        writes=[call for call in ports.admin.call.call_args_list if call.args[0]=='PUT']
        self.assertEqual(len(writes),2)
        for call in writes:
            self.assertEqual(call.args[3],{'email':'b@fixture.test','emailVerified':False})
        with self.assertRaises(RuntimeError):ports.control('set_verified_true',ports.deadline)
    def test_frozen_witness_includes_refusal_barrier_and_full_ten_vector(self):
        witness=H.load('frozen_historical_contract','historical-login-notice-witness.py')
        self.assertEqual(len(witness.REQUIRED+witness.OPTIONAL),10)
        source=(HERE/'historical-runtime-cases.py').read_text()
        self.assertIn("result['status']=='scoped_passed'",source)
        self.assertIn("all(value=='PASS_SCOPED'",source)
        self.assertIn("HISTORICAL_CASES_PASSED",source)

if __name__=='__main__':unittest.main()
