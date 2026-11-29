"""Offline port decisions only. These tests cannot establish runtime acceptance."""
import importlib.util
from pathlib import Path
import time
import unittest
from unittest.mock import Mock,patch
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('historical_live_ports',HERE/'historical-runtime-cases.py')
H=importlib.util.module_from_spec(spec);spec.loader.exec_module(H)

class PortTests(unittest.TestCase):
    def ports(self):
        ports=H.HistoricalPorts.__new__(H.HistoricalPorts)
        ports.deadline=time.monotonic()+10;ports.wire=Mock();ports.wire.data={'origin':H.ORIGIN,'controller_key':'synthetic-control'}
        ports.wire.deadline=ports.deadline;ports.require_custody=Mock();ports.subject='fixed-subject'
        ports.recipient='a@fixture.test';ports.changed_recipient='b@fixture.test';ports.current=ports.recipient
        ports.sink=Mock();ports.admin=Mock();ports.admin.P.REALM='/sso/admin/realms/armoney';return ports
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
        ports=self.ports()
        ports.control('change_contact',ports.deadline);ports.control('unverify_contact',ports.deadline)
        for call in ports.admin.call.call_args_list:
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
