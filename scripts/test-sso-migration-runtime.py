"""Closed live-port contract guards; never runs authority, Docker or HTTP."""
import importlib.util
from pathlib import Path
import os
import time
import unittest
from unittest.mock import patch,Mock,MagicMock
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('migration_runtime',ROOT/'sso-service/provider/rpc-acceptance/runtime-cases.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
class PortsTests(unittest.TestCase):
 def test_packaged_victim_enrollment_precedes_fixed_ack_and_migration_replacement(self):
  import inspect
  source=inspect.getsource(R._execute_phased)
  self.assertLess(source.index("'ordinary_retention'"),source.index('registration.enroll('))
  self.assertLess(source.index('registration.enroll('),source.index("'VICTIM_ENROLLED'"))
  self.assertLess(source.index("'VICTIM_ENROLLED'"),source.index("'BASELINE_COMPLETE'"))
  self.assertIn("victim_wire.deadline=victim_deadline",source)
  self.assertIn("time.monotonic()<victim_deadline<=deadline",source)
  self.assertNotIn('time.monotonic()+600',source)

 def test_contact_masks_keep_smtp_unobserved_unless_first_three_comparisons_true(self):
  spec=importlib.util.spec_from_file_location('parent_contact_mask',ROOT/'sso-service/provider/rpc-acceptance/run-acceptance.py');parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
  for mask in range(8):
   frame=('FAIL 86 2 %d 200\n'%(300+mask)).encode();self.assertLessEqual(len(frame),64)
   value=parent.parse_duplex_failure(frame)
   self.assertEqual(value['child_checkpoint'],'HISTORICAL_CONTACT_CHANGE')
   self.assertTrue(value['child_assertion'].endswith('SMTP_FALSE' if mask==7 else 'SMTP_UNOBSERVED'))
  self.assertIsNone(parent.parse_duplex_failure(b'FAIL 86 2 308 200\n'))

 def test_real_historical_witness_check_frame_is_accepted_only_by_explicit_parent_map(self):
  spec=importlib.util.spec_from_file_location('historical_check_contract',ROOT/'sso-service/provider/rpc-acceptance/historical-runtime-cases.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
  witness=h.load('real_historical_frozen','historical-login-notice-witness.py');h.checkpoint(57)
  try:witness.evidence({'PRIVATE_CANARY':'private'})
  except RuntimeError as error:frame=h.failure_frame(error)
  spec=importlib.util.spec_from_file_location('parent_historical_check',ROOT/'sso-service/provider/rpc-acceptance/run-acceptance.py');parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
  value=parent.parse_duplex_failure(frame)
  self.assertEqual(value['child_assertion'],'HISTORICAL_WITNESS_EVIDENCE_36');self.assertNotIn('PRIVATE',repr(value))
  for (name,line),code in h.HISTORICAL_WITNESS_CHECKS.items():self.assertEqual(R.CHILD_ASSERTIONS[code],'HISTORICAL_WITNESS_'+name.upper()+'_'+str(line))
  for raw in (b'FAIL 57 2 249 0\n',b'FAIL 57 2 999 0\n',b'FAIL 57 2 PRIVATE 0\n'):
   self.assertIsNone(parent.parse_duplex_failure(raw))

 def test_actual_peer_httperror_retains_only_closed_outage_step_and_grpc_code(self):
  import io,json,urllib.error
  value={'diagnostic':'PURPOSE_OUTAGE_V1','step':'ORDINARY_BEFORE','grpc_code':'UNAVAILABLE'}
  failure=urllib.error.HTTPError('http://private.invalid',503,'PRIVATE_CANARY',{},io.BytesIO(json.dumps(value).encode()))
  opener=Mock();opener.open.side_effect=failure;R.checkpoint(17)
  with patch.object(R.urllib.request,'build_opener',return_value=opener),self.assertRaises(R.C.Rejected) as caught:
   R.peer_document('private-control','migration-outage',None,time.monotonic()+2)
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 72 1 114 503\n')
  self.assertNotIn('PRIVATE',repr(R.failure_frame(caught.exception)))
 def test_outage_body_is_closed_and_every_status_maps_to_exact_finite_label(self):
  import json
  for code in R.PURPOSE_OUTAGE_CODES:
   value={'diagnostic':'PURPOSE_OUTAGE_V1','step':'DECISION','grpc_code':code}
   self.assertEqual(R.purpose_outage_failure(json.dumps(value).encode()),(74,'PURPOSE_OUTAGE_'+code))
  good={'diagnostic':'PURPOSE_OUTAGE_V1','step':'DECISION','grpc_code':'UNAVAILABLE'}
  for bad in (dict(good,step='PRIVATE_CANARY'),dict(good,grpc_code='PRIVATE_CANARY'),dict(good,cause='PRIVATE_CANARY'),dict(good,diagnostic='unknown')):
   self.assertIsNone(R.purpose_outage_failure(json.dumps(bad).encode()))
  for raw in (b'{}',b' '*1025,b'{"diagnostic":"PURPOSE_OUTAGE_V1","diagnostic":"duplicate"}'):
   self.assertIsNone(R.purpose_outage_failure(raw))
 def test_unknown_peer_503_is_still_rejected_with_actual_status(self):
  import io,urllib.error
  opener=Mock();opener.open.side_effect=urllib.error.HTTPError('http://private.invalid',503,'PRIVATE_CANARY',{},io.BytesIO(b'{}'))
  R.checkpoint(17)
  with patch.object(R.urllib.request,'build_opener',return_value=opener),self.assertRaises(R.C.Rejected) as caught:
   R.peer_document('private-control','migration-outage',None,time.monotonic()+2)
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 17 1 17 503\n')

 def test_historical_tables_are_exact_parent_whitelists(self):
  spec=importlib.util.spec_from_file_location('historical_diagnostic_contract',ROOT/'sso-service/provider/rpc-acceptance/historical-runtime-cases.py')
  module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
  for code,label in module.HISTORICAL_STAGES.items():self.assertEqual(R.CHILD_CHECKPOINTS[code],label)
  for label,code in module.HISTORICAL_CORE_LABELS.items():self.assertEqual(R.CHILD_ASSERTIONS[code],label)
  self.assertEqual(module.HISTORICAL_HTTP_STATUSES,R.CHILD_HTTP_STATUSES)

 def migration_diagnostic(self):
  return dict(diagnostic='MIGRATION_DELIVERY_V1',phase='SEND',reason='SEND_REJECTED',outbox_state='LEASED',
      claim_count=1,validated_count=1,send_count=1,capture_count=0,finish_count=0,accepted_fence_count=0)
 def test_delivery_failure_maps_only_validated_static_reason_and_keeps503_failure(self):
  import json
  ports=self.ports();ports.require_custody=Mock();ports.wire.control_pacer=Mock()
  ports.wire.data.update(controller_origin='https://fixture.local:8443',controller_key='private-control',username='synthetic')
  ports.wire.request=Mock(return_value=(503,{},json.dumps(self.migration_diagnostic()).encode()))
  with self.assertRaises(R.C.Rejected) as caught:ports.acquire_code('EMAIL','11111111-1111-4111-8111-111111111111',time.monotonic()+2)
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 30 1 80 503\n')
  value=self.migration_diagnostic();value.update(reason='NONE',phase='CLAIM_EMPTY')
  self.assertEqual(R.migration_delivery_failure(json.dumps(value).encode()),'MIGRATION_DELIVERY_PHASE_CLAIM_EMPTY')
 def test_delivery_failure_rejects_unknown_extra_duplicate_and_unbounded_values(self):
  import json
  good=self.migration_diagnostic()
  for value in (dict(good,extra='PRIVATE_CANARY'),dict(good,reason='PRIVATE_CANARY'),dict(good,phase='UNKNOWN'),
                dict(good,outbox_state='UNKNOWN'),dict(good,claim_count=True),dict(good,send_count=65),dict(good,finish_count=-1)):
   self.assertIsNone(R.migration_delivery_failure(json.dumps(value).encode()))
  for raw in (b'{}',b'PRIVATE_CANARY',b' '*2049,b'{"diagnostic":"MIGRATION_DELIVERY_V1","diagnostic":"duplicate"}'):
   self.assertIsNone(R.migration_delivery_failure(raw))

 def test_migration_control_rejection_reports_only_fixed_stage_status_and_reason(self):
  ports=self.ports();ports.require_custody=Mock();ports.wire.control_pacer=Mock()
  ports.wire.data.update(controller_origin='https://fixture.local:8443',controller_key='private-control')
  ports.wire.request=Mock(return_value=(503,{'PRIVATE':'canary'},b'{"private":"body"}'))
  with self.assertRaises(R.C.Rejected) as caught:ports.migration_control('migration_journal',{},time.monotonic()+2)
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 34 1 67 503\n')
  self.assertNotIn('private',repr(R.failure_frame(caught.exception)))
 def test_migration_delivery_schema_rejection_retains_channel_and_http200(self):
  ports=self.ports();ports.require_custody=Mock();ports.wire.control_pacer=Mock()
  ports.wire.data.update(controller_origin='https://fixture.local:8443',controller_key='private-control',username='synthetic')
  ports.wire.request=Mock(return_value=(200,{},b'{}'))
  for channel,stage in (('EMAIL',30),('PHONE',31)):
   with self.assertRaises(R.C.Rejected) as caught:ports.acquire_code(channel,'11111111-1111-4111-8111-111111111111',time.monotonic()+2)
   self.assertEqual(R.failure_frame(caught.exception),('FAIL %d 1 70 200\n'%stage).encode())

 def test_notice_observer_preserves_real_core_rejection_and_status(self):
  spec=importlib.util.spec_from_file_location('notice_core_observer',ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py')
  notice=importlib.util.module_from_spec(spec);spec.loader.exec_module(notice)
  wire=Mock();wire.data={'origin':'https://fixture.local:8443'}
  raw=b'{"PRIVATE_CANARY":"never logged"}'
  wire.request.return_value=(503,{},raw)
  observed=notice.ObservedWire(wire,lambda status:R.notice_diagnostic(None,status))
  R.notice_diagnostic(24,None)
  with self.assertRaises(R.C.Rejected) as caught:R.C.token_response(observed,{'private':'canary'})
  self.assertEqual(caught.exception.args,('http_status',))
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 24 1 42 503\n')
  self.assertIs(wire.request.return_value[2],raw)
  self.assertNotIn('PRIVATE',repr(R.failure_frame(caught.exception)))
 def test_notice_core_schema_and_nonce_predicates_remain_fail_closed(self):
  R.notice_diagnostic(20,200)
  wire=Mock();wire.data={'origin':'https://fixture.local:8443'};wire.request.return_value=(200,{},b'{}')
  with self.assertRaises(R.C.Rejected) as caught:R.C.token_response(wire,{})
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 20 1 43 200\n')
  with self.assertRaises(R.C.Rejected):R.C.check_nonce({'id_token':'not-a-jwt'},'nonce','issuer')
  self.assertEqual(R.failure_frame(R.C.Rejected('PRIVATE_CANARY')),b'FAIL 20 1 0 200\n')

 def test_real_notice_replay_failure_reports_actual_http_status_only(self):
  spec=importlib.util.spec_from_file_location('notice_status_contract',ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py')
  notice=importlib.util.module_from_spec(spec);spec.loader.exec_module(notice);R.checkpoint(10)
  self.assertEqual(set(notice.NOTICE_HTTP_STATUSES),R.CHILD_HTTP_STATUSES)
  for status in (200,400,429,503):
   with patch.object(R,'notice_rejection_type',notice.NoticeRejected):
    with self.assertRaises(notice.NoticeRejected) as caught:notice.require_http(status,401,12)
    self.assertEqual(R.failure_frame(caught.exception),('FAIL 10 9 32 %d\n'%status).encode())
 def test_real_notice_witness_rejection_uses_closed_typed_code(self):
  spec=importlib.util.spec_from_file_location('real_notice_witness',ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py')
  notice=importlib.util.module_from_spec(spec);spec.loader.exec_module(notice)
  R.checkpoint(10)
  with patch.object(R,'notice_rejection_type',notice.NoticeRejected):
   with self.assertRaises(notice.NoticeRejected) as caught:notice.evidence({'PRIVATE_SENTINEL':'private contact'})
   self.assertEqual(R.failure_frame(caught.exception),b'FAIL 10 9 22 0\n')
  for code,label in notice.NOTICE_ASSERTIONS.items():self.assertEqual(R.NOTICE_ASSERTION_CODES[20+code],label)
 def test_sink_diagnostic_is_a_second_closed_integer_frame(self):
  spec=importlib.util.spec_from_file_location('coded_notice_sink',ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py')
  notice=importlib.util.module_from_spec(spec);spec.loader.exec_module(notice);R.checkpoint(10)
  diagnostic={'phase':'AUTH_PLAIN','reason':'ASSERTION_REJECTED','verbs':['EHLO','STARTTLS','EHLO','AUTH']}
  with patch.object(R,'notice_rejection_type',notice.NoticeRejected):
   self.assertEqual(R.failure_frame(notice.NoticeRejected(6,diagnostic)),b'FAIL 10 9 26 0\nSMTP 6 1 1,3,1,4\n')
  for name in ('SMTP_PHASES','SMTP_REASONS','SMTP_VERBS'):self.assertEqual(getattr(R,name),getattr(notice,name))
 def test_closed_failure_frame_never_formats_private_exception_text(self):
  class PrivateFailure(Exception):
   def __str__(self):raise AssertionError('private exception must not be formatted')
  R.checkpoint(3)
  self.assertEqual(R.failure_frame(PrivateFailure('PRIVATE_SENTINEL')),b'FAIL 3 0 0 0\n')
  self.assertEqual(R.failure_frame(R.C.Rejected('PRIVATE_SENTINEL')),b'FAIL 3 1 0 0\n')
  self.assertEqual(R.failure_frame(R.C.Rejected('transport')),b'FAIL 3 1 4 0\n')
 def test_certificate_reason_is_classified_by_type_and_code_only(self):
  import ssl,urllib.error
  R.checkpoint(3)
  reason=ssl.SSLCertVerificationError(1,'PRIVATE_CERT_MESSAGE');reason.verify_code=92
  self.assertEqual(R.failure_frame(urllib.error.URLError(reason)),b'FAIL 3 7 0 0\n')
  reason.verify_code=62
  self.assertEqual(R.failure_frame(urllib.error.URLError(reason)),b'FAIL 3 8 0 0\n')
  self.assertEqual(R.failure_frame(urllib.error.URLError('PRIVATE_REASON')),b'FAIL 3 0 0 0\n')
 def test_http_status_is_captured_before_a_body_read_failure(self):
  ports=self.ports();ports.require_custody=Mock();ports.wire.data['gateway_origin']='https://fixture.local:8443'
  response=MagicMock();response.status=503;response.read.side_effect=OSError('PRIVATE_BODY_ERROR')
  ports.wire.opener.open.return_value=response
  with self.assertRaises(OSError) as caught:ports.public_request('POST','/v1/auth/register',{},None,time.monotonic()+2)
  self.assertEqual(R.failure_frame(caught.exception),b'FAIL 3 5 0 503\n')
 def test_public_registration_checkpoint_retains_only_closed_http_status(self):
  ports=self.ports();ports.require_custody=Mock()
  ports.wire.data['gateway_origin']='https://fixture.local:8443'
  response=MagicMock();response.status=503;response.read.return_value=b'{"error":"generic"}'
  ports.wire.opener.open.return_value=response
  observed=ports.public_request('POST','/v1/auth/register',{'email':'synthetic@fixture.test'},None,time.monotonic()+2)
  self.assertEqual(observed,(503,{'error':'generic'}))
  self.assertEqual(R.failure_frame(RuntimeError('PRIVATE_SENTINEL')),b'FAIL 3 2 0 503\n')
 def test_phased_main_emits_closed_failure_instead_of_silent_nonzero(self):
  import io
  from types import SimpleNamespace
  output=io.BytesIO()
  with patch.object(R.os,'environ',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}),\
       patch.object(R.C,'read_private',side_effect=R.C.Rejected('PRIVATE_SENTINEL')),\
       patch('sys.argv',['runtime-cases.py','--input','unused','--control-key','unused','--phased','--deadline',str(time.monotonic()+2)]),\
       patch('sys.stdout',SimpleNamespace(buffer=output)):
   result=R.main()
  self.assertEqual(result,1);self.assertEqual(output.getvalue(),b'FAIL 1 1 0 0\n')
 def test_parent_and_child_closed_code_tables_match_exactly(self):
  spec=importlib.util.spec_from_file_location('duplex_parent_tables',ROOT/'sso-service/provider/rpc-acceptance/run-acceptance.py')
  parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
  for name in ('CHILD_CHECKPOINTS','CHILD_CLASSES','CHILD_ASSERTIONS','CHILD_HTTP_STATUSES','SMTP_PHASES','SMTP_REASONS','SMTP_VERBS'):
   self.assertEqual(getattr(R,name),getattr(parent,name))
 def test_stock_verification_ports_never_write_verified_flag(self):
  from types import SimpleNamespace
  subject='10000000-0000-0000-0000-000000000001'
  target={'username':'+971501234568','email':'migration@fixture.test','password':'synthetic-password',
      'first_name':'Synthetic','last_name':'Owner'}
  calls=[];query_count=0
  def call(method,path,expected,body=None,**kwargs):
   nonlocal query_count
   calls.append((method,path,expected,body,kwargs))
   if path.endswith('/token'):return {'access_token':'private-synthetic-token'}
   if '?username=' in path:
    query_count+=1;return [] if query_count==1 else [{'id':subject}]
   if method=='GET' and path.endswith(subject):return dict(target,id=subject,enabled=True,emailVerified=False)
   return None
  admin=Mock();admin.call.side_effect=call
  provision=SimpleNamespace(BASE='/sso',REALM='/sso/admin/realms/armoney',
      configuration=lambda raw:{'admin_username':'synthetic','admin_password':'private'},
      Provisioner=lambda transport:admin,Transport=lambda:None,canonical_id=lambda value:value)
  fake_spec=Mock();fake_spec.loader.exec_module=Mock()
  mailbox=Mock();smtp={'smtp_username':'synthetic','smtp_password':'private-synthetic'}
  with patch.object(R.importlib.util,'spec_from_file_location',return_value=fake_spec),\
       patch.object(R.importlib.util,'module_from_spec',return_value=provision),\
       patch.object(R.C,'read_private',return_value=b'{}'),patch.object(R.C,'Wire',return_value=Mock()):
   ports=R.initialize_migration_provider(target,time.monotonic()+5,mailbox,smtp)
   self.assertFalse(ports.provider_email_verified())
   ports.trigger_verify_email()
  writes=[item for item in calls if item[0] in ('POST','PUT')]
  self.assertFalse(any(type(item[3]) is dict and item[3].get('emailVerified') is True for item in writes))
  realm=[item for item in writes if item[1]=='/sso/admin/realms/armoney'][0][3]['smtpServer']
  self.assertEqual((realm['host'],realm['starttls'],realm['ssl']),('sandbox.smtp.mailtrap.io','true','false'))
  self.assertEqual(writes[-1][3],['VERIFY_EMAIL'])
  self.assertTrue(writes[-1][1].endswith('/execute-actions-email'))
 def ports(self):
  wire=Mock();wire.data={'origin':'https://fixture.local:8443','username':'+971501234568'}
  return R.MigrationPorts(wire,time.monotonic()+10)
 def test_unknown_public_and_control_routes_are_rejected_before_io(self):
  ports=self.ports()
  with patch.dict(os.environ,{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}):
   with self.assertRaises(Exception):ports.public_request('POST','/internal/seed',{},None,time.monotonic()+2)
   with self.assertRaises(Exception):ports.migration_control('arbitrary',{},time.monotonic()+2)
  ports.wire.request.assert_not_called();ports.wire.opener.open.assert_not_called()
 def test_delivery_echo_and_closed_schema_are_required(self):
  ports=self.ports();command='10000000-0000-0000-0000-000000000001'
  ports.migration_control=Mock(return_value={'code':'123456','purpose':'LEGACY_MIGRATION_EMAIL','issue_command_id':command,'extra':True})
  with self.assertRaises(Exception):ports.acquire_code('EMAIL',command,time.monotonic()+2)
 def test_worker_close_failure_cannot_advance_to_primary_decision(self):
  ports=self.ports();ports.migration_control=Mock(return_value={'state':'pending'});ports.exchange_signal=Mock()
  with self.assertRaises(Exception):ports.before_decision(time.monotonic()+2)
  ports.exchange_signal.assert_not_called()
 def test_original_expiry_and_later_deadline_are_refused(self):
  ports=self.ports()
  with patch.dict(os.environ,{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}):
   for deadline in (time.monotonic()-1,ports.deadline+1):
    with self.assertRaises(Exception):ports.require_custody(deadline)
 def test_notice_evidence_namespace_is_fixed_and_custody_checked_before_io(self):
  wire=Mock();wire.data={'controller_origin':'https://fixture.local:8443','controller_key':'synthetic-controller','username':'+971501234567'}
  wire.request=Mock(return_value=(200,{},b'{"intent_count":0,"sent_count":0,"pending_count":0,"trusted_event_count":0}'))
  deadline=time.monotonic()+3;ports=R.NoticePorts(wire,deadline)
  with patch.dict(os.environ,{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}):
   self.assertEqual(ports.snapshot(deadline)['intent_count'],0)
  self.assertEqual(wire.request.call_args.args[0],'https://fixture.local:8443/fixture/login-notice/v1/outcomes')
  self.assertEqual(wire.request.call_args.kwargs['document'],{'username':'+971501234567'})
  wire.request.reset_mock()
  with patch.dict(os.environ,{},clear=True):
   with self.assertRaises(Exception):ports.snapshot(deadline)
  wire.request.assert_not_called()
 def test_private_generator_helper_has_no_service_execution_or_socket_port(self):
  import ast
  source=(ROOT/'sso-service/provider/rpc-acceptance/generator-private-proof.py').read_text()
  tree=ast.parse(source)
  names={node.attr for node in ast.walk(tree) if isinstance(node,ast.Attribute)}
  self.assertNotIn('execute',names)
  self.assertNotIn('Popen',names)
  self.assertNotIn('request',names)
  self.assertIn("Path('/proof')",source)
  self.assertIn("Path('/public/images.json')",source)
  self.assertIn('runner.parse_manifest',source)
  self.assertIn("image_ids_observed=False",source)
if __name__=='__main__':unittest.main()
