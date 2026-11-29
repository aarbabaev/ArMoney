"""Actual private duplex subprocess protocol tests; no Docker or authority fixtures."""
import importlib.util
from pathlib import Path
import os
import sys
import time
import unittest
from unittest.mock import patch,Mock
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('migration_runner',ROOT/'sso-service/provider/rpc-acceptance/run-acceptance.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
class DuplexTests(unittest.TestCase):
 def test_real_historical_main_failure_is_reported_without_parent_protocol_kill(self):
  directory=ROOT/'sso-service/provider/rpc-acceptance'
  script="import importlib.util,time;from unittest.mock import patch;from pathlib import Path;root=Path("+repr(str(directory))+");\n"
  script+="s=importlib.util.spec_from_file_location('actual_historical',root/'historical-runtime-cases.py');h=importlib.util.module_from_spec(s);s.loader.exec_module(h);h.checkpoint(59);now=time.monotonic()\n"
  script+="with patch.object(h.os,'environ',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}),patch.object(h,'execute',side_effect=h.C.Rejected('id_nonce')),patch('sys.argv',['historical-runtime-cases.py','--started',str(now-1),'--deadline',str(now+2)]):\n sys.stderr.write('PRIVATE_CANARY');sys.exit(h.main())\n"
  with self.assertRaises(R.CommandFailure) as caught:self.run_child(script,[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_checkpoint'],'HISTORICAL_AUTHORIZATION');self.assertEqual(value['child_assertion'],'id_nonce')
  self.assertEqual(value['exit_code'],1);self.assertFalse(value.get('child_forced_termination',False));self.assertNotIn('PRIVATE',repr(value))
  for frame in (b'FAIL 999 2 110 0\n',b'FAIL 59 2 999 0\n',b'FAIL 59 2 14 999\n'):
   self.assertIsNone(R.parse_duplex_failure(frame))

 def test_delivery_static_reason_preserves_actual_nonzero_and_no_private_counts(self):
  import json
  with self.assertRaises(R.CommandFailure) as caught:self.run_child("print('FAIL 30 1 80 503');sys.stderr.write('PRIVATE_CANARY');sys.exit(7)",[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_assertion'],'MIGRATION_DELIVERY_SEND_REJECTED');self.assertEqual(value['child_http_status'],503)
  self.assertEqual(value['exit_code'],7);self.assertNotIn('PRIVATE',repr(value))
  safe=R.sanitized_child_receipts([json.dumps(dict(value,phase='sso_rpc_acceptance',status='not_verified',claim_count=123)).encode()+b'\n',b''])
  self.assertNotIn('claim_count',safe[0]);self.assertEqual(safe[0]['child_assertion'],'MIGRATION_DELIVERY_SEND_REJECTED')

 def test_migration_control_failure_survives_nonzero_child_and_sanitizer(self):
  import json
  with self.assertRaises(R.CommandFailure) as caught:self.run_child("print('FAIL 34 1 67 503');sys.stderr.write('PRIVATE_CANARY');sys.exit(7)",[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_checkpoint'],'MIGRATION_JOURNAL');self.assertEqual(value['child_assertion'],'migration_control_status')
  self.assertEqual(value['child_http_status'],503);self.assertEqual(value['exit_code'],7)
  safe=R.sanitized_child_receipts([json.dumps(dict(value,phase='sso_rpc_acceptance',status='not_verified')).encode()+b'\n',b''])
  self.assertEqual(safe[0]['child_checkpoint'],'MIGRATION_JOURNAL');self.assertNotIn('PRIVATE',repr(safe))
  for line in (b'FAIL 34 1 999 503\n',b'FAIL 999 1 67 503\n',b'FAIL 34 1 67 999\n'):
   self.assertIsNone(R.parse_duplex_failure(line))

 def test_actual_core_failure_stage_status_and_exit_are_retained(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("print('FAIL 24 1 42 503');sys.stderr.write('PRIVATE_CANARY');sys.exit(7)",[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_checkpoint'],'NOTICE_REFRESH_TOKEN')
  self.assertEqual(value['child_assertion'],'http_status');self.assertEqual(value['child_http_status'],503)
  self.assertEqual(value['exit_code'],7);self.assertNotIn('PRIVATE',repr(value))
  for frame in (b'FAIL 24 1 999 503\n',b'FAIL 999 1 42 503\n',b'FAIL 24 1 42 999\n'):
   self.assertIsNone(R.parse_duplex_failure(frame))

 def test_actual_notice_replay_status_survives_child_and_report_sanitization(self):
  directory=ROOT/'sso-service/provider/rpc-acceptance'
  script="import importlib.util;from pathlib import Path;root=Path("+repr(str(directory))+");\n"
  script+="def load(name,file):\n s=importlib.util.spec_from_file_location(name,root/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m\n"
  script+="r=load('actual_runtime','runtime-cases.py');n=load('actual_notice','login-notice-witness.py');r.notice_rejection_type=n.NoticeRejected;r.checkpoint(10)\n"
  script+="try:n.require_http(429,401,12)\nexcept n.NoticeRejected as error:\n sys.stderr.write('PRIVATE_BODY');sys.stdout.buffer.write(r.failure_frame(error));sys.stdout.buffer.flush();sys.exit(7)\n"
  with self.assertRaises(R.CommandFailure) as caught:self.run_child(script,[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_assertion'],'NOTICE_REPLAY_EXCLUSION');self.assertEqual(value['child_http_status'],429)
  self.assertEqual(value['exit_code'],7);self.assertNotIn('PRIVATE',repr(value))
  import json
  retained=R.sanitized_child_receipts([json.dumps(dict(value,phase='sso_rpc_acceptance',status='not_verified')).encode()+b'\n',b''])
  self.assertEqual(retained[0]['child_http_status'],429)
 def test_actual_child_sink_codes_reach_closed_failure_metadata(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("print('FAIL 10 9 26 0');print('SMTP 6 1 1,3,1,4');sys.stderr.write('PRIVATE_AUTH_BASE64');sys.exit(7)",[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['smtp_phase'],'AUTH_PLAIN');self.assertEqual(value['smtp_reason'],'ASSERTION_REJECTED')
  self.assertEqual(value['smtp_verbs'],['EHLO','STARTTLS','EHLO','AUTH']);self.assertEqual(value['exit_code'],7)
  self.assertNotIn('PRIVATE',repr(value))
  import json
  line=json.dumps(dict(value,phase='sso_rpc_acceptance',status='not_verified')).encode()+b'\n'
  self.assertEqual(R.sanitized_child_receipts([line,b''])[0]['smtp_verbs'],value['smtp_verbs'])
 def test_sink_codes_reject_unknown_overlong_or_unbound_sequences(self):
  for frame in (b'SMTP 99 1 1\n',b'SMTP 6 0 1\n',b'SMTP 6 1 99\n',b'SMTP 6 1 01\n',b'SMTP 6 1 '+b'1,'*16+b'1\n',b'SMTP PRIVATE_AUTH\n'):
   self.assertIsNone(R.parse_smtp_failure(frame))
  with self.assertRaises(R.CommandFailure):self.run_child("print('SMTP 6 1 1,4');sys.exit(7)",[],2)
  self.cleanup.assert_called_once()
 def test_actual_notice_witness_failure_propagates_without_private_values(self):
  directory=ROOT/'sso-service/provider/rpc-acceptance'
  script="import importlib.util;from pathlib import Path;root=Path("+repr(str(directory))+");\n"
  script+="def load(name,file):\n s=importlib.util.spec_from_file_location(name,root/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m\n"
  script+="r=load('actual_runtime','runtime-cases.py');n=load('actual_notice','login-notice-witness.py');r.notice_rejection_type=n.NoticeRejected;r.checkpoint(10)\n"
  script+="try:n.evidence({'PRIVATE_SENTINEL':'private recipient'})\nexcept n.NoticeRejected as error:\n sys.stderr.write('PRIVATE_STDERR');sys.stdout.buffer.write(r.failure_frame(error));sys.stdout.buffer.flush();sys.exit(7)\n"
  with self.assertRaises(R.CommandFailure) as caught:self.run_child(script,[],3)
  value=R.closed_runtime_failure(caught.exception)
  self.assertEqual(value['child_checkpoint'],'NOTICE_CASES');self.assertEqual(value['child_exception_class'],'NOTICE_REJECTED')
  self.assertEqual(value['child_assertion'],'NOTICE_EVIDENCE_SCHEMA');self.assertEqual(value['exit_code'],7)
  self.assertNotIn('PRIVATE',repr(value));self.cleanup.assert_called_once()
 def runner(self):
  value=R.Runner.__new__(R.Runner);value.manual=None;value.data={};value.environment=dict(os.environ);return value
 def run_child(self,script,exchanges,timeout=2,cleanup_error=None):
  with patch.object(R,'verify_source'),patch.object(R.Runner,'stop_duplex_tools',side_effect=cleanup_error) as cleanup,patch.object(R.Runner,'cid',return_value='a'*64):
   self.cleanup=cleanup
   return self.runner().duplex([sys.executable,'-u','-c',"import sys;sys.stdout.reconfigure(newline='\\n');"+script],exchanges,timeout)
 def test_only_fixed_signals_cross_parent_child_boundary(self):
  calls=[]
  def mutation(deadline):self.assertGreater(deadline,time.monotonic());calls.append('cutover')
  self.run_child("import sys;private='sensitive-context';print('HISTORICAL_READY');assert input()=='CUTOVER_COMPLETE';print('COMPLETE')",[('HISTORICAL_READY',mutation,'CUTOVER_COMPLETE')])
  self.assertEqual(calls,['cutover']);self.cleanup.assert_not_called()
 def test_early_eof_reports_actual_exit_without_waiting_original_budget(self):
  for code in (0,7):
   started=time.monotonic()
   with self.assertRaises(R.CommandFailure) as caught:
    self.run_child('sys.exit('+str(code)+')',[('HISTORICAL_READY',lambda _:None,'CUTOVER_COMPLETE')],5)
   self.assertLess(time.monotonic()-started,2)
   self.assertEqual(caught.exception.metadata['exit_code'],code)
   self.assertEqual(caught.exception.metadata['child_exit_reason'],'EOF_BEFORE_COMPLETION')
   self.cleanup.assert_called_once()
 def test_closed_stdin_still_joins_and_stops_owned_tools(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("import os,time;os.close(0);print('HISTORICAL_READY',flush=True);time.sleep(.25)",
       [('HISTORICAL_READY',lambda _:None,'CUTOVER_COMPLETE')],2)
  self.cleanup.assert_called_once()
  self.assertEqual(caught.exception.metadata['child_exit_reason'],'STREAM_FAILURE')
  self.assertIsInstance(caught.exception.metadata['exit_code'],int)
 def test_failure_frame_grace_retains_delayed_actual_exit_code(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("import time;print('FAIL 3 2 0 503',flush=True);time.sleep(.25);sys.exit(7)",[],2)
  self.assertEqual(caught.exception.metadata['exit_code'],7)
  self.assertEqual(caught.exception.metadata['child_exit_reason'],'REPORTED_FAILURE')
  self.assertNotIn('child_forced_termination',caught.exception.metadata)
  self.cleanup.assert_called_once()
 def test_hung_failure_report_attests_forced_exit_within_original_deadline(self):
  started=time.monotonic()
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("import time;print('FAIL 3 2 0 503',flush=True);time.sleep(10)",[],.15)
  self.assertLess(time.monotonic()-started,1)
  self.assertTrue(caught.exception.metadata['child_forced_termination'])
  self.assertTrue(caught.exception.metadata['timeout'])
  self.assertIsInstance(caught.exception.metadata['exit_code'],int)
  self.cleanup.assert_called_once()
 def test_closed_failure_frame_retains_stage_and_exit_but_never_private_stderr(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child("sys.stderr.write('PRIVATE_SENTINEL');print('FAIL 3 2 0 503');sys.exit(7)",[],5)
  metadata=R.closed_runtime_failure(caught.exception)
  self.assertEqual(metadata['exit_code'],7)
  self.assertEqual(metadata['child_checkpoint'],'HISTORICAL_REGISTER')
  self.assertEqual(metadata['child_exception_class'],'RUNTIME_ERROR')
  self.assertEqual(metadata['child_http_status'],503)
  self.assertNotIn('PRIVATE_SENTINEL',repr(metadata))
  self.cleanup.assert_called_once()
 def test_cleanup_failure_cannot_replace_original_nonzero_child_failure(self):
  with self.assertRaises(R.CommandFailure) as caught:
   self.run_child('sys.exit(7)',[],5,RuntimeError('PRIVATE_CLEANUP'))
  self.assertEqual(caught.exception.metadata['exit_code'],7)
  self.assertTrue(caught.exception.metadata['tools_cleanup_failed'])
  self.assertNotIn('PRIVATE_CLEANUP',repr(caught.exception.metadata))
 def test_primary_restoration_failure_preserves_original_child_error(self):
  runner=self.runner();runner.project='synthetic-sequencing-only';runner.compose=['docker','compose'];runner.cases=[]
  runner.data={'images':{'SSO':'sha256:'+'a'*64},'built_sources':{},'inject':{service:{} for service in R.SERVICES}}
  def io(arguments,**kwargs):
   if arguments[:3]==['docker','image','inspect']:return b'sha256:'+b'a'*64
   if arguments[:2]==['docker','wait']:return b'0'
   if arguments[:2]==['docker','logs']:return b'{"phase":"sso_rpc_transport_probe","status":"scoped_passed","cases":5}'
   return b''
  runner.call=io;runner.wait_for_injection=Mock();runner.inject=Mock();runner.release=Mock();runner.source=Mock();runner.tools=Mock();runner.ready=Mock();runner.cid=Mock(return_value='a'*64)
  original=R.CommandFailure(7);original.metadata['child_checkpoint']='HISTORICAL_REGISTER'
  runner.duplex=Mock(side_effect=original);runner.restart_phase=Mock(side_effect=RuntimeError('PRIVATE_RESTORE'))
  with patch.object(R,'verify_source'),self.assertRaises(R.CommandFailure) as caught:runner.execute()
  self.assertIs(caught.exception,original);self.assertEqual(caught.exception.metadata['exit_code'],7)
  self.assertTrue(caught.exception.metadata['primary_restore_failed'])
  self.assertNotIn('PRIVATE_RESTORE',repr(caught.exception.metadata));runner.restart_phase.assert_called_once()
 def test_unknown_failure_labels_are_not_copied(self):
  for frame in (b'FAIL 99 2 0 503\n',b'FAIL 3 9 0 503\n',b'FAIL 3 2 99 503\n',b'FAIL 3 2 0 207\n',b'FAIL 03 2 0 503\n',b'FAIL PRIVATE_SENTINEL\n'):
   self.assertIsNone(R.parse_duplex_failure(frame))
  self.assertEqual(R.closed_duplex_failure({'child_checkpoint':'PRIVATE_SENTINEL','child_exception_class':'private','child_http_status':True}),{})
 def test_unknown_output_and_wrong_phase_fail_closed(self):
  for text in ['PRIVATE_SENTINEL','MANAGED_READY']:
   with self.assertRaises(Exception):
    self.run_child("import time;print('"+text+"');time.sleep(10)",[('HISTORICAL_READY',lambda _:None,'CUTOVER_COMPLETE')],0.15)
   self.cleanup.assert_called_once()
 def test_original_deadline_covers_parent_mutation(self):
  def slow(deadline):time.sleep(0.15)
  with self.assertRaises(Exception):
   self.run_child("print('HISTORICAL_READY');input()",[('HISTORICAL_READY',slow,'CUTOVER_COMPLETE')],0.1)
  self.cleanup.assert_called_once()
 def test_nonzero_child_after_completion_cannot_pass(self):
  with self.assertRaises(Exception):self.run_child("import sys;print('COMPLETE');sys.exit(7)",[])
  self.cleanup.assert_called_once()
 def test_delayed_extra_signal_after_complete_is_rejected_and_cleaned(self):
  with self.assertRaises(Exception):
   self.run_child("import time;print('COMPLETE');time.sleep(0.04);print('MANAGED_READY')",[])
  self.cleanup.assert_called_once()
 def test_stderr_overflow_after_completion_is_rejected_and_cleaned(self):
  with self.assertRaises(Exception):
   self.run_child("import sys,time;print('COMPLETE');time.sleep(0.03);sys.stderr.write('x'*140000)",[])
  self.cleanup.assert_called_once()
 def test_stderr_receiver_error_is_rejected_and_cleaned(self):
  original=R.subprocess.Popen
  class Broken:
   def __init__(self,stream):self.stream=stream
   def read(self,size):raise OSError('PRIVATE_SENTINEL')
   def close(self):self.stream.close()
  def start(*args,**kwargs):
   process=original(*args,**kwargs);process.stderr=Broken(process.stderr);return process
  with patch.object(R.subprocess,'Popen',side_effect=start):
   with self.assertRaises(Exception):self.run_child("import time;print('COMPLETE');time.sleep(10)",[],0.2)
  self.cleanup.assert_called_once()
if __name__=='__main__':unittest.main()
