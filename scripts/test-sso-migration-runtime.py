"""Closed live-port contract guards; never runs authority, Docker or HTTP."""
import importlib.util
from pathlib import Path
import os
import time
import unittest
from unittest.mock import patch,Mock
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('migration_runtime',ROOT/'sso-service/provider/rpc-acceptance/runtime-cases.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
class PortsTests(unittest.TestCase):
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
