"""Actual private duplex subprocess protocol tests; no Docker or authority fixtures."""
import importlib.util
from pathlib import Path
import os
import sys
import time
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('migration_runner',ROOT/'sso-service/provider/rpc-acceptance/run-acceptance.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
class DuplexTests(unittest.TestCase):
 def runner(self):
  value=R.Runner.__new__(R.Runner);value.manual=None;value.data={};value.environment=dict(os.environ);return value
 def run_child(self,script,exchanges,timeout=2):
  with patch.object(R,'verify_source'),patch.object(R.Runner,'stop_duplex_tools') as cleanup,patch.object(R.Runner,'cid',return_value='a'*64):
   self.cleanup=cleanup
   return self.runner().duplex([sys.executable,'-u','-c',"import sys;sys.stdout.reconfigure(newline='\\n');"+script],exchanges,timeout)
 def test_only_fixed_signals_cross_parent_child_boundary(self):
  calls=[]
  def mutation(deadline):self.assertGreater(deadline,time.monotonic());calls.append('cutover')
  self.run_child("import sys;private='sensitive-context';print('HISTORICAL_READY');assert input()=='CUTOVER_COMPLETE';print('COMPLETE')",[('HISTORICAL_READY',mutation,'CUTOVER_COMPLETE')])
  self.assertEqual(calls,['cutover']);self.cleanup.assert_not_called()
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
