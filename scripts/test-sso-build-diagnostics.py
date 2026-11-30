"""Actual bounded subprocess diagnostics; no Docker, network or builds."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sso_build', ROOT / 'sso-service/provider/rpc-acceptance/build-manual.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
R = B.R

class DiagnosticsTests(unittest.TestCase):
    def test_exact_eight_controller_class_families_require_historical_and_reject_ninth(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            families=('Main','Controller','Delivery','Evidence','Policy','Transport','Migration','Historical')
            for family in families:(root/('ProductionProviderAcceptance'+family+'.class')).write_bytes(b'public-class-shape-fixture')
            (root/'ProductionProviderAcceptanceHistorical$Event.class').write_bytes(b'public-inner-shape')
            self.assertEqual(len(B.controller_fixture_classes(root)),9)
            extra=root/'ProductionProviderAcceptanceUnknown.class';extra.write_bytes(b'unknown')
            with self.assertRaises(Exception):B.controller_fixture_classes(root)
            extra.unlink();(root/'ProductionProviderAcceptanceHistorical.class').unlink()
            with self.assertRaises(Exception):B.controller_fixture_classes(root)

    def test_historical_receipt_is_exact_ten_case_dict_and_separate_scope(self):
        import ast,copy
        tree=ast.parse((ROOT/'sso-service/provider/rpc-acceptance/historical-login-notice-witness.py').read_text())
        vectors={node.targets[0].id:ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('REQUIRED','OPTIONAL')}
        self.assertEqual(B.HISTORICAL_CASES,vectors['REQUIRED']+vectors['OPTIONAL'])
        context,_=self.acceptance_fixture(False);context.update(historical=True)
        row={'phase':'historical_login_notice','status':'scoped_passed','cases':dict.fromkeys(B.HISTORICAL_CASES,'PASS_SCOPED'),'whole_issue_complete':False,'execution_kind':'manual-owned-dind','github_ci_green':False,'source_revision':context['source_revision'],'source_archive_sha256':context['source_archive_sha256'],'image_ids':context['image_ids'],'phase_cleanup_complete':True}
        B.validate_historical_receipt(row,context)
        raw=(json.dumps(row)+chr(10)).encode()
        self.assertEqual(B.validate_acceptance(raw,context),[row])
        for other in (dict(context,historical=False),dict(context,historical=False,packaged=True),dict(context,packaged=True)):
            with self.assertRaises(Exception):B.validate_acceptance(raw,other)
        script='import sys;print('+repr(json.dumps(row))+');sys.exit(7)'
        with self.assertRaises(R.CommandFailure) as error:self.runner().call([sys.executable,'-c',script],child_diagnostics=True,success_context=context)
        self.assertEqual(error.exception.metadata['exit_code'],7)
        self.assertEqual(error.exception.metadata['validated_success_receipts'],[row])
        prior=B.result;B.result={'historical_verified':True,'baseline_verified':True,'packaged_verified':True,'cleanup_verified':True}
        try:
            saved=B.failed(error.exception)
            self.assertEqual(saved['status'],'not_verified')
            self.assertFalse(saved['historical_verified']);self.assertFalse(saved['baseline_verified']);self.assertFalse(saved['packaged_verified']);self.assertFalse(saved['cleanup_verified'])
        finally:B.result=prior
        self.assertEqual(B.acceptance_arguments('Historical','receipt','driver')[-1],'--historical')
        for key,value in [('cases',list(B.HISTORICAL_CASES)),('phase','sso_rpc_acceptance'),('status','passed'),('whole_issue_complete',True),('phase_cleanup_complete',False),('source_revision','d'*40),('image_ids',{})]:
            bad=copy.deepcopy(row);bad[key]=value
            with self.assertRaises(Exception):B.validate_historical_receipt(bad,context)
        for case in B.HISTORICAL_CASES:
            bad=copy.deepcopy(row);bad['cases'][case]='NOT_RUN'
            with self.assertRaises(Exception):B.validate_historical_receipt(bad,context)
        bad=copy.deepcopy(row);bad['baseline_verified']=True
        with self.assertRaises(Exception):B.validate_historical_receipt(bad,context)

    def acceptance_fixture(self,packaged):
        context={'source_revision':'a'*40,'source_archive_sha256':'b'*64,'execution_kind':'manual-owned-dind','image_ids':{role:'sha256:'+str(i)*64 for i,role in enumerate(('SSO','AUTH','USER','GATEWAY','SMS','DRIVER','CONTROLLER'),1)},'packaged':packaged}
        baseline={'phase':'sso_rpc_acceptance','status':'scoped_passed','execution_kind':'manual-owned-dind','github_ci_green':False,'source_revision':'a'*40,'source_archive_sha256':'b'*64,'cases':list(R.BASELINE_CASES),'pending':list(R.PENDING),'whole_issue_complete':False}
        rows=[baseline]
        if packaged:
            for phase,cases in R.PACKAGED_CASES.items():rows.append({key:value for key,value in baseline.items() if key not in ('pending','cases','phase')}|{'phase':phase,'cases':list(cases),'image_ids':context['image_ids'],'phase_cleanup_complete':True})
        return context,rows

    def test_caller_closed_mode_and_exact_receipt_vectors_reject_scope_confusion(self):
        import copy
        for packaged in (False,True):
            context,rows=self.acceptance_fixture(packaged)
            raw=lambda r:(chr(10).join(json.dumps(row) for row in r)+chr(10)).encode()
            self.assertEqual(B.validate_acceptance(raw(rows),context),rows)
            args=B.acceptance_arguments('Packaged' if packaged else 'Baseline','receipt','dist')
            self.assertEqual(args[-1]=='--packaged',packaged)
            for change in ('source','case','status','extra','cleanup','mode'):
                bad=copy.deepcopy(rows);target=bad[-1]
                if change=='source':target['source_revision']='c'*40
                elif change=='case':target['cases'].append('invented')
                elif change=='status':target['status']='passed'
                elif change=='extra':target['private']='PRIVATE_SENTINEL'
                elif change=='cleanup':target['whole_issue_complete']=True
                else:bad.append({'phase':'sso_packaged_unknown','status':'scoped_passed'})
                with self.subTest(packaged=packaged,change=change),self.assertRaises(Exception):B.validate_acceptance(raw(bad),context)
            if packaged:
                for missing in range(1,5):
                    with self.assertRaises(Exception):B.validate_acceptance(raw(rows[:missing]),context)
                other=dict(context,packaged=False)
                with self.assertRaises(Exception):B.validate_acceptance(raw(rows),other)
        with self.assertRaises(Exception):B.acceptance_arguments('arbitrary','receipt','dist')

    def test_actual_nonzero_child_preserves_validated_baseline_without_success(self):
        context,rows=self.acceptance_fixture(True)
        script='import sys;print('+repr(json.dumps(rows[0]))+');print('+repr(json.dumps({'phase':'sso_packaged_setup','status':'not_verified','checkpoint':'packaged_setup'}))+');sys.exit(7)'
        with self.assertRaises(R.CommandFailure) as error:self.runner().call([sys.executable,'-c',script],child_diagnostics=True,success_context=context)
        self.assertEqual(error.exception.metadata['exit_code'],7)
        self.assertEqual(error.exception.metadata['validated_success_receipts'],rows[:1])
        prior=B.result;B.result={'status':'pending','cleanup_verified':False,'baseline_verified':False,'packaged_verified':False}
        try:
            saved=B.failed(error.exception)
            self.assertEqual(saved['status'],'not_verified');self.assertFalse(saved['cleanup_verified']);self.assertFalse(saved['packaged_verified'])
            self.assertEqual(saved['failure']['validated_success_receipts'],rows[:1])
        finally:B.result=prior

    def runner(self):
        value = R.Runner.__new__(R.Runner)
        value.manual = None
        value.environment = dict(os.environ)
        return value

    def test_nonzero_exit_retains_only_finite_metadata(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', "import sys;print('PRIVATE_SENTINEL');sys.exit(7)"])
        self.assertEqual(error.exception.metadata['exit_code'], 7)
        self.assertNotIn('PRIVATE_SENTINEL', str(error.exception))

    def test_timeout_is_distinct(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', 'import time;time.sleep(10)'], timeout=0.05)
        self.assertTrue(error.exception.metadata['timeout'])

    def test_output_overflow_keeps_original_limit(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable, '-c', "import sys;sys.stdout.write('x'*140000)"])
        self.assertTrue(error.exception.metadata['output_overflow'])
        self.assertFalse(error.exception.metadata['timeout'])

    def test_build_diagnostics_only_retains_closed_category(self):
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable,'-c',"import sys;print('PRIVATE_SENTINEL Could not resolve all files');sys.exit(1)"],build_diagnostics=True)
        self.assertEqual(error.exception.metadata['build_failure_category'],'dependency_resolution')
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(error.exception.metadata))
        self.assertEqual(R.classify_build_output([b'PRIVATE_SENTINEL',b'']), 'unclassified')
        self.assertEqual(R.classify_build_output([b'Downloading from https://services.gradle.org/distributions/gradle-8.14.3-bin.zip failed: timeout',b'']), 'wrapper_distribution_timeout')
        self.assertEqual(R.classify_build_stage([b'Downloading https://services.gradle.org/distributions/gradle-8.14.3-bin.zip',b'']), 'gradle_wrapper_distribution')
        self.assertEqual(R.classify_build_stage([b'RUN bash sso-service/provider/package-provider.sh',b'> Task :test']), 'provider_tests')
        self.assertEqual(R.classify_build_stage([b'PRIVATE_SENTINEL arbitrary-task',b'']), 'unclassified')

    def test_failed_child_receipts_are_closed_and_do_not_copy_private_fields(self):
        payload={'phase':'synthetic_rpc_bundle','status':'not_verified','checkpoint':'pki','category':'ValueError','private':'PRIVATE_SENTINEL'}
        script="import sys;print('PRIVATE_SENTINEL');print("+repr(json.dumps(payload))+");sys.exit(1)"
        with self.assertRaises(R.CommandFailure) as error:
            self.runner().call([sys.executable,'-c',script],child_diagnostics=True)
        self.assertEqual(error.exception.metadata['child_receipts'],[{'phase':'synthetic_rpc_bundle','status':'not_verified','checkpoint':'pki','category':'ValueError'}])
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(error.exception.metadata))
        self.assertEqual(R.sanitized_child_receipts([b'{"phase":{},"status":[]}\n',b'']),[])

    def test_wrapper_admission_failure_emits_fixed_json_without_external_calls(self):
        import subprocess
        value=subprocess.run([str(Path('C:/Program Files/Git/bin/bash.exe')) if os.name=='nt' else 'bash',str(ROOT/'scripts/run-sso-rpc-acceptance.sh')],cwd=ROOT,env={**os.environ,'CI':'false'},capture_output=True)
        self.assertNotEqual(value.returncode,0)
        self.assertEqual(json.loads(value.stdout),{'phase':'rpc_acceptance_wrapper','status':'not_verified','checkpoint':'admission','category':'command_failed'})

    def test_checkpoint_and_terminal_failure_replace_pending_report(self):
        with tempfile.TemporaryDirectory() as directory:
            B.report = Path(directory) / 'report.json'
            B.result = {'status':'pending', 'github_ci_green':False}
            B.checkpoint('images','SSO','docker_build')
            self.assertEqual(json.loads(B.report.read_text())['role'], 'SSO')
            B.failed(R.CommandFailure(9, output_overflow=True))
            value = json.loads(B.report.read_text())
            self.assertEqual(value['status'], 'not_verified')
            self.assertEqual(value['operation'], 'docker_build')
            self.assertEqual(value['failure']['exit_code'],9)
            self.assertTrue(value['failure']['output_overflow'])
            B.failed(ValueError('PRIVATE_SENTINEL'))
            self.assertNotIn('PRIVATE_SENTINEL', B.report.read_text())
            self.assertEqual(json.loads(B.report.read_text())['failure'], {'exception_class':'ValueError'})
            B.report = None

if __name__ == '__main__':
    unittest.main()
