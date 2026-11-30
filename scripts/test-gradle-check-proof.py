"""Offline guards only. No Docker/Gradle execution and no runtime success claim."""
import copy
import json
import shutil
import subprocess
from pathlib import Path
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
SHELL=(ROOT/'scripts/run-gradle-check-proof.sh').read_text()
CODE=SHELL.split("<<'PY_GRADLE_CHECK'\n",1)[1].rsplit('\nPY_GRADLE_CHECK',1)[0]
N={'__name__':'offline_gradle_proof'}
exec(compile(CODE,'run-gradle-check-proof.sh','exec'),N)

class GuardTests(unittest.TestCase):
    def fixture(self):
        revision='a'*40;runner='b'*64;daemon='d'*64;project='armoney-gradle-check-proof-'+'c'*32
        env={'DOCKER_HOST':N['SOCKET'],'GRADLE_CHECK_PROOF_CUSTODY_FILE':'/work/gradle-check-proof-custody.json','GRADLE_CHECK_PROOF_REVISION':revision}
        custody={'execution_kind':'manual-owned-dind','mode':'Full','purpose':'full-gradle-check','initial_empty':True,'github_ci_green':False,'project':project,
            'expires_at':int(time.time())+60,'source_revision':revision,'source_archive_sha256':'d'*64,'docker_host':N['SOCKET'],
            'inner_daemon_id':'owned','runner_container':runner,'daemon_container':daemon,'runner_network_mode':'container:'+daemon,'execution_hostname':daemon[:12],'runner_image':'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460'}
        info={'ID':'owned','Containers':0,'Labels':['io.armoney.gradle-check-proof='+project]}
        return [env,custody,info,revision,b'','d'*64,daemon[:12],daemon[:12]]
    def test_outer_summary_accepts_only_requested_scope(self):
        controller=ROOT/'infra/local-ci/Start-GradleCheckProof.ps1'
        program="$ErrorActionPreference='Stop';$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('"+str(controller)+"',[ref]$t,[ref]$e);$fn=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-ProofSummary'},$true);Invoke-Expression $fn.Extent.Text;$Revision='a'*40;$proofSourceArchiveSha='b'*64;$summary=[pscustomobject]@{mode='AuthMigration';purpose='auth-migration-regressions';status='auth_migration_passed_scoped';fullCheckVerified=$false;scopedVerified=$true;gradle_exit_code=0;integration_skipped=0;skipped=0;failures=0;errors=0;missing_integration_suites=0;missing_nonempty_required_suites=0;tests=3;source_revision=$Revision;source_archive_sha256=$proofSourceArchiveSha;githubCiGreen=$false;required_suites=@('LoginProofEligibilityIntegrationSpec','MigrationSourcePromotionIntegrationSpec','MigrationUserReleaseRecoveryIntegrationSpec')|ForEach-Object{'com.arman.bank.authservice.infrastructure.'+$_}};$Mode='AuthMigration';if(-not (Test-ProofSummary $summary)){throw 'valid scope rejected'};$Mode='Full';if(Test-ProofSummary $summary){throw 'scope promoted to Full'};$Mode='AuthMigration';$summary.fullCheckVerified=$true;if(Test-ProofSummary $summary){throw 'full claim accepted'};$summary.fullCheckVerified=$false;$summary.required_suites=@('wrong');if(Test-ProofSummary $summary){throw 'missing exact suites accepted'}"
        completed=subprocess.run([shutil.which('pwsh') or 'pwsh','-NoProfile','-Command',program],capture_output=True,text=True,timeout=20)
        self.assertEqual(completed.returncode,0,completed.stderr)
    def test_closed_mode_defaults_and_exact_auth_task_selectors(self):
        self.assertEqual(N['selected_mode']({}),'Full')
        self.assertEqual(N['gradle_arguments']('Full'),['./gradlew','--no-daemon','--max-workers=1','--continue','check'])
        args=N['gradle_arguments']('AuthMigration')
        self.assertEqual(args[:4],['./gradlew','--no-daemon','--max-workers=1',':auth-service:integrationTest'])
        self.assertEqual(args[4:],[value for name in N['AUTH_SUITES'] for value in ('--tests',name)])
        for mode in ('','full','check','--tests','AuthMigration --tests *'):
            with self.assertRaises(RuntimeError):N['selected_mode']({'GRADLE_CHECK_PROOF_MODE':mode})
    def test_mode_and_purpose_cannot_override_each_other(self):
        args=self.fixture();args[0]['GRADLE_CHECK_PROOF_MODE']='AuthMigration'
        with self.assertRaises(RuntimeError):N['verify_custody'](*args)
        args[1].update(mode='AuthMigration',purpose='auth-migration-regressions');N['verify_custody'](*args)
        for mode,purpose in [('Full','full-gradle-check'),('AuthMigration','full-gradle-check'),('Full','auth-migration-regressions')]:
            bad=copy.deepcopy(args);bad[1].update(mode=mode,purpose=purpose)
            with self.assertRaises(RuntimeError):N['verify_custody'](*bad)
    def test_auth_summary_requires_all_three_actual_nonempty_suites(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);folder=root/'auth-service/build/test-results/integrationTest';folder.mkdir(parents=True)
            for name in N['AUTH_SUITES']:
                (folder/('TEST-'+name+'.xml')).write_text('<testsuite name="'+name+'" tests="1" failures="0" errors="0" skipped="0"/>')
            counts=N['summarize'](root,'AuthMigration');self.assertEqual(counts['missing_integration_suites'],0);self.assertEqual(counts['missing_nonempty_required_suites'],0)
            file=folder/('TEST-'+N['AUTH_SUITES'][0]+'.xml');file.unlink()
            self.assertEqual(N['summarize'](root,'AuthMigration')['missing_integration_suites'],1)
            file.write_text('<testsuite name="'+N['AUTH_SUITES'][0]+'" tests="0"/>')
            self.assertEqual(N['summarize'](root,'AuthMigration')['missing_nonempty_required_suites'],1)
            (folder/'TEST-extra.xml').write_text('<testsuite name="extra" tests="1"/>')
            with self.assertRaises(RuntimeError):N['summarize'](root,'AuthMigration')
    def test_fresh_manual_custody_is_accepted(self):N['verify_custody'](*self.fixture())
    def test_ci_and_precustody_testproperty_are_rejected(self):
        for key in ('CI','GITHUB_ACTIONS','ARMONEY_DISPOSABLE_CI','JAVA_TOOL_OPTIONS','TESTCONTAINERS_RYUK_DISABLED','TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE'):
            args=self.fixture();args[0][key]='true'
            with self.subTest(key=key),self.assertRaises(RuntimeError):N['verify_custody'](*args)
    def test_foreign_host_existing_daemon_wrong_revision_and_expiry_reject(self):
        mutations=[lambda a:a[0].update(DOCKER_HOST='unix:///var/run/docker.sock'),lambda a:a[2].update(Containers=1),
            lambda a:a[2].update(ID='foreign'),lambda a:a[1].update(expires_at=1),lambda a:a.__setitem__(4,b'dirty'),
            lambda a:a.__setitem__(5,'f'*64),lambda a:a.__setitem__(6,'wrong')]
        for mutate in mutations:
            args=self.fixture();mutate(args)
            with self.assertRaises(RuntimeError):N['verify_custody'](*args)
    def test_shared_namespace_hostname_positive_and_foreign_bindings_reject(self):
        args=self.fixture()
        self.assertNotEqual(args[6],args[1]['runner_container'][:12])
        N['verify_custody'](*args)
        mutations=[lambda a:a[1].update(runner_network_mode='container:'+'e'*64),
            lambda a:a[1].update(runner_network_mode='host'),lambda a:a[1].update(execution_hostname='e'*12),
            lambda a:a.__setitem__(6,'e'*12),lambda a:a.__setitem__(7,'e'*12),
            lambda a:a[1].update(daemon_container='b'*64)]
        for mutate in mutations:
            args=self.fixture();mutate(args)
            with self.assertRaises(RuntimeError):N['verify_custody'](*args)
    def test_counts_preserve_skips_failures_and_missing_integration_suites(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'auth-service/src/test/groovy/x/RealIntegrationSpec.groovy';source.parent.mkdir(parents=True);source.write_text('package x\nclass RealIntegrationSpec extends Specification {}')
            output=root/'auth-service/build/test-results/integrationTest/TEST-x.RealIntegrationSpec.xml';output.parent.mkdir(parents=True)
            output.write_text('<testsuite name="x.RealIntegrationSpec" tests="4" failures="1" errors="0" skipped="2"/>')
            counts=N['summarize'](root);self.assertEqual((counts['tests'],counts['failures'],counts['integration_skipped'],counts['missing_integration_suites']),(4,1,2,0))
            output.unlink();self.assertEqual(N['summarize'](root)['missing_integration_suites'],1)
    def test_failure_checkpoint_preserves_only_offending_names_not_values(self):
        with tempfile.TemporaryDirectory() as directory:
            old_artifacts=N['ARTIFACTS'];old_diagnostic=N['DIAGNOSTIC']
            try:
                N['ARTIFACTS']=Path(directory);N['DIAGNOSTIC']={'status':'preflight_running','checkpoint':'initial','checks':{},'gradle_started':False,'githubCiGreen':False}
                args=self.fixture();args[0]['JAVA_TOOL_OPTIONS']='private-value-must-never-appear'
                try:N['verify_custody'](*args)
                except RuntimeError as error:N['record_failure'](error)
                summary=json.loads((Path(directory)/'summary.json').read_text())
                self.assertEqual(summary['checkpoint'],'ambient_environment')
                self.assertEqual(summary['details'],{'offending_environment_names':['JAVA_TOOL_OPTIONS']})
                self.assertIsNone(summary['gradle_exit_code']);self.assertFalse(summary['gradle_started'])
                self.assertNotIn('private-value',(Path(directory)/'preflight.json').read_text())
            finally:N['ARTIFACTS']=old_artifacts;N['DIAGNOSTIC']=old_diagnostic
    def test_hostname_rejection_has_closed_diagnostics_without_relaxing_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            old_artifacts=N['ARTIFACTS'];old_diagnostic=N['DIAGNOSTIC']
            try:
                N['ARTIFACTS']=Path(directory);N['DIAGNOSTIC']={'status':'preflight_running','checkpoint':'initial','checks':{},'gradle_started':False,'githubCiGreen':False}
                args=self.fixture();args[6]='private-hostname-value'
                try:N['verify_custody'](*args)
                except RuntimeError as error:N['record_failure'](error)
                summary=json.loads((Path(directory)/'summary.json').read_text())
                self.assertEqual(summary['checkpoint'],'runner_hostname')
                self.assertEqual(summary['details']['environment_hostname'],'OTHER')
                self.assertEqual(summary['details']['expected_execution_hostname'],'d'*12)
                self.assertNotIn('private-hostname-value',json.dumps(summary))
            finally:N['ARTIFACTS']=old_artifacts;N['DIAGNOSTIC']=old_diagnostic
    def test_later_evidence_failure_retains_actual_gradle_exit_without_raw_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            old_artifacts=N['ARTIFACTS'];old_diagnostic=N['DIAGNOSTIC']
            try:
                N['ARTIFACTS']=Path(directory);N['DIAGNOSTIC']={'status':'preflight_running','checkpoint':'junit_summary','checks':{},'gradle_started':True,'gradle_exit_code':7,'githubCiGreen':False}
                N['record_failure'](ValueError('secret-exception-message'))
                summary=json.loads((Path(directory)/'summary.json').read_text())
                self.assertEqual(summary['gradle_exit_code'],7)
                self.assertEqual(summary['status'],'manual_check_failed')
                self.assertNotIn('secret-exception-message',json.dumps(summary))
            finally:N['ARTIFACTS']=old_artifacts;N['DIAGNOSTIC']=old_diagnostic
    def test_full_unfiltered_command_and_properties_follow_custody(self):
        self.assertIn("['./gradlew','--no-daemon','--max-workers=1','--continue','check']",SHELL)
        self.assertLess(SHELL.index('verify_custody(os.environ'),SHELL.index("env=dict(os.environ,JAVA_TOOL_OPTIONS="))
        for forbidden in ('--exclude-task','-x test','-x integrationTest','CI=true','GITHUB_ACTIONS=true','ledger-smoke','funding'):
            self.assertNotIn(forbidden,SHELL)
    def test_compose_uses_only_fresh_named_mounts_and_no_fake_ci(self):
        text=(ROOT/'infra/local-ci/compose.gradle-check-proof.yaml').read_text()
        self.assertIn('network_mode: service:daemon',text)
        self.assertIn('proof-workspace:/work',text)
        self.assertIn('unix:///run/inner-docker/docker.sock',text)
        for forbidden in ('CI:', 'GITHUB_ACTIONS:', 'ARMONEY_DISPOSABLE_CI:', '/var/run/docker.sock', 'ports:', 'external:', './:'):
            self.assertNotIn(forbidden,text)
    def test_controller_retains_identity_guard_cleanup_and_real_exit(self):
        text=(ROOT/'infra/local-ci/Start-GradleCheckProof.ps1').read_text()
        for marker in ('Assert-ProofCollisionFree','Assert-ProofShape','Assert-ProofCanonicalInputs','Capture-ProofInventory -OwnershipOnly',
            'RESOURCE_REMAINS','ABSENCE_UNVERIFIED','$proofRunnerExitCode = [int]$state.ExitCode','githubCiGreen=$false',
            "'FullControl'",'[ValidateRange(1, 180)]','$proofSummaryValid','integration_skipped -eq 0'):
            self.assertIn(marker,text)
        self.assertNotIn('compose down',text)
        self.assertNotIn("'sso-proof'",text)

if __name__=='__main__':unittest.main()
