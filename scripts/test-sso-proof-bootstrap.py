"""PowerShell bootstrap guards; no Docker or builds. Requires PowerShell 7 host."""
from pathlib import Path
import hashlib
import tempfile
import tarfile
import io
import base64
import shutil
import os
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'infra/local-ci/Start-SsoProof.ps1'
POWERSHELL = os.environ.get('SSO_TEST_POWERSHELL') or shutil.which('pwsh') or shutil.which('pwsh.exe')
if POWERSHELL and POWERSHELL.lower().endswith('.exe') and os.name == 'posix':
    SCRIPT = Path(subprocess.check_output(['wslpath', '-w', str(SCRIPT)], text=True).strip())


@unittest.skipUnless(POWERSHELL, 'PowerShell 7 is required for the Windows host admission contract')
class BootstrapTests(unittest.TestCase):
    def test_summary_rejects_cross_mode_flags_and_unrequested_packaged_phases(self):
        prefix="$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$fn=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-ProofSummary'},$true);Invoke-Expression $fn.Extent.Text;$Mode='Baseline';$Revision='a'*40;$proofSourceArchiveSha='b'*64;$summary=[pscustomobject]@{mode='Baseline';purpose='baseline-sso-rpc';status='scoped_passed';phase='complete';source_revision=$Revision;source_archive_sha256=$proofSourceArchiveSha;github_ci_green=$false;whole_issue_complete=$false;cleanup_verified=$true;baseline_verified=$true;packaged_verified=$false;historical_verified=$false;historical_acceptance=$null;packaged_acceptance=@()};"
        self.powershell(prefix+"if(-not (Test-ProofSummary $summary)){throw 'default baseline rejected'};$Mode='Packaged';if(Test-ProofSummary $summary){throw 'baseline promoted'};$summary.mode='Packaged';$summary.purpose='packaged-sso-rpc';$summary.status='packaged_scoped_passed';$summary.packaged_verified=$true;$summary.packaged_acceptance=@('sso_packaged_setup','sso_packaged_lifecycle','sso_packaged_natural_expiry','sso_packaged_removal')|ForEach-Object{[pscustomobject]@{phase=$_}};if(-not (Test-ProofSummary $summary)){throw 'explicit packaged rejected'};$summary.cleanup_verified=$false;if(Test-ProofSummary $summary){throw 'cleanup failure promoted'};$summary.cleanup_verified=$true;$Mode='Baseline';if(Test-ProofSummary $summary){throw 'packaged scope accepted as baseline'}")

    def test_historical_summary_cannot_promote_baseline_or_packaged(self):
        prefix="$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$fn=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-ProofSummary'},$true);Invoke-Expression $fn.Extent.Text;$Mode='Historical';$Revision='a'*40;$proofSourceArchiveSha='b'*64;$summary=[pscustomobject]@{mode='Historical';purpose='historical-login-notice-sso';status='historical_scoped_passed';phase='complete';source_revision=$Revision;source_archive_sha256=$proofSourceArchiveSha;github_ci_green=$false;whole_issue_complete=$false;cleanup_verified=$true;baseline_verified=$false;packaged_verified=$false;historical_verified=$true;acceptance=$null;packaged_acceptance=@();historical_acceptance=[pscustomobject]@{phase='historical_login_notice'}};"
        self.powershell(prefix+"if(-not (Test-ProofSummary $summary)){throw 'historical rejected'};$Mode='Baseline';if(Test-ProofSummary $summary){throw 'historical promoted baseline'};$Mode='Packaged';if(Test-ProofSummary $summary){throw 'historical promoted packaged'};$Mode='Historical';$summary.baseline_verified=$true;if(Test-ProofSummary $summary){throw 'baseline claim accepted'};$summary.baseline_verified=$false;$summary.cleanup_verified=$false;if(Test-ProofSummary $summary){throw 'cleanup bypass'}")

    def powershell(self, body):
        completed = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-EncodedCommand', base64.b64encode((body + '; exit 0').encode('utf-16le')).decode('ascii')], capture_output=True, text=True, timeout=20)
        self.assertEqual(completed.returncode, 0, 'PowerShell offline guard failed: ' + completed.stderr + completed.stdout)

    def test_controller_parses_without_errors(self):
        self.powershell("$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$t,[ref]$e)|Out-Null;if($e.Count){throw 'parser'}")

    def test_ambient_host_routing_is_rejected_before_repository_or_docker(self):
        self.powershell("$env:DOCKER_HOST='unix:///var/run/docker.sock';try { & '" + str(SCRIPT) + "' -SourceDirectory 'D:/ArMoneyWork/all-queue-grpc' -Revision ('a'*40) -Project ('armoney-sso-proof-'+('b'*32)) -OutputDirectory ./unopened;throw 'admitted' } catch {if($_ -notmatch 'Ambient Docker'){throw}}")

    def test_collision_guard_is_read_only_and_refuses_existing_project(self):
        self.powershell("$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$t,[ref]$e);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofCollisionFree'},$true);Invoke-Expression $fn.Extent.Text;$Project='armoney-sso-proof-'+('b'*32);function Invoke-ProofDocker {param($Arguments) if($Arguments[1] -ne 'ls'){throw 'mutation'};return (@{Names=($Project+'-daemon-1')}|ConvertTo-Json -Compress)};try{Assert-ProofCollisionFree;throw 'admitted'}catch{if($_ -notmatch 'collision'){throw}}")

    def test_entrypoint_and_report_directory_match_tracked_source(self):
        compose = (ROOT / 'infra/local-ci/compose.sso-proof.yaml').read_text()
        self.assertIn('test -f scripts/run-sso-proof.sh && bash scripts/run-sso-proof.sh', compose)
        self.assertIn('mkdir -p /artifacts/sso-proof && git clone', compose)
        self.assertTrue((ROOT / 'scripts/run-sso-proof.sh').is_file())
        self.powershell("$root=Split-Path (Split-Path (Split-Path '" + str(SCRIPT) + "'));git -C $root ls-files --error-unmatch scripts/run-sso-proof.sh|Out-Null;if($LASTEXITCODE -ne 0){throw 'entrypoint untracked'}")
        controller = (ROOT / 'infra/local-ci/Start-SsoProof.ps1').read_text()
        self.assertIn('${proofRunner}:/artifacts/sso-proof', controller)
        self.assertIn('runnerExitCode=$proofRunnerExitCode', controller)

    def test_noncanonical_windows_checkout_rejected_before_explicit_lf_checkout(self):
        self.powershell("$ErrorActionPreference='Stop';$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$t,[ref]$e);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofCanonicalInputs'},$true);Invoke-Expression $fn.Extent.Text;" + r"""
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('sso-canonical-'+[guid]::NewGuid().ToString('N'))
try {
 New-Item -ItemType Directory -Path (Join-Path $fixture 'infra/local-ci') -Force|Out-Null
 git -C $fixture init -q;git -C $fixture config user.name Synthetic;git -C $fixture config user.email fixture@example.invalid
 git -C $fixture config core.autocrlf false
 $controller=Join-Path $fixture 'infra/local-ci/Start-SsoProof.ps1';$compose=Join-Path $fixture 'infra/local-ci/compose.sso-proof.yaml'
 [IO.File]::WriteAllText($controller,"synthetic`ncontroller`n");[IO.File]::WriteAllText($compose,"synthetic`ncompose`n")
 git -C $fixture add .;git -C $fixture commit -qm fixture
 git -C $fixture config core.autocrlf true;git -C $fixture config core.eol crlf
 [IO.File]::WriteAllText($controller,"synthetic`r`ncontroller`r`n")
 $denied=$false;try{Assert-ProofCanonicalInputs -Root $fixture -ExecutedController $controller}catch{if($_ -notmatch 'Canonical LF'){throw};$denied=$true}
 if(-not $denied){throw 'noncanonical admitted'}
 git -c core.autocrlf=false -c core.eol=lf -C $fixture checkout-index --all --force
 Assert-ProofCanonicalInputs -Root $fixture -ExecutedController $controller
 if((git -C $fixture config core.autocrlf) -ne 'true' -or (git -C $fixture config core.eol) -ne 'crlf'){throw 'config changed'}
} finally {if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force}}
""")

    def test_missing_reports_do_not_skip_owned_cleanup(self):
        self.powershell("$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$t,[ref]$e);foreach($name in @('Set-ProofPhase','Capture-ProofInventory','Invoke-ProofCleanup')){$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true);Invoke-Expression $fn.Extent.Text};$Project='armoney-sso-proof-'+('b'*32);$proofDaemon='a'*64;$proofRunner='c'*64;$proofOutput=[IO.Path]::GetTempPath();$proofResources=@{};$proofCleanupErrors=[Collections.Generic.List[string]]::new();$calls=[Collections.Generic.List[string]]::new();function Read-ProofRows {param($Kind) if($Kind -eq 'container'){foreach($role in @('daemon','runner')){@{Id=$(if($role -eq 'daemon'){'a'*64}else{'c'*64});Name=\"/${Project}-${role}-1\";Config=@{Labels=@{'com.docker.compose.service'=$role;'io.armoney.sso-proof'=$Project}}}}}};function Invoke-ProofDocker {param($Arguments,$Seconds,[switch]$Cleanup)$calls.Add(($Arguments -join ' '));if($Arguments[0] -eq 'cp'){throw 'reports'}};Invoke-ProofCleanup;if($proofCleanupErrors -notcontains 'REPORTS_UNAVAILABLE'){throw 'hidden'};if($calls -notcontains ('rm '+('a'*64)) -or $calls -notcontains ('rm '+('c'*64))){throw 'cleanup skipped'}")


@unittest.skipUnless(os.name == 'posix' and Path('/mnt/c/Program Files/Git/cmd/git.exe').is_file(),
                     'Windows Git plus Linux Git required for cross-platform archive evidence')
class CanonicalArchiveTests(unittest.TestCase):
    def test_windows_and_linux_archives_ignore_host_line_ending_defaults(self):
        # Shared synthetic fixture only; never changes source repository configuration.
        with tempfile.TemporaryDirectory(prefix='sso-archive-', dir='/mnt/d/ArMoneyWork') as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.DEVNULL)
            git('init', '-q')
            git('config', 'user.name', 'Synthetic archive fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            git('config', 'core.autocrlf', 'false')
            (root / 'pins.properties').write_bytes(b'pin=synthetic\nnext=public\n')
            git('add', 'pins.properties')
            git('commit', '-qm', 'Synthetic fixture')
            git('config', 'core.autocrlf', 'true')
            git('config', 'core.eol', 'crlf')
            windows_root = subprocess.check_output(['wslpath', '-w', str(root)], text=True).strip()
            args = ['-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', 'HEAD']
            linux = git(*args)
            windows = subprocess.check_output(['/mnt/c/Program Files/Git/cmd/git.exe', '-C', windows_root, *args])
            self.assertEqual(hashlib.sha256(linux).hexdigest(), hashlib.sha256(windows).hexdigest())
            with tarfile.open(fileobj=io.BytesIO(windows)) as archive:
                self.assertEqual(archive.extractfile('pins.properties').read(), b'pin=synthetic\nnext=public\n')
            # The hostile settings remain unchanged; the command owns canonicalization.
            self.assertEqual(git('config', 'core.autocrlf').strip(), b'true')
            self.assertEqual(git('config', 'core.eol').strip(), b'crlf')
            source = (ROOT / 'infra/local-ci/Start-SsoProof.ps1').read_text()
            self.assertIn('git -c core.autocrlf=false -c core.eol=lf -C $proofRoot archive --format=tar', source)


if __name__ == '__main__':
    unittest.main()
