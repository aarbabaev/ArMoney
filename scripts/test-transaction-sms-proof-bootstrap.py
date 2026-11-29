"""Offline bootstrap checks. No Docker, Gradle, financial fixtures or live stack."""
from pathlib import Path
import base64
import json
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'infra/local-ci/Start-TransactionSmsProof.ps1'
COMPOSE = (ROOT / 'infra/local-ci/compose.transaction-sms-proof.yaml').read_text()
PWSH = shutil.which('pwsh')

@unittest.skipUnless(PWSH, 'PowerShell 7 required')
class Bootstrap(unittest.TestCase):
    def powershell(self, text):
        encoded = base64.b64encode(("$ErrorActionPreference='Stop';" + text + ';exit 0').encode('utf-16le')).decode('ascii')
        result = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def test_powershell_parses_and_rejects_ambient_host_routing(self):
        self.powershell("$tokens=$null;$errors=$null;[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors)|Out-Null;if($errors.Count){throw 'parse failed'};$env:DOCKER_HOST='unix:///var/run/docker.sock';try { & '" + str(SCRIPT) + "' -SourceDirectory . -Revision ('a'*40) -Project ('armoney-transaction-sms-proof-'+('b'*32)) -OutputDirectory ./unopened;throw 'unexpected admission' } catch {if($_ -notmatch 'Ambient Docker'){throw}}")

    def test_collision_guard_rejects_without_mutation(self):
        self.powershell("$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofCollisionFree'},$true);Invoke-Expression $fn.Extent.Text;$Project='armoney-transaction-sms-proof-'+('b'*32);function Invoke-ProofDocker {param($Arguments) if($Arguments[1] -ne 'ls'){throw 'mutation attempted'};return ('{\"Names\":\"'+$Project+'-daemon-1\"}')};try{Assert-ProofCollisionFree;throw 'unexpected admission'}catch{if($_ -notmatch 'collision'){throw}}")

    def test_no_overwrite_and_dirty_tracked_source(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / 'source'
            repo.mkdir()
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            tracked = repo / 'tracked'
            tracked.write_text('committed')
            subprocess.run(['git', '-C', str(repo), 'add', 'tracked'], check=True)
            subprocess.run(['git', '-C', str(repo), '-c', 'user.name=Synthetic CI', '-c', 'user.email=ci@example.invalid', 'commit', '-qm', 'fixture'], check=True)
            revision = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
            output = Path(temp) / 'existing'
            output.mkdir()
            base = "Remove-Item Env:DOCKER_HOST -ErrorAction SilentlyContinue;Remove-Item Env:DOCKER_CONTEXT -ErrorAction SilentlyContinue;try { & '" + str(SCRIPT) + "' -SourceDirectory '" + str(repo) + "' -Revision '" + revision + "' -Project ('armoney-transaction-sms-proof-'+('b'*32)) -OutputDirectory '"
            self.powershell(base + str(output) + "';throw 'unexpected admission'}catch{if($_ -notmatch 'overwriting'){throw}}")
            tracked.write_text('uncommitted')
            self.powershell(base + str(Path(temp) / 'new') + "';throw 'unexpected admission'}catch{if($_ -notmatch 'Tracked changes'){throw}}")

    def test_compose_has_only_private_resources_and_real_ci_markers(self):
        self.assertNotIn('GITHUB_ACTIONS', COMPOSE)
        for forbidden in ('ports:', 'external:', '/var/run/docker.sock', 'type: bind'):
            self.assertNotIn(forbidden, COMPOSE)
        self.assertIn('unix:///run/inner-docker/docker.sock', COMPOSE)
        self.assertIn('CI: \'true\'', COMPOSE)
        source = SCRIPT.read_text()
        self.assertNotIn("@('down'", source)
        self.assertLess(source.index(':/artifacts/transaction-sms-ci'), source.index("@('rm', $id)"))
        self.assertIn('bundle create $proofBundle HEAD', source)
        self.assertIn('controllerSha256=', source)

    def cleanup_harness(self):
        return "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);foreach($name in @('Set-ProofPhase','Capture-ProofInventory','Invoke-ProofCleanup')){$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true);Invoke-Expression $fn.Extent.Text};$Project='armoney-transaction-sms-proof-'+('b'*32);$script:proofDaemon='a'*64;$script:proofRunner='c'*64;$proofOutput=[IO.Path]::GetTempPath();$proofResources=@{};$proofCleanupErrors=[Collections.Generic.List[string]]::new();$script:proofReportsSaved=$false;$calls=[Collections.Generic.List[string]]::new();function Read-ProofRows {param($Kind) if($Kind -eq 'container'){foreach($role in @('daemon','runner')){@{Id=$(if($role -eq 'daemon'){'a'*64}else{'c'*64});Name=\"/${Project}-${role}-1\";Config=@{Labels=@{'com.docker.compose.service'=$role;'io.armoney.transaction-sms-proof'=$Project}}}}}elseif($Kind -eq 'volume'){@{Name=\"${Project}_proof-data\";CreatedAt='synthetic';Labels=@{'io.armoney.transaction-sms-proof'=$Project}}}};function Invoke-ProofDocker {param($Arguments,$Seconds,[switch]$Cleanup)$calls.Add(($Arguments -join ' '));if($Arguments[0] -eq 'cp'){throw 'missing reports'}};"

    def test_missing_reports_still_stops_and_removes_exact_owned_resources(self):
        self.powershell(self.cleanup_harness() + "Invoke-ProofCleanup;if($proofReportsSaved){throw 'report failure promoted'};if($proofCleanupErrors -notcontains 'REPORTS_UNAVAILABLE'){throw 'report absence hidden'};if($calls -notcontains ('stop --time 15 '+('a'*64))){throw 'daemon stop skipped'};if($calls -notcontains ('rm '+('a'*64)) -or $calls -notcontains ('rm '+('c'*64))){throw 'container cleanup skipped'};if($calls -notcontains ('volume rm '+$Project+'_proof-data')){throw 'volume cleanup skipped'}")

    def test_changed_identity_is_refused_without_mutation(self):
        self.powershell(self.cleanup_harness() + "$script:proofDaemon='d'*64;Invoke-ProofCleanup;if($calls.Count){throw 'unknown identity mutated'};if($proofCleanupErrors -notcontains 'INVENTORY_REFUSED'){throw 'unknown identity admitted'}")

    def test_partial_daemon_create_is_recovered_before_known_id_assignment(self):
        self.powershell(self.cleanup_harness() + "$script:proofDaemon=$null;$script:proofRunner=$null;function Read-ProofRows {param($Kind) if($Kind -eq 'container'){@{Id=('a'*64);Name=\"/${Project}-daemon-1\";Config=@{Labels=@{'com.docker.compose.service'='daemon';'io.armoney.transaction-sms-proof'=$Project}}}}};Invoke-ProofCleanup;if($calls -notcontains ('stop --time 15 '+('a'*64)) -or $calls -notcontains ('rm '+('a'*64))){throw 'partial daemon leaked'};if($proofReportsSaved){throw 'missing report promoted'}")

    def test_actual_shape_rejects_image_host_bind_ports_and_privilege(self, _nullable=False):
        project = 'armoney-transaction-sms-proof-' + 'b' * 32
        volumes = []
        mounts = []
        for suffix, target in [('proof-data', '/var/lib/docker'), ('proof-socket', '/run/inner-docker'), ('proof-workspace', '/work')]:
            name = project + '_' + suffix
            source = '/var/lib/docker/volumes/' + name + '/_data'
            volumes.append(dict(Name=name, Mountpoint=source, Driver='local', Scope='local', Options=None if _nullable else {}, Labels={'io.armoney.transaction-sms-proof': project}))
            mounts.append(dict(Type='volume', Name=name, Source=source, Destination=target, RW=True))
        row = dict(Image='sha256:' + 'd' * 64, Mounts=mounts,
                   HostConfig=dict(Privileged=True, NetworkMode=project + '_default', PortBindings=None if _nullable else {}, Binds=[m['Name'] + ':' + m['Destination'] + ':rw' for m in mounts]),
                   NetworkSettings=dict(Ports=None if _nullable else {}, Networks={project + '_default': {}}),
                   Config=dict(Cmd=['dockerd', '--host=unix:///run/inner-docker/docker.sock', '--label=io.armoney.transaction-sms-proof=' + project, '--storage-driver=overlay2']))
        network = [dict(Name=project + '_default', Driver='bridge', Scope='local', Labels={'io.armoney.transaction-sms-proof': project})]
        prefix = "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofShape'},$true);Invoke-Expression $fn.Extent.Text;$Project='" + project + "';$proofDaemonImage='sha256:'+('d'*64);$proofDaemon='a'*64;$fixtureVolumes='" + json.dumps(volumes) + "'|ConvertFrom-Json;$network='" + json.dumps(network) + "'|ConvertFrom-Json;function Read-ProofRows {param($Kind)if($Kind -eq 'volume'){$fixtureVolumes}else{$network}};$row='" + json.dumps(row) + "'|ConvertFrom-Json;"
        self.powershell(prefix + "Assert-ProofShape $row daemon")
        changes = ["$row.Image='sha256:'+('e'*64)", "$row.HostConfig.Privileged=$false", "$row.Mounts[0].Type='bind';$row.Mounts[0].Source='/var/run/docker.sock'", "$row.HostConfig.Binds=@('/var/run/docker.sock:/run/inner-docker:rw')", "$row.HostConfig.PortBindings=[pscustomobject]@{'2375/tcp'=@{HostPort='2375'}}", "$row.Config.Cmd=@('dockerd','--host=tcp://0.0.0.0:2375')", "$fixtureVolumes[0].Options=[pscustomobject]@{device='/';o='bind'}"]
        for change in changes:
            with self.subTest(change=change):
                self.powershell(prefix + change + ";$rejected=$false;try{Assert-ProofShape $row daemon}catch{$rejected=$true};if(-not $rejected){throw 'malformed shape admitted'}")
        runner = "$row.Image='sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460';$row.HostConfig.Privileged=$false;$row.HostConfig.NetworkMode='container:'+('a'*64);$row.Config|Add-Member Entrypoint @('/bin/bash');$row.Mounts[0].Destination='/artifacts';$row.Mounts[0].Name=$Project+'_proof-artifacts';$row.Mounts[0].Source='/var/lib/docker/volumes/'+$Project+'_proof-artifacts/_data';$fixtureVolumes[0].Name=$row.Mounts[0].Name;$fixtureVolumes[0].Mountpoint=$row.Mounts[0].Source;$row.HostConfig.Binds[0]=$row.Mounts[0].Name+':/artifacts:rw';"
        self.powershell(prefix + runner + 'Assert-ProofShape $row runner')
        if _nullable:
            self.powershell(prefix + runner + '$row.NetworkSettings.Networks=$null;Assert-ProofShape $row runner')
            self.powershell(prefix + '$row.NetworkSettings.Networks=$null;$rejected=$false;try{Assert-ProofShape $row daemon}catch{$rejected=$true};if(-not $rejected){throw "missing daemon network admitted"}')
        for change in ("$row.HostConfig.Privileged=$true", "$row.HostConfig.NetworkMode='container:'+('e'*64)"):
            self.powershell(prefix + runner + change + ";$rejected=$false;try{Assert-ProofShape $row runner}catch{$rejected=$true};if(-not $rejected){throw 'malformed runner admitted'}")

    def test_engine_nullable_options_ports_and_runner_networks(self):
        self.test_actual_shape_rejects_image_host_bind_ports_and_privilege(_nullable=True)

    def test_changed_compose_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'config'
            file.write_text('changed')
            self.powershell("$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofComposeFrozen'},$true);Invoke-Expression $fn.Extent.Text;$proofComposePath='" + str(file) + "';$proofComposeSha='wrong';$rejected=$false;try{Assert-ProofComposeFrozen}catch{$rejected=$true};if(-not $rejected){throw 'changed config admitted'}")

    def test_actual_nonzero_process_preserves_sanitized_stage_and_exit_code(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / 'failure.json'
            command = "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);foreach($name in @('Stop-ProofDockerFailure','Invoke-ProofDocker')){$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true);$definition=$fn.Extent.Text.Replace(\"[Diagnostics.ProcessStartInfo]::new('docker')\",\"[Diagnostics.ProcessStartInfo]::new('" + sys.executable + "')\");Invoke-Expression $definition};$proofDeadline=[DateTime]::UtcNow.AddMinutes(1);$proofPhase='ARCHIVE_LOAD';try{Invoke-ProofDocker -Arguments @('image','inspect');throw 'nonzero child admitted'}catch{if(-not $_.Exception.Data.Contains('ProofDiagnostic')){throw};$original=$_.Exception.Data['ProofDiagnostic']};try{Stop-ProofDockerFailure cp 37 'x509 secret-marker-private.example'}catch{};@{failureMetadata=$original;lastDockerFailure=$proofLastDockerFailure;verified=$false}|ConvertTo-Json|Set-Content -LiteralPath '" + str(receipt) + "'"
            self.powershell(command)
            saved = receipt.read_text(encoding='utf-8-sig')
            record = json.loads(saved)
            self.assertEqual(record['failureMetadata']['phase'], 'ARCHIVE_LOAD')
            self.assertEqual(record['failureMetadata']['operation'], 'image')
            self.assertNotEqual(record['failureMetadata']['exitCode'], 0)
            self.assertEqual(record['lastDockerFailure']['category'], 'TLS')
            self.assertFalse(record['verified'])
            self.assertNotIn('secret-marker', saved)

    def test_shared_volume_archive_verification_denies_missing_or_mismatched_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / 'public-image-archive'
            archive.write_bytes(b'synthetic public image archive')
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            prefix = "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofArchive'},$true);Invoke-Expression $fn.Extent.Text;$calls=[Collections.Generic.List[string]]::new();$actualBytes='" + str(archive.stat().st_size) + "';$actualHash='" + digest + "  /work/dependencies.tar';$missing=$false;function Invoke-ProofDocker {param($Arguments)$calls.Add(($Arguments -join ' '));if($Arguments -contains 'load'){return};if($missing){throw 'missing copied file'};if($Arguments -contains 'stat'){$actualBytes}else{$actualHash}};"
            for change, admitted in [('', True), ('$missing=$true;', False), ("$actualBytes='1';", False), ("$actualHash=('a'*64)+'  /work/dependencies.tar';", False)]:
                with self.subTest(admitted=admitted, change=change):
                    body = prefix + change + "$accepted=$false;try{Assert-ProofArchive -ArchivePath '" + str(archive) + "' -DaemonId ('a'*64);Invoke-ProofDocker -Arguments @('exec',('a'*64),'docker','load','--input','/work/dependencies.tar');$accepted=$true}catch{};"
                    body += "if($accepted -ne $" + str(admitted).lower() + "){throw 'archive admission result wrong'};if(-not $accepted -and @($calls|Where-Object{$_ -match ' load '}).Count){throw 'load occurred before archive verification'}"
                    self.powershell(body)
        source = SCRIPT.read_text()
        self.assertNotIn('/tmp/dependencies.tar', source)
        copy = source.index('"${proofDaemon}:/work/dependencies.tar"')
        verify = source.index('Assert-ProofArchive -ArchivePath $imageArchive')
        load = source.index("'load', '--input', '/work/dependencies.tar'")
        self.assertLess(copy, verify)
        self.assertLess(verify, load)

    def test_full_sms_report_requires_exact_revision_matrix_and_cleanup(self):
        checks = ['lost_ack_replay_and_sandbox_restart', 'channel_outage_preserves_confirmed_payment',
                  'changed_pinned_contact_skips_without_retarget', 'missing_contact_skips_without_send',
                  'unverified_contact_auth_denial_skips_without_send', 'accepted_sms_before_process_kill_recovers_once',
                  'rejection_sender_only_no_financial_effect', 'sender_cannot_read_inbox']
        revision = 'a' * 40
        report = dict(source_revision=revision, verified=True, cleanup=True, exit_code=0,
                      timed_out=False, cancelled=False, forced_kill=False,
                      reports=[dict(source_revision=revision, scope='synthetic_contact_real_ledger_payment_sms_process',
                                    verified=True, cleanup=True, checks={key: True for key in checks})])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'report.json'
            prefix = "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-TransactionSmsReport'},$true);Invoke-Expression $fn.Extent.Text;"
            scenarios = [('valid', report, True)]
            for field, value in [('cleanup', False), ('verified', 'True'), ('timed_out', True), ('source_revision', 'b' * 40)]:
                changed = json.loads(json.dumps(report))
                changed[field] = value
                scenarios.append((field, changed, False))
            for key in checks:
                changed = json.loads(json.dumps(report))
                changed['reports'][0]['checks'][key] = False
                scenarios.append((key, changed, False))
            for name, value, admitted in scenarios:
                with self.subTest(name=name):
                    path.write_text(json.dumps(value))
                    self.powershell(prefix + "$accepted=$false;try{Assert-TransactionSmsReport -Directory '" + str(path.parent) + "' -ExpectedRevision '" + revision + "';$accepted=$true}catch{};if($accepted -ne $" + str(admitted).lower() + "){throw 'financial report gate incorrect'}")
        source = SCRIPT.read_text()
        self.assertIn('financialVerified=$proofFinancialVerified', source)
        self.assertIn('/artifacts/transaction-sms-ci', source)
        self.assertNotIn('GITHUB_ACTIONS', COMPOSE)
        self.assertIn('ARMONEY_SMS_ACCEPTANCE_ISOLATED', COMPOSE)
        self.assertIn('run-transaction-sms-ci.sh', COMPOSE)
        self.assertNotIn('run-saga-ci.sh', COMPOSE)

if __name__ == '__main__':
    unittest.main()
