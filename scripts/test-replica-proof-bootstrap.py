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
SCRIPT = ROOT / 'infra/local-ci/Start-ReplicaProof.ps1'
COMPOSE = (ROOT / 'infra/local-ci/compose.replica-proof.yaml').read_text()
PWSH = shutil.which('pwsh')

@unittest.skipUnless(PWSH, 'PowerShell 7 required')
class Bootstrap(unittest.TestCase):
    def powershell(self, text):
        encoded = base64.b64encode(("$ErrorActionPreference='Stop';" + text + ';exit 0').encode('utf-16le')).decode('ascii')
        result = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def test_powershell_parses_and_rejects_ambient_host_routing(self):
        self.powershell("$tokens=$null;$errors=$null;[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors)|Out-Null;if($errors.Count){throw 'parse failed'};$env:DOCKER_HOST='unix:///var/run/docker.sock';try { & '" + str(SCRIPT) + "' -SourceDirectory . -Revision ('a'*40) -Project ('armoney-replica-proof-'+('b'*32)) -OutputDirectory ./unopened;throw 'unexpected admission' } catch {if($_ -notmatch 'Ambient Docker'){throw}}")

    def test_collision_guard_rejects_without_mutation(self):
        self.powershell("$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofCollisionFree'},$true);Invoke-Expression $fn.Extent.Text;$Project='armoney-replica-proof-'+('b'*32);function Invoke-ProofDocker {param($Arguments) if($Arguments[1] -ne 'ls'){throw 'mutation attempted'};return ('{\"Names\":\"'+$Project+'-daemon-1\"}')};try{Assert-ProofCollisionFree;throw 'unexpected admission'}catch{if($_ -notmatch 'collision'){throw}}")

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
            base = "Remove-Item Env:DOCKER_HOST -ErrorAction SilentlyContinue;Remove-Item Env:DOCKER_CONTEXT -ErrorAction SilentlyContinue;try { & '" + str(SCRIPT) + "' -SourceDirectory '" + str(repo) + "' -Revision '" + revision + "' -Project ('armoney-replica-proof-'+('b'*32)) -OutputDirectory '"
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
        self.assertLess(source.index(':/artifacts/replicas'), source.index("@('rm', $id)"))
        self.assertIn('bundle create $proofBundle HEAD', source)
        self.assertIn('controllerSha256=', source)

    def cleanup_harness(self):
        return "$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('" + str(SCRIPT) + "',[ref]$tokens,[ref]$errors);foreach($name in @('Set-ProofPhase','Capture-ProofInventory','Save-ProofReports','Invoke-ProofCleanup')){$fn=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true);Invoke-Expression $fn.Extent.Text};$Project='armoney-replica-proof-'+('b'*32);$script:proofDaemon='a'*64;$script:proofRunner='c'*64;$proofOutput=[IO.Path]::GetTempPath();$proofResources=@{};$proofCleanupErrors=[Collections.Generic.List[string]]::new();$script:proofReportsSaved=$false;$calls=[Collections.Generic.List[string]]::new();function Read-ProofRows {param($Kind) if($Kind -eq 'container'){foreach($role in @('daemon','runner')){@{Id=$(if($role -eq 'daemon'){'a'*64}else{'c'*64});Name=\"/${Project}-${role}-1\";Config=@{Labels=@{'com.docker.compose.service'=$role;'io.armoney.replica-proof'=$Project}}}}}elseif($Kind -eq 'volume'){@{Name=\"${Project}_proof-data\";CreatedAt='synthetic';Labels=@{'io.armoney.replica-proof'=$Project}}}};function Invoke-ProofDocker {param($Arguments,$Seconds,[switch]$Cleanup)$calls.Add(($Arguments -join ' '));if($Arguments[0] -eq 'cp'){throw 'missing reports'}};"

    def test_missing_reports_still_stops_and_removes_exact_owned_resources(self):
        self.powershell(self.cleanup_harness() + "Invoke-ProofCleanup;if($proofReportsSaved){throw 'report failure promoted'};if($proofCleanupErrors -notcontains 'REPORTS_UNAVAILABLE'){throw 'report absence hidden'};if($calls -notcontains ('stop --time 15 '+('a'*64))){throw 'daemon stop skipped'};if($calls -notcontains ('rm '+('a'*64)) -or $calls -notcontains ('rm '+('c'*64))){throw 'container cleanup skipped'};if($calls -notcontains ('volume rm '+$Project+'_proof-data')){throw 'volume cleanup skipped'}")

    def test_changed_identity_is_refused_without_mutation(self):
        self.powershell(self.cleanup_harness() + "$script:proofDaemon='d'*64;Invoke-ProofCleanup;if($calls.Count){throw 'unknown identity mutated'};if($proofCleanupErrors -notcontains 'INVENTORY_REFUSED'){throw 'unknown identity admitted'}")

    def test_partial_daemon_create_is_recovered_before_known_id_assignment(self):
        self.powershell(self.cleanup_harness() + "$script:proofDaemon=$null;$script:proofRunner=$null;function Read-ProofRows {param($Kind) if($Kind -eq 'container'){@{Id=('a'*64);Name=\"/${Project}-daemon-1\";Config=@{Labels=@{'com.docker.compose.service'='daemon';'io.armoney.replica-proof'=$Project}}}}};Invoke-ProofCleanup;if($calls -notcontains ('stop --time 15 '+('a'*64)) -or $calls -notcontains ('rm '+('a'*64))){throw 'partial daemon leaked'};if($proofReportsSaved){throw 'missing report promoted'}")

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

    def test_canonical_raw_source_inputs_reject_crlf_before_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            repo=Path(temp)/'repo';folder=repo/'infra/local-ci';folder.mkdir(parents=True)
            controller=folder/'Start-ReplicaProof.ps1';compose=folder/'compose.replica-proof.yaml'
            controller.write_bytes(b'# synthetic LF controller\n');compose.write_bytes(b'name: synthetic\n')
            subprocess.run(['git','init','-q',str(repo)],check=True)
            subprocess.run(['git','-C',str(repo),'-c','core.autocrlf=false','add','.'],check=True)
            subprocess.run(['git','-C',str(repo),'-c','user.name=Synthetic CI','-c','user.email=ci@example.invalid','commit','-qm','fixture'],check=True)
            prefix="$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$f=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofCanonicalInputs'},$true);Invoke-Expression $f.Extent.Text;"
            call="Assert-ProofCanonicalInputs -Root '"+str(repo)+"' -ExecutedController '"+str(controller)+"'"
            self.powershell(prefix+call)
            compose.write_bytes(b'name: synthetic\r\n')
            self.powershell(prefix+"$rejected=$false;try{"+call+"}catch{$rejected=$true};if(-not $rejected){throw 'noncanonical raw bytes admitted'}")

    def test_actual_four_volume_daemon_shape_and_no_host_mount(self):
        project='armoney-replica-proof-'+'b'*32
        volumes=[];mounts=[]
        for suffix,target in [('proof-data','/var/lib/docker'),('proof-socket','/run/inner-docker'),('proof-workspace','/work'),('proof-artifacts','/artifacts')]:
            name=project+'_'+suffix;source='/var/lib/docker/volumes/'+name+'/_data'
            volumes.append(dict(Name=name,Mountpoint=source,Driver='local',Scope='local',Options=None,Labels={'io.armoney.replica-proof':project}))
            mounts.append(dict(Type='volume',Name=name,Source=source,Destination=target,RW=True))
        row=dict(Image='sha256:'+'d'*64,Mounts=mounts,HostConfig=dict(Privileged=True,NetworkMode=project+'_default',PortBindings=None,Binds=[m['Name']+':'+m['Destination']+':rw' for m in mounts]),
                 NetworkSettings=dict(Ports=None,Networks={project+'_default':{}}),Config=dict(Cmd=['dockerd','--host=unix:///run/inner-docker/docker.sock','--label=io.armoney.replica-proof='+project,'--storage-driver=overlay2']))
        networks=[dict(Name=project+'_default',Driver='bridge',Scope='local',Labels={'io.armoney.replica-proof':project})]
        prefix="$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$f=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ProofShape'},$true);Invoke-Expression $f.Extent.Text;function Assert-ProofComposeFrozen{};$Project='"+project+"';$proofDaemonImage='sha256:'+('d'*64);$fixtureVolumes='"+json.dumps(volumes)+"'|ConvertFrom-Json;$fixtureNetworks='"+json.dumps(networks)+"'|ConvertFrom-Json;function Read-ProofRows{param($Kind)if($Kind -eq 'volume'){$fixtureVolumes}else{$fixtureNetworks}};$row='"+json.dumps(row)+"'|ConvertFrom-Json;"
        self.powershell(prefix+'Assert-ProofShape $row daemon')
        for change in ("$row.Mounts[0].Type='bind';$row.Mounts[0].Source='/var/run/docker.sock'","$row.Image='sha256:'+('e'*64)","$fixtureVolumes[0].Options=[pscustomobject]@{device='/';o='bind'}"):
            self.powershell(prefix+change+";$rejected=$false;try{Assert-ProofShape $row daemon}catch{$rejected=$true};if(-not $rejected){throw 'foreign shape admitted'}")

    def test_full_report_never_accepts_scoped_or_missing_cases(self):
        cases=('financial-failover','replica-eligibility','shared-auth-quota','assistant-owner-quota','redis-owner-capacity','redis-uncertainty','drain-and-origin','purpose-isolation')
        revision='a'*40;digest='b'*64
        report=dict(schema_version=1,mode='full',full_verified=True,probe_exit_code=0,source_revision=revision,source_archive_sha256=digest,result='passed',cleanup_verified=True,normal_publish_fixture_absent=True,
                    capabilities={'legacy_public_financial':True,'managed_sso':True},sso_state='genuine_authority_prepared',qa={'schema_version':1,'mode':'full','source_revision':revision,'source_archive_sha256':digest,'cancelled':False,'verified':True,'cases':{name:'PASS' for name in cases}})
        report['qa'].update(full_verified=True,managed_sso_verified=True,whole_issue_34_verified=False,scope='same_topology_managed_replicas_all_eight_runtime_cases',required_cases=list(cases))
        roles=[('sso_ready',['sso-service']),('controller_ready',['production-controller']),('managed_sender',['auth-service','auth-b']),('managed_recipient',['auth-service','auth-b']),('migration_delivery',['auth-service','auth-b','production-controller']),('decision_primary',['auth-service'])]
        report['managed_phase_evidence']=[{'phase':phase,'model_sha256':'c'*64,'retired_ids':{role:f'{index*10+j+1:064x}' for j,role in enumerate(names)},'replacement_ids':{role:f'{index*10+j+5:064x}' for j,role in enumerate(names)}} for index,(phase,names) in enumerate(roles)]
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'result.json'
            prefix="$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$f=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ReplicaReport'},$true);Invoke-Expression $f.Extent.Text;$Mode='Full';$proofCanonicalArchiveHash='"+digest+"';"
            path.write_text(json.dumps(report));self.powershell(prefix+"Assert-ReplicaReport '"+str(path.parent)+"' '"+revision+"'")
            for mutation in ('legacy','missing_phase','phase_order','same_id','no_managed_qa'):
                changed=json.loads(json.dumps(report))
                if mutation=='legacy':changed['capabilities']['managed_sso']=False;changed['sso_state']='created'
                elif mutation=='missing_phase':changed['managed_phase_evidence'].pop()
                elif mutation=='phase_order':changed['managed_phase_evidence'].reverse()
                elif mutation=='same_id':changed['managed_phase_evidence'][0]['replacement_ids']=changed['managed_phase_evidence'][0]['retired_ids']
                else:changed['qa']['managed_sso_verified']=False
                path.write_text(json.dumps(changed));self.powershell(prefix+"$rejected=$false;try{Assert-ReplicaReport '"+str(path.parent)+"' '"+revision+"'}catch{$rejected=$true};if(-not $rejected){throw 'full evidence mutation admitted'}")
            for name in cases:
                changed=json.loads(json.dumps(report));changed['qa']['cases'][name]='PASS_SCOPED';path.write_text(json.dumps(changed))
                self.powershell(prefix+"$rejected=$false;try{Assert-ReplicaReport '"+str(path.parent)+"' '"+revision+"'}catch{$rejected=$true};if(-not $rejected){throw 'scoped result promoted'}")

    def test_explicit_scoped_mode_keeps_full_flags_false_and_rejects_missing_witness(self):
        cases=('financial-failover','replica-eligibility','shared-auth-quota','assistant-owner-quota','redis-owner-capacity','redis-uncertainty','drain-and-origin','purpose-isolation')
        revision='a'*40;digest='b'*64
        for mode,argument,required in [('financial','Financial',[cases[0]]),('available','LegacyAvailable',list(cases[:-1]))]:
            qa=dict(schema_version=1,mode=mode,source_revision=revision,source_archive_sha256=digest,cancelled=False,scoped_verified=True,legacy_scope_verified=mode=='available',verified=False,full_verified=False,whole_issue_34_verified=False,managed_sso_verified=False,
                    required_cases=required,cases={name:'PASS_SCOPED' if name in required else 'NOT_RUN' for name in cases})
            report=dict(schema_version=1,mode=mode,probe_exit_code=0,source_revision=revision,source_archive_sha256=digest,result='passed_scoped',cleanup_verified=True,normal_publish_fixture_absent=True,scoped_verified=True,legacy_scope_verified=mode=='available',verified=False,full_verified=False,whole_issue_34_complete=False,
                        required_cases=required,capabilities={'legacy_public_financial':True,'managed_sso':False},sso_state='created',qa=qa)
            with tempfile.TemporaryDirectory() as temp:
                path=Path(temp)/'result.json';path.write_text(json.dumps(report))
                prefix="$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$f=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ReplicaReport'},$true);Invoke-Expression $f.Extent.Text;$Mode='"+argument+"';$proofCanonicalArchiveHash='"+digest+"';$script:proofFullVerified=$false;$script:proofScopedVerified=$false;"
                call="Assert-ReplicaReport '"+str(path.parent)+"' '"+revision+"'"
                self.powershell(prefix+call+";if(-not $proofScopedVerified -or $proofFullVerified){throw 'scoped flags promoted'}")
                report['qa']['cases'][required[0]]='NOT_RUN';path.write_text(json.dumps(report))
                self.powershell(prefix+"$rejected=$false;try{"+call+"}catch{$rejected=$true};if(-not $rejected){throw 'missing witness admitted'}")

    def test_saved_nonpass_report_is_rejected_without_claiming_copy_unavailable(self):
        prefix = "$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('"+str(SCRIPT)+"',[ref]$t,[ref]$e);$f=$ast.Find({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Save-ProofReports'},$true);Invoke-Expression $f.Extent.Text;function Set-ProofPhase{};$proofRunner='known';$proofOutput='unused';$Revision='a'*40;$proofCleanupErrors=[Collections.Generic.List[string]]::new();$script:proofReportsSaved=$false;"
        self.powershell(prefix+"function Invoke-ProofDocker{};function Assert-ReplicaReport{throw 'Readable acceptance nonPASS'};$script:proofAcceptedMode=$true;$script:proofScopedVerified=$true;$script:proofFullVerified=$true;Save-ProofReports;if(-not $proofReportsSaved -or ($proofCleanupErrors -join ',') -ne 'REPORT_REJECTED' -or $proofAcceptedMode -or $proofScopedVerified -or $proofFullVerified -or $proofFinancialVerified){throw 'saved nonPASS misclassified or promoted'}")
        self.powershell(prefix+"function Invoke-ProofDocker{throw 'copy unavailable'};function Assert-ReplicaReport{throw 'must not validate missing copy'};Save-ProofReports;if($proofReportsSaved -or ($proofCleanupErrors -join ',') -ne 'REPORTS_UNAVAILABLE'){throw 'copy failure misclassified'}")


if __name__ == '__main__':
    unittest.main()
