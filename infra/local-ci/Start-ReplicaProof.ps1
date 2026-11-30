#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
    [Parameter(Mandatory)][ValidatePattern('^armoney-replica-proof-[a-f0-9]{32}$')][string]$Project,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Full','LegacyAvailable','Financial')][string]$Mode = 'Full',
    [ValidateRange(1, 240)][int]$MaximumMinutes = 180
)
$ErrorActionPreference = 'Stop'
if ($env:DOCKER_HOST -or $env:DOCKER_CONTEXT) { throw 'Ambient Docker routing is forbidden.' }
$proofRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$proofTop = (& git -C $proofRoot rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0 -or [IO.Path]::GetFullPath($proofTop) -ne $proofRoot) { throw 'Canonical repository root required.' }
$proofOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $proofOutput) { throw 'Output must be a new directory; overwriting is forbidden.' }
if ($proofOutput.StartsWith($proofRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or $proofOutput -eq $proofRoot) { throw 'Output must be outside the checkout.' }
$proofHead = (& git -C $proofRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $proofHead -ne $Revision) { throw 'Exact committed HEAD required.' }
& git -C $proofRoot diff --quiet HEAD --
if ($LASTEXITCODE -ne 0) { throw 'Tracked changes must be committed; untracked files are never bundled.' }
$proofDirty = (& git -C $proofRoot status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $proofDirty) { throw 'Clean committed source required including untracked files.' }
function Assert-ProofCanonicalInputs {
    param([string]$Root, [string]$ExecutedController)
    foreach ($relative in @('infra/local-ci/Start-ReplicaProof.ps1', 'infra/local-ci/compose.replica-proof.yaml')) {
        $path = Join-Path $Root $relative
        $raw = (& git -C $Root hash-object --no-filters -- $path).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'Canonical proof input unavailable.' }
        $expected = (& git -C $Root rev-parse ('HEAD:' + $relative)).Trim()
        if ($LASTEXITCODE -ne 0 -or $raw -ne $expected) { throw 'Canonical LF proof checkout required; input bytes differ from HEAD.' }
    }
    $sourceController = Join-Path $Root 'infra/local-ci/Start-ReplicaProof.ps1'
    if ((Get-FileHash -LiteralPath $ExecutedController -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $sourceController -Algorithm SHA256).Hash) {
        throw 'Executed controller differs from canonical source.'
    }
}
Assert-ProofCanonicalInputs -Root $proofRoot -ExecutedController $PSCommandPath
$proofDeadline = [DateTime]::UtcNow.AddMinutes($MaximumMinutes)
$proofOwned = $false
$proofDaemon = $null
$proofRunner = $null
$proofFailure = $null
$proofRunnerExitCode = $null
$proofResources = @{}
$proofComposePath = Join-Path $PSScriptRoot 'compose.replica-proof.yaml'
$proofComposeSha = (Get-FileHash -LiteralPath $proofComposePath -Algorithm SHA256).Hash
$proofDaemonImage = $null
$proofCleanupErrors = [Collections.Generic.List[string]]::new()
$proofReportsSaved = $false
$proofFinancialVerified = $false
$proofFullVerified = $false
$proofScopedVerified = $false
$proofAcceptedMode = $false
$proofPhase = 'PREFLIGHT'
$proofLastDockerFailure = $null
$proofOriginalDiagnostic = $null
$proofOldProject = $env:REPLICA_PROOF_PROJECT
$proofOldRevision = $env:REPLICA_PROOF_REVISION
$proofOldArchiveHash = $env:REPLICA_PROOF_SOURCE_ARCHIVE_SHA256
$proofOldMode = $env:REPLICA_PROOF_MODE
$proofCanonicalArchiveHash = $null
$env:REPLICA_PROOF_PROJECT = $Project
$env:REPLICA_PROOF_REVISION = $Revision
$env:REPLICA_PROOF_MODE = @{ Full='full'; LegacyAvailable='available'; Financial='financial' }[$Mode]
$proofCompose = @('compose', '--project-name', $Project, '--env-file', (Join-Path $proofOutput 'empty.env'), '-f', (Join-Path $PSScriptRoot 'compose.replica-proof.yaml'))

function Set-ProofPhase {
    param([ValidateSet('PREFLIGHT','SOURCE_BUNDLE','DEPENDENCY_INSPECT','ARCHIVE_SAVE','DAEMON_CREATE','DAEMON_START','INNER_READY','ARCHIVE_COPY','ARCHIVE_LOAD','PULL_POSTGRES','PULL_PYTHON','PULL_NETADMIN','PULL_JRE','PULL_DOTNET_SDK','PULL_DOTNET_RUNTIME','PULL_PGVECTOR','PULL_REDIS','PULL_CADDY','PULL_KAFKA','PULL_GRADLE','PULL_KEYCLOAK','RUNNER_CREATE','BUNDLE_COPY','RUNNER_START','ACCEPTANCE','REPORT_COPY','CLEANUP')][string]$Phase)
    $script:proofPhase = $Phase
    Write-Host "Replica process proof phase: $Phase"
}
function Stop-ProofDockerFailure {
    param([string]$Operation, [int]$ExitCode, [string]$PrivateStderr)
    $verb = if ($Operation -in @('compose','container','volume','network','image','start','exec','cp','inspect','stop','rm')) { $Operation } else { 'OTHER' }
    $category = 'UNKNOWN'
    foreach ($item in @(@('TLS','(?i)x509|certificate|tls handshake'), @('NETWORK','(?i)connection refused|network is unreachable|no such host|timeout|timed out|unexpected EOF'), @('MANIFEST','(?i)manifest unknown|no matching manifest|not found'), @('ARCHIVE','(?i)invalid tar|archive|invalid checksum|unexpected end'), @('SOCKET','(?i)cannot connect to the docker daemon|docker.sock|is the docker daemon running'), @('PERMISSION','(?i)permission denied|access is denied|operation not permitted'))) {
        if ($PrivateStderr -match $item[1]) { $category = $item[0]; break }
    }
    $script:proofLastDockerFailure = @{ phase=$proofPhase; operation=$verb; exitCode=$ExitCode; category=$category }
    $errorObject = [InvalidOperationException]::new('Proof Docker operation failed; raw diagnostics withheld.')
    $errorObject.Data['ProofDiagnostic'] = $proofLastDockerFailure.Clone()
    throw $errorObject
}
function Assert-ProofArchive {
    param([string]$ArchivePath, [string]$DaemonId)
    $expectedBytes = (Get-Item -LiteralPath $ArchivePath).Length
    $expectedHash = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualBytes = Invoke-ProofDocker -Arguments @('exec', $DaemonId, 'stat', '-c', '%s', '/work/dependencies.tar')
    $actualHash = Invoke-ProofDocker -Arguments @('exec', $DaemonId, 'sha256sum', '/work/dependencies.tar')
    if ($actualBytes -notmatch '^[0-9]+$' -or [long]$actualBytes -ne $expectedBytes -or $actualHash -notmatch '^([a-f0-9]{64})  /work/dependencies\.tar$' -or $Matches[1] -ne $expectedHash) { throw 'Copied public image archive verification failed.' }
}
function Assert-ReplicaReport {
    param([string]$Directory, [string]$ExpectedRevision)
    $files=@(Get-ChildItem -LiteralPath $Directory -File -Filter 'result.json')
    if($files.Count -ne 1 -or $files[0].Length -gt 262144 -or ($files[0].Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Exact replica report required.'}
    $report=Get-Content -LiteralPath $files[0].FullName -Raw|ConvertFrom-Json
    $requested=@{ Full='full'; LegacyAvailable='available'; Financial='financial' }[$Mode]
    if($report.schema_version -ne 1 -or $report.mode -ne $requested -or $report.qa.mode -ne $requested -or $report.source_revision -ne $ExpectedRevision -or $report.source_archive_sha256 -ne $proofCanonicalArchiveHash -or $report.cleanup_verified -isnot [bool] -or -not $report.cleanup_verified -or $report.normal_publish_fixture_absent -isnot [bool] -or -not $report.normal_publish_fixture_absent){throw 'Replica source proof incomplete.'}
    if($report.capabilities.legacy_public_financial -isnot [bool] -or -not $report.capabilities.legacy_public_financial -or $report.capabilities.managed_sso -isnot [bool]){throw 'Replica capability type differs.'}
    if($requested -eq 'full') {
        if(-not $report.capabilities.managed_sso -or $report.sso_state -ne 'genuine_authority_prepared'){throw 'Full requires genuine managed authority.'}
        $phases=@('sso_ready','controller_ready','managed_sender','managed_recipient','migration_delivery','decision_primary')
        $phaseRoles=@(@('sso-service'),@('production-controller'),@('auth-service','auth-b'),@('auth-service','auth-b'),@('auth-service','auth-b','production-controller'),@('auth-service'))
        if(@($report.managed_phase_evidence).Count -ne 6){throw 'Managed phase evidence incomplete.'}
        for($index=0;$index -lt 6;$index++) {
            $phase=$report.managed_phase_evidence[$index]
            if(($phase.PSObject.Properties.Name|Sort-Object|ConvertTo-Json -Compress) -ne (@('phase','model_sha256','retired_ids','replacement_ids')|Sort-Object|ConvertTo-Json -Compress) -or $phase.phase -ne $phases[$index] -or $phase.model_sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Managed phase shape/order differs.'}
            foreach($field in @('retired_ids','replacement_ids')) {
                if(($phase.$field.PSObject.Properties.Name|Sort-Object|ConvertTo-Json -Compress) -ne ($phaseRoles[$index]|Sort-Object|ConvertTo-Json -Compress)){throw 'Managed phase role differs.'}
                foreach($role in $phaseRoles[$index]){if($phase.$field.$role -cnotmatch '^[a-f0-9]{64}$'){throw 'Managed phase identity invalid.'}}
            }
            foreach($role in $phaseRoles[$index]){if($phase.retired_ids.$role -eq $phase.replacement_ids.$role){throw 'Managed phase identity was not replaced.'}}
        }
    } elseif($report.capabilities.managed_sso -or $report.sso_state -ne 'created'){throw 'Scoped managed SSO must remain unclaimed.'}
    if($report.probe_exit_code -ne 0 -or $null -eq $report.probe_exit_code){throw 'Actual admitted probe did not exit successfully.'}
    if($report.qa.schema_version -ne 1 -or $report.qa.source_revision -ne $ExpectedRevision -or $report.qa.source_archive_sha256 -ne $proofCanonicalArchiveHash -or $report.qa.cancelled -isnot [bool] -or $report.qa.cancelled){throw 'Nested QA source or interruption differs.'}
    $cases=@('financial-failover','replica-eligibility','shared-auth-quota','assistant-owner-quota','redis-owner-capacity','redis-uncertainty','drain-and-origin','purpose-isolation')
    if(@($report.qa.cases.PSObject.Properties|Where-Object{$_}).Count -ne $cases.Count){throw 'QA case matrix differs.'}
    if($requested -eq 'full') {
        if($report.result -ne 'passed' -or $report.full_verified -isnot [bool] -or -not $report.full_verified -or $report.qa.verified -isnot [bool] -or -not $report.qa.verified){throw 'Replica full phase incomplete.'}
        foreach($flag in @('full_verified','managed_sso_verified')){if($report.qa.$flag -isnot [bool] -or -not $report.qa.$flag){throw 'Full QA authority flag incomplete.'}}
        if($report.qa.scope -ne 'same_topology_managed_replicas_all_eight_runtime_cases' -or ($report.qa.required_cases|ConvertTo-Json -Compress) -ne ($cases|ConvertTo-Json -Compress) -or $report.qa.whole_issue_34_verified -isnot [bool] -or $report.qa.whole_issue_34_verified){throw 'Full QA scope differs.'}
        foreach($case in $cases){if($report.qa.cases.$case -ne 'PASS'){throw 'Replica mandatory case not passed.'}}
        $script:proofFullVerified=$true
    } else {
        $required=if($requested -eq 'available'){@($cases|Where-Object{$_ -ne 'purpose-isolation'})}else{@('financial-failover')}
        if($report.result -ne 'passed_scoped' -or $report.scoped_verified -isnot [bool] -or -not $report.scoped_verified -or $report.qa.scoped_verified -isnot [bool] -or -not $report.qa.scoped_verified){throw 'Replica scoped phase incomplete.'}
        foreach($flag in @('verified','full_verified','whole_issue_34_verified','managed_sso_verified')){if($report.qa.$flag -isnot [bool] -or $report.qa.$flag){throw 'Scoped evidence promoted a full claim.'}}
        foreach($flag in @('verified','full_verified','whole_issue_34_complete')){if($report.$flag -isnot [bool] -or $report.$flag){throw 'Scoped builder receipt promoted a full claim.'}}
        if(($report.qa.required_cases|ConvertTo-Json -Compress) -ne ($required|ConvertTo-Json -Compress)){throw 'Scoped required cases differ.'}
        if(($report.required_cases|ConvertTo-Json -Compress) -ne ($required|ConvertTo-Json -Compress)){throw 'Builder scoped cases differ.'}
        $expectedLegacy=($requested -eq 'available')
        if($report.qa.legacy_scope_verified -isnot [bool] -or $report.qa.legacy_scope_verified -ne $expectedLegacy -or $report.legacy_scope_verified -isnot [bool] -or $report.legacy_scope_verified -ne $expectedLegacy){throw 'Legacy scope flag differs.'}
        foreach($case in $cases){$expected=if($case -in $required){'PASS_SCOPED'}else{'NOT_RUN'};if($report.qa.cases.$case -ne $expected){throw 'Scoped case witness incomplete.'}}
        $script:proofScopedVerified=$true
    }
    $script:proofAcceptedMode=$true
}

function Invoke-ProofDocker {
    param([string[]]$Arguments, [int]$Seconds = 120, [switch]$Cleanup)
    if ($Arguments[0] -eq 'compose') { Assert-ProofComposeFrozen }
    if ($Arguments[0] -in @('start', 'exec', 'cp')) {
        foreach ($argument in $Arguments) {
            if ($argument -match '^([a-f0-9]{64})(?::/|$)') {
                $targetId = $Matches[1]
                $role = if ($targetId -eq $proofDaemon) { 'daemon' } elseif ($targetId -eq $proofRunner) { 'runner' } else { throw 'Unrecorded proof operation target.' }
                $target = @(Invoke-ProofDocker -Arguments @('container', 'inspect', $targetId) -Cleanup | ConvertFrom-Json)[0]
                Assert-ProofShape -Row $target -Role $role
            }
        }
    }
    $remaining = [int]($proofDeadline - [DateTime]::UtcNow).TotalSeconds
    if (-not $Cleanup -and $remaining -le 0) { throw 'Proof lifetime expired.' }
    if (-not $Cleanup) { $Seconds = [Math]::Min($Seconds, $remaining) }
    $info = [Diagnostics.ProcessStartInfo]::new('docker')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($arg in (@('--context', 'desktop-linux') + $Arguments)) { $info.ArgumentList.Add($arg) }
    $process = [Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($Seconds * 1000)) { $process.Kill($true); Stop-ProofDockerFailure -Operation $Arguments[0] -ExitCode -1 -PrivateStderr 'timed out' }
    $privateError = $stderr.GetAwaiter().GetResult()
    if ($process.ExitCode -ne 0) { Stop-ProofDockerFailure -Operation $Arguments[0] -ExitCode $process.ExitCode -PrivateStderr $privateError }
    return $stdout.GetAwaiter().GetResult().Trim()
}
function Assert-ProofComposeFrozen {
    if ((Get-FileHash -LiteralPath $proofComposePath -Algorithm SHA256).Hash -ne $proofComposeSha) { throw 'Reviewed Compose bytes changed.' }
}
function Assert-ProofShape {
    param($Row, [string]$Role)
    Assert-ProofComposeFrozen
    $hostConfig = $Row.HostConfig
    $expectedImage = if ($Role -eq 'daemon') { $proofDaemonImage } else { 'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460' }
    if (-not $expectedImage -or $Row.Image -ne $expectedImage -or [bool]$hostConfig.Privileged -ne ($Role -eq 'daemon')) { throw 'Proof image or privilege shape rejected.' }
    foreach ($field in @('Devices', 'DeviceRequests', 'VolumesFrom', 'CapAdd')) { if (@($hostConfig.$field | Where-Object { $_ }).Count) { throw 'Proof device/capability inheritance rejected.' } }
    foreach ($field in @('PidMode', 'UTSMode', 'UsernsMode')) { if ($hostConfig.$field) { throw 'Proof host namespace rejected.' } }
    if ($hostConfig.IpcMode -and $hostConfig.IpcMode -ne 'private') { throw 'Proof IPC namespace rejected.' }
    if ($hostConfig.PublishAllPorts -or @($hostConfig.PortBindings.PSObject.Properties | Where-Object { $_ }).Count) { throw 'Proof published ports rejected.' }
    foreach ($port in @($Row.NetworkSettings.Ports.PSObject.Properties | Where-Object { $_ })) { if (@($port.Value | Where-Object { $_ }).Count) { throw 'Proof published endpoint rejected.' } }
    $targets = if ($Role -eq 'daemon') { @{ '/var/lib/docker'='proof-data'; '/run/inner-docker'='proof-socket'; '/work'='proof-workspace'; '/artifacts'='proof-artifacts' } } else { @{ '/run/inner-docker'='proof-socket'; '/work'='proof-workspace'; '/artifacts'='proof-artifacts' } }
    $volumes = @{}
    foreach ($volume in @(Read-ProofRows 'volume')) { $volumes[$volume.Name] = $volume }
    if (@($Row.Mounts).Count -ne $targets.Count -or @($Row.Mounts.Destination | Select-Object -Unique).Count -ne $targets.Count) { throw 'Proof mount count rejected.' }
    foreach ($mount in $Row.Mounts) {
        $suffix = $targets[$mount.Destination]
        $name = "${Project}_$suffix"
        $volume = $volumes[$name]
        if (-not $suffix -or -not $volume -or $volume.Labels.'io.armoney.replica-proof' -ne $Project -or $volume.Driver -ne 'local' -or $volume.Scope -ne 'local' -or @($volume.Options.PSObject.Properties | Where-Object { $_ }).Count -or $mount.Type -ne 'volume' -or $mount.Name -ne $name -or $mount.Source -ne $volume.Mountpoint -or -not $mount.RW) { throw 'Proof host/foreign mount rejected.' }
    }
    foreach ($bind in @($hostConfig.Binds | Where-Object { $_ })) {
        $allowed = $false
        foreach ($target in $targets.Keys) { if ($bind -eq "${Project}_$($targets[$target]):${target}:rw" -or $bind -eq "${Project}_$($targets[$target]):${target}") { $allowed = $true } }
        if (-not $allowed) { throw 'Proof host bind rejected.' }
    }
    if ($Role -eq 'daemon') {
        if ($hostConfig.NetworkMode -ne "${Project}_default" -or @($Row.NetworkSettings.Networks.PSObject.Properties | Where-Object { $_ }).Count -ne 1 -or -not $Row.NetworkSettings.Networks."${Project}_default") { throw 'Proof daemon network rejected.' }
        $networks = @(Read-ProofRows 'network')
        if ($networks.Count -ne 1 -or $networks[0].Name -ne "${Project}_default" -or $networks[0].Driver -ne 'bridge' -or $networks[0].Scope -ne 'local' -or $networks[0].Labels.'io.armoney.replica-proof' -ne $Project) { throw 'Proof network driver rejected.' }
        $expected = @('dockerd', '--host=unix:///run/inner-docker/docker.sock', "--label=io.armoney.replica-proof=$Project", '--storage-driver=overlay2')
        if (($Row.Config.Cmd | ConvertTo-Json -Compress) -ne ($expected | ConvertTo-Json -Compress)) { throw 'Proof daemon command rejected.' }
    } else {
        if (-not $proofDaemon -or $hostConfig.NetworkMode -ne "container:$proofDaemon") { throw 'Proof runner network target rejected.' }
        if (($Row.Config.Entrypoint | ConvertTo-Json -Compress) -ne (@('/bin/bash') | ConvertTo-Json -Compress)) { throw 'Proof runner entrypoint rejected.' }
        $sourceText=Get-Content -LiteralPath $proofComposePath -Raw
        if($sourceText -notmatch "(?m)^\s+command: \[-lc, '(?<runner>[^\r\n]+)'\]\r?$" ){throw 'Frozen runner command unavailable.'}
        $expectedRunner=@('-lc',$Matches['runner'].Replace('$$','$'))
        if(($Row.Config.Cmd|ConvertTo-Json -Compress) -ne ($expectedRunner|ConvertTo-Json -Compress)){throw 'Proof runner command differs from reviewed source.'}
    }
}
function Read-ProofRows {
    param([string]$Kind)
    $listArguments = @($Kind, 'ls', '-q', '--filter', "label=com.docker.compose.project=$Project")
    if ($Kind -eq 'container') { $listArguments = @($Kind, 'ls', '-aq', '--filter', "label=com.docker.compose.project=$Project") }
    $ids = Invoke-ProofDocker -Arguments $listArguments -Cleanup
    if (-not $ids) { return @() }
    return @((Invoke-ProofDocker -Arguments (@($Kind, 'inspect') + @($ids -split '\r?\n')) -Cleanup | ConvertFrom-Json))
}
function Assert-ProofCollisionFree {
    foreach ($kind in @('container', 'volume', 'network')) {
        $listArguments = @($kind, 'ls', '--format', '{{json .}}')
        if ($kind -eq 'container') { $listArguments = @($kind, 'ls', '-a', '--format', '{{json .}}') }
        $rows = Invoke-ProofDocker -Arguments $listArguments
        foreach ($line in @($rows -split '\r?\n' | Where-Object { $_ })) {
            $row = $line | ConvertFrom-Json
            if (($row.Names -like "$Project*") -or ($row.Name -like "$Project*") -or ($row.Labels -like "*com.docker.compose.project=$Project*")) { throw 'Proof project collision; no resources adopted.' }
        }
    }
}
function Capture-ProofInventory {
    param([switch]$OwnershipOnly)
    # Only the two exact roles in this fresh, collision-checked project may be
    # recovered after a partial create. Existing recorded identities never change.
    foreach ($row in @(Read-ProofRows 'container')) {
        $role = $row.Config.Labels.'com.docker.compose.service'
        if ($role -notin @('daemon', 'runner') -or $row.Config.Labels.'io.armoney.replica-proof' -ne $Project -or $row.Name -ne "/${Project}-${role}-1" -or $row.Id -notmatch '^[a-f0-9]{64}$') { throw 'Unknown proof container; inventory refused.' }
        $known = if ($role -eq 'daemon') { $script:proofDaemon } else { $script:proofRunner }
        if ($known -and $known -ne $row.Id) { throw 'Proof container identity changed.' }
        if ($role -eq 'daemon') { $script:proofDaemon = $row.Id } else { $script:proofRunner = $row.Id }
        if (-not $OwnershipOnly) { Assert-ProofShape -Row $row -Role $role }
    }
    foreach ($kind in @('volume', 'network')) {
        $names = if ($kind -eq 'volume') { @('proof-data', 'proof-socket', 'proof-workspace', 'proof-artifacts') | ForEach-Object { "${Project}_$_" } } else { @("${Project}_default") }
        foreach ($row in @(Read-ProofRows $kind)) {
            if ($row.Name -notin $names -or $row.Labels.'io.armoney.replica-proof' -ne $Project) { throw 'Unknown proof resource; inventory refused.' }
            $known = $proofResources[$row.Name]
            if ($known -and ($known.id -ne $row.Id -or $known.created -ne $row.CreatedAt)) { throw 'Proof resource identity changed.' }
            $proofResources[$row.Name] = @{ kind=$kind; id=$row.Id; created=$row.CreatedAt }
        }
    }
}
function Save-ProofReports {
    Set-ProofPhase 'REPORT_COPY'
    try {
        Invoke-ProofDocker -Arguments @('cp', "${proofRunner}:/artifacts/replicas", (Join-Path $proofOutput 'reports')) -Seconds 120 -Cleanup | Out-Null
        $script:proofReportsSaved = $true
    } catch { $proofCleanupErrors.Add('REPORTS_UNAVAILABLE'); return }
    # A copied report can truthfully describe failed acceptance. Keep that evidence
    # distinct from a failed copy; rejection still prevents every success claim.
    try {
        Assert-ReplicaReport -Directory (Join-Path $proofOutput 'reports') -ExpectedRevision $Revision
        $script:proofFinancialVerified = $proofFullVerified
    } catch {
        $script:proofAcceptedMode = $false
        $script:proofScopedVerified = $false
        $script:proofFullVerified = $false
        $script:proofFinancialVerified = $false
        $proofCleanupErrors.Add('REPORT_REJECTED')
    }
}
function Invoke-ProofCleanup {
    Set-ProofPhase 'CLEANUP'
    try { Capture-ProofInventory -OwnershipOnly } catch { $proofCleanupErrors.Add('INVENTORY_REFUSED'); return }
    if ($proofRunner) {
        try { Invoke-ProofDocker -Arguments @('stop', '--time', '65', $proofRunner) -Seconds 80 -Cleanup | Out-Null } catch { $proofCleanupErrors.Add('RUNNER_STOP_FAILED') }
        Save-ProofReports
    } else { $proofCleanupErrors.Add('REPORTS_UNAVAILABLE') }
    Set-ProofPhase 'CLEANUP'
    if ($proofDaemon) {
        try { Invoke-ProofDocker -Arguments @('stop', '--time', '15', $proofDaemon) -Seconds 30 -Cleanup | Out-Null } catch { $proofCleanupErrors.Add('DAEMON_STOP_FAILED') }
    }
    # Re-admit identities after report collection; report failure never skips this.
    try { Capture-ProofInventory -OwnershipOnly } catch { $proofCleanupErrors.Add('INVENTORY_REFUSED'); return }
    foreach ($id in @($proofRunner, $proofDaemon) | Where-Object { $_ }) {
        try { Invoke-ProofDocker -Arguments @('rm', $id) -Cleanup | Out-Null } catch { $proofCleanupErrors.Add('CONTAINER_REMOVE_FAILED') }
    }
    foreach ($kind in @('volume', 'network')) {
        foreach ($entry in @($proofResources.GetEnumerator() | Where-Object { $_.Value.kind -eq $kind })) {
            try { Invoke-ProofDocker -Arguments @($kind, 'rm', $entry.Key) -Cleanup | Out-Null } catch { $proofCleanupErrors.Add('RESOURCE_REMOVE_FAILED') }
        }
    }
}

try {
    # No generated source, untracked files, credentials or home caches enter this bundle.
    New-Item -ItemType Directory -Path $proofOutput | Out-Null
    [IO.File]::WriteAllText((Join-Path $proofOutput 'empty.env'), '')
    Assert-ProofCollisionFree
    Set-ProofPhase 'SOURCE_BUNDLE'
    $proofBundle = Join-Path $proofOutput 'source.bundle'
    & git -C $proofRoot bundle create $proofBundle HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Committed source bundle failed.' }
    $proofCanonicalArchive = Join-Path $proofOutput 'source.tar'
    & git -C $proofRoot -c core.autocrlf=false -c core.eol=lf archive --format=tar --output=$proofCanonicalArchive HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Canonical committed source archive failed.' }
    $proofCanonicalArchiveHash = (Get-FileHash -LiteralPath $proofCanonicalArchive -Algorithm SHA256).Hash.ToLowerInvariant()
    $env:REPLICA_PROOF_SOURCE_ARCHIVE_SHA256 = $proofCanonicalArchiveHash
    $pins = @(
        'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
        'python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e',
        'docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0',
        'eclipse-temurin@sha256:ccbad9e7cb84c27092b12c40a4143e5733e050db9c3784d84f632dcf423fb2ef',
        'mcr.microsoft.com/dotnet/sdk:10.0@sha256:e70cdb7f80b0348f5cb85f19a8f670fca061f033d57eed12fa003d58b0e06317',
        'mcr.microsoft.com/dotnet/aspnet:10.0@sha256:222759b391a1aaf241166672c8f99b2d4ada452e7b5319f3c6e8f265a37b5ad4',
        'pgvector/pgvector:pg17@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d',
        'redis@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3',
        'caddy@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b',
        'apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837',
        'gradle@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7',
        'quay.io/keycloak/keycloak:26.7.4@sha256:82a77884f3af238beab1e7afd63b5f530e1b5c0590bd7aa60b40a40463e29b2c'
    )
    Set-ProofPhase 'DEPENDENCY_INSPECT'
    foreach ($pin in $pins) {
        $row = @(Invoke-ProofDocker -Arguments @('image', 'inspect', $pin) | ConvertFrom-Json)[0]
        if ($row.Os -ne 'linux' -or $row.Architecture -ne 'amd64' -or $row.RepoDigests -notcontains ($pin -replace ':[^/@]+@', '@')) { throw 'Preprovisioned immutable dependency rejected.' }
        if ($pin -eq 'docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0') { $proofDaemonImage = $row.Id }
    }
    $runnerImage = 'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460'
    $row = @(Invoke-ProofDocker -Arguments @('image', 'inspect', $runnerImage) | ConvertFrom-Json)[0]
    if ($row.Id -ne $runnerImage -or $row.Os -ne 'linux' -or $row.Architecture -ne 'amd64') { throw 'Runner identity differs.' }
    $imageArchive = Join-Path $proofOutput 'dependencies.tar'
    Set-ProofPhase 'ARCHIVE_SAVE'
    Invoke-ProofDocker -Arguments (@('image', 'save', '--output', $imageArchive) + $pins) -Seconds 1200 | Out-Null
    $proofOwned = $true
    Set-ProofPhase 'DAEMON_CREATE'
    Invoke-ProofDocker -Arguments ($proofCompose + @('create', '--no-build', 'daemon')) -Seconds 240 | Out-Null
    Capture-ProofInventory
    if ($proofDaemon -notmatch '^[a-f0-9]{64}$') { throw 'Daemon container identity unavailable.' }
    Set-ProofPhase 'DAEMON_START'
    Invoke-ProofDocker -Arguments @('start', $proofDaemon) | Out-Null
    Set-ProofPhase 'INNER_READY'
    $daemonReady = $false
    for ($attempt = 0; $attempt -lt 36; $attempt++) {
        try { Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'info') | Out-Null; $daemonReady = $true; break } catch { Start-Sleep -Seconds 5 }
    }
    if (-not $daemonReady) { throw 'Owned daemon did not become ready.' }
    $inner = Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'info', '--format', '{{json .}}') | ConvertFrom-Json
    if (-not $inner.ID -or $inner.Containers -ne 0 -or $inner.Labels -notcontains "io.armoney.replica-proof=$Project") { throw 'Fresh owned inner daemon required.' }
    Set-ProofPhase 'ARCHIVE_COPY'
    Invoke-ProofDocker -Arguments @('cp', $imageArchive, "${proofDaemon}:/work/dependencies.tar") -Seconds 1200 | Out-Null
    Assert-ProofArchive -ArchivePath $imageArchive -DaemonId $proofDaemon
    Set-ProofPhase 'ARCHIVE_LOAD'
    Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'load', '--input', '/work/dependencies.tar') -Seconds 1200 | Out-Null
    foreach ($pin in $pins) {
        $innerImage = $null
        try { $innerImage = @(Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'image', 'inspect', $pin) | ConvertFrom-Json)[0] } catch { }
        $expectedDigest = $pin -replace ':[^/@]+@', '@'
        if (-not $innerImage -or $innerImage.RepoDigests -notcontains $expectedDigest) {
            $pullPhase = if ($pin.StartsWith('postgres@')) { 'PULL_POSTGRES' } elseif ($pin.StartsWith('python@')) { 'PULL_PYTHON' } elseif ($pin.StartsWith('docker@')) { 'PULL_NETADMIN' } elseif ($pin.StartsWith('eclipse-temurin@')) { 'PULL_JRE' } elseif ($pin.StartsWith('mcr.microsoft.com/dotnet/sdk:')) { 'PULL_DOTNET_SDK' } elseif ($pin.StartsWith('mcr.microsoft.com/dotnet/aspnet:')) { 'PULL_DOTNET_RUNTIME' } elseif ($pin.StartsWith('pgvector/')) { 'PULL_PGVECTOR' } elseif ($pin.StartsWith('redis@')) { 'PULL_REDIS' } elseif ($pin.StartsWith('caddy@')) { 'PULL_CADDY' } elseif ($pin.StartsWith('apache/kafka:')) { 'PULL_KAFKA' } elseif ($pin.StartsWith('gradle@')) { 'PULL_GRADLE' } elseif ($pin.StartsWith('quay.io/keycloak/')) { 'PULL_KEYCLOAK' } else { throw 'Unreviewed dependency role.' }
            Set-ProofPhase $pullPhase
            # Save/load may omit repository-digest metadata. Restore it only by
            # the approved immutable reference inside this verified fresh daemon.
            Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'pull', '--quiet', $pin) -Seconds 1200 | Out-Null
            $innerImage = @(Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'image', 'inspect', $pin) | ConvertFrom-Json)[0]
        }
        if ($innerImage.RepoDigests -notcontains $expectedDigest -or $innerImage.Os -ne 'linux' -or $innerImage.Architecture -ne 'amd64') { throw 'Inner immutable dependency admission failed.' }
    }
    Set-ProofPhase 'RUNNER_CREATE'
    Invoke-ProofDocker -Arguments ($proofCompose + @('create', '--no-build', 'runner')) | Out-Null
    Capture-ProofInventory
    if ($proofRunner -notmatch '^[a-f0-9]{64}$') { throw 'Runner container identity unavailable.' }
    Set-ProofPhase 'BUNDLE_COPY'
    Invoke-ProofDocker -Arguments @('cp', $proofBundle, "${proofRunner}:/work/source.bundle") | Out-Null
    foreach ($kind in @('volume', 'network')) {
        $expectedNames = if ($kind -eq 'volume') { @('proof-data', 'proof-socket', 'proof-workspace', 'proof-artifacts') | ForEach-Object { "${Project}_$_" } } else { @("${Project}_default") }
        $resources = @(Read-ProofRows $kind)
        if ($resources.Count -ne $expectedNames.Count) { throw 'Proof resource inventory differs.' }
        foreach ($resource in $resources) {
            if ($resource.Name -notin $expectedNames -or $resource.Labels.'io.armoney.replica-proof' -ne $Project) { throw 'Unexpected proof resource; not adopted.' }
            $proofResources[$resource.Name] = @{ kind=$kind; id=$resource.Id; created=$resource.CreatedAt }
        }
    }
    @{ project=$Project; revision=$Revision; canonicalSourceSha256=$proofCanonicalArchiveHash; composeSha256=$proofComposeSha; controllerSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; bundleSha256=(Get-FileHash -LiteralPath $proofBundle -Algorithm SHA256).Hash; daemonContainer=$proofDaemon; runnerContainer=$proofRunner; innerDaemon=$inner.ID; githubCiGreen=$false; resources=$proofResources } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $proofOutput 'custody.json')
    Set-ProofPhase 'RUNNER_START'
    Invoke-ProofDocker -Arguments @('start', $proofRunner) | Out-Null
    Set-ProofPhase 'ACCEPTANCE'
    while ($true) {
        $state = Invoke-ProofDocker -Arguments @('inspect', '--format', '{{json .State}}', $proofRunner) | ConvertFrom-Json
        if (-not $state.Running) { $proofRunnerExitCode = $state.ExitCode; if ($state.ExitCode -ne 0) { throw 'Manual Replica process proof failed; inspect sanitized reports.' }; break }
        Start-Sleep -Seconds 5
    }
} catch {
    $proofFailure = $_
    $proofOriginalDiagnostic = if ($_.Exception.Data.Contains('ProofDiagnostic')) { $_.Exception.Data['ProofDiagnostic'] } else { @{ phase=$proofPhase; operation='OTHER'; exitCode=$null; category='GUARD_OR_CONTROLLER' } }
}
finally {
    if ($proofOwned) {
        Invoke-ProofCleanup
    }
    if (Test-Path -LiteralPath $proofOutput -PathType Container) {
        @{ project=$Project; revision=$Revision; originalFailure=[bool]$proofFailure; failureMetadata=$proofOriginalDiagnostic; lastPhase=$proofPhase; lastDockerFailure=$proofLastDockerFailure; canonicalSourceSha256=$proofCanonicalArchiveHash; composeSha256=$proofComposeSha; runnerExitCode=$proofRunnerExitCode; reportsSaved=$proofReportsSaved; mode=$Mode; scopedVerified=($null -eq $proofFailure -and $proofScopedVerified -and $proofReportsSaved -and $proofCleanupErrors.Count -eq 0); fullVerified=($null -eq $proofFailure -and $proofFullVerified -and $proofReportsSaved -and $proofCleanupErrors.Count -eq 0); modeSucceeded=($null -eq $proofFailure -and $proofReportsSaved -and $proofAcceptedMode -and $proofCleanupErrors.Count -eq 0); financialVerified=$proofFinancialVerified; cleanupErrors=@($proofCleanupErrors); daemonContainer=$proofDaemon; runnerContainer=$proofRunner; resources=$proofResources; verified=($null -eq $proofFailure -and $proofReportsSaved -and $proofFinancialVerified -and $proofCleanupErrors.Count -eq 0); githubCiGreen=$false } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $proofOutput 'cleanup-receipt.json')
    }
    $env:REPLICA_PROOF_PROJECT = $proofOldProject
    $env:REPLICA_PROOF_REVISION = $proofOldRevision
    $env:REPLICA_PROOF_SOURCE_ARCHIVE_SHA256 = $proofOldArchiveHash
    $env:REPLICA_PROOF_MODE = $proofOldMode
}
if ($proofFailure) { throw $proofFailure }
if (-not $proofReportsSaved -or -not $proofAcceptedMode -or $proofCleanupErrors.Count) { throw 'Manual proof incomplete; see sanitized cleanup receipt.' }
Write-Host "Manual replica $Mode evidence finished; full verification and GitHub CI remain separate."
