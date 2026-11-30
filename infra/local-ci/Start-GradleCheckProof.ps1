#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
    [Parameter(Mandatory)][ValidatePattern('^armoney-gradle-check-proof-[a-f0-9]{32}$')][string]$Project,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Full','AuthMigration')][string]$Mode = 'Full',
    [ValidateRange(1, 180)][int]$MaximumMinutes = 180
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
if ($LASTEXITCODE -ne 0 -or $proofDirty) { throw 'Clean committed source required, including no untracked files.' }
function Assert-ProofCanonicalInputs {
    param([string]$Root, [string]$ExecutedController)
    foreach ($relative in @('infra/local-ci/Start-GradleCheckProof.ps1', 'infra/local-ci/compose.gradle-check-proof.yaml')) {
        $path = Join-Path $Root $relative
        $raw = (& git -C $Root hash-object --no-filters -- $path).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'Canonical proof input unavailable.' }
        $expected = (& git -C $Root rev-parse ('HEAD:' + $relative)).Trim()
        if ($LASTEXITCODE -ne 0 -or $raw -ne $expected) { throw 'Canonical LF proof checkout required; input bytes differ from HEAD.' }
    }
    $sourceController = Join-Path $Root 'infra/local-ci/Start-GradleCheckProof.ps1'
    if ((Get-FileHash -LiteralPath $ExecutedController -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $sourceController -Algorithm SHA256).Hash) {
        throw 'Executed controller differs from canonical source.'
    }
}
Assert-ProofCanonicalInputs -Root $proofRoot -ExecutedController $PSCommandPath
$proofDeadline = [DateTime]::UtcNow.AddMinutes($MaximumMinutes)
$proofOwned = $false
$proofDaemon = $null
$proofRunner = $null
$proofRunnerExitCode = $null
$proofFailure = $null
$proofResources = @{}
$proofComposePath = Join-Path $PSScriptRoot 'compose.gradle-check-proof.yaml'
$proofComposeSha = (Get-FileHash -LiteralPath $proofComposePath -Algorithm SHA256).Hash
$proofControllerPath = $PSCommandPath
$proofControllerSha = (Get-FileHash -LiteralPath $proofControllerPath -Algorithm SHA256).Hash
$proofSourceArchiveSha = $null
$proofMutex = $null
$proofMutexOwned = $false
$proofDaemonImage = $null
$proofCleanupErrors = [Collections.Generic.List[string]]::new()
$proofReportsSaved = $false
$proofPhase = 'PREFLIGHT'
$proofLastDockerFailure = $null
$proofOriginalDiagnostic = $null
$proofOldMode = $env:GRADLE_CHECK_PROOF_MODE
$env:GRADLE_CHECK_PROOF_MODE = $Mode
$proofOldProject = $env:GRADLE_CHECK_PROOF_PROJECT
$proofOldRevision = $env:GRADLE_CHECK_PROOF_REVISION
$env:GRADLE_CHECK_PROOF_PROJECT = $Project
$env:GRADLE_CHECK_PROOF_REVISION = $Revision
$proofCompose = @('compose', '--project-name', $Project, '--env-file', (Join-Path $proofOutput 'empty.env'), '-f', (Join-Path $PSScriptRoot 'compose.gradle-check-proof.yaml'))

function Set-ProofPhase {
    param([ValidateSet('PREFLIGHT','SOURCE_BUNDLE','DEPENDENCY_INSPECT','ARCHIVE_SAVE','DAEMON_CREATE','DAEMON_START','INNER_READY','ARCHIVE_COPY','ARCHIVE_LOAD','PULL_DEPENDENCY','RUNNER_CREATE','BUNDLE_COPY','RUNNER_START','ACCEPTANCE','REPORT_COPY','CLEANUP')][string]$Phase)
    $script:proofPhase = $Phase
    Write-Host "Gradle check proof phase: $Phase"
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
function Invoke-ProofDocker {
    param([string[]]$Arguments, [int]$Seconds = 120, [switch]$Cleanup)
    Assert-ProofComposeFrozen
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
    if ((Get-FileHash -LiteralPath $proofControllerPath -Algorithm SHA256).Hash -ne $proofControllerSha) { throw 'Reviewed controller bytes changed.' }
    if ((Get-FileHash -LiteralPath $proofComposePath -Algorithm SHA256).Hash -ne $proofComposeSha) { throw 'Reviewed Compose bytes changed.' }
}
function Assert-ProofShape {
    param($Row, [string]$Role)
    $hostConfig = $Row.HostConfig
    $expectedImage = if ($Role -eq 'daemon') { $proofDaemonImage } else { 'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460' }
    if (-not $expectedImage -or $Row.Image -ne $expectedImage -or [bool]$hostConfig.Privileged -ne ($Role -eq 'daemon')) { throw 'Proof image or privilege shape rejected.' }
    foreach ($field in @('Devices', 'DeviceRequests', 'VolumesFrom', 'CapAdd')) { if (@($hostConfig.$field | Where-Object { $_ }).Count) { throw 'Proof device/capability inheritance rejected.' } }
    foreach ($field in @('PidMode', 'UTSMode', 'UsernsMode')) { if ($hostConfig.$field) { throw 'Proof host namespace rejected.' } }
    if ($hostConfig.IpcMode -and $hostConfig.IpcMode -ne 'private') { throw 'Proof IPC namespace rejected.' }
    if ($hostConfig.PublishAllPorts -or @($hostConfig.PortBindings.PSObject.Properties | Where-Object { $_ }).Count) { throw 'Proof published ports rejected.' }
    foreach ($port in @($Row.NetworkSettings.Ports.PSObject.Properties | Where-Object { $_ })) { if (@($port.Value | Where-Object { $_ }).Count) { throw 'Proof published endpoint rejected.' } }
    $targets = if ($Role -eq 'daemon') { @{ '/var/lib/docker'='proof-data'; '/run/inner-docker'='proof-socket'; '/work'='proof-workspace' } } else { @{ '/run/inner-docker'='proof-socket'; '/work'='proof-workspace'; '/artifacts'='proof-artifacts' } }
    $volumes = @{}
    foreach ($volume in @(Read-ProofRows 'volume')) { $volumes[$volume.Name] = $volume }
    if (@($Row.Mounts).Count -ne 3 -or @($Row.Mounts.Destination | Select-Object -Unique).Count -ne 3) { throw 'Proof mount count rejected.' }
    foreach ($mount in $Row.Mounts) {
        $suffix = $targets[$mount.Destination]
        $name = "${Project}_$suffix"
        $volume = $volumes[$name]
        if (-not $suffix -or -not $volume -or $volume.Labels.'io.armoney.gradle-check-proof' -ne $Project -or $volume.Driver -ne 'local' -or $volume.Scope -ne 'local' -or @($volume.Options.PSObject.Properties | Where-Object { $_ }).Count -or $mount.Type -ne 'volume' -or $mount.Name -ne $name -or $mount.Source -ne $volume.Mountpoint -or -not $mount.RW) { throw 'Proof host/foreign mount rejected.' }
    }
    foreach ($bind in @($hostConfig.Binds | Where-Object { $_ })) {
        $allowed = $false
        foreach ($target in $targets.Keys) { if ($bind -eq "${Project}_$($targets[$target]):${target}:rw" -or $bind -eq "${Project}_$($targets[$target]):${target}") { $allowed = $true } }
        if (-not $allowed) { throw 'Proof host bind rejected.' }
    }
    if ($Role -eq 'daemon') {
        if ($hostConfig.NetworkMode -ne "${Project}_default" -or @($Row.NetworkSettings.Networks.PSObject.Properties | Where-Object { $_ }).Count -ne 1 -or -not $Row.NetworkSettings.Networks."${Project}_default") { throw 'Proof daemon network rejected.' }
        $networks = @(Read-ProofRows 'network')
        if ($networks.Count -ne 1 -or $networks[0].Name -ne "${Project}_default" -or $networks[0].Driver -ne 'bridge' -or $networks[0].Scope -ne 'local' -or $networks[0].Labels.'io.armoney.gradle-check-proof' -ne $Project) { throw 'Proof network driver rejected.' }
        $expected = @('dockerd', '--host=unix:///run/inner-docker/docker.sock', "--label=io.armoney.gradle-check-proof=$Project", '--storage-driver=overlay2')
        if (($Row.Config.Cmd | ConvertTo-Json -Compress) -ne ($expected | ConvertTo-Json -Compress)) { throw 'Proof daemon command rejected.' }
    } else {
        if (@($Row.Config.Env | Where-Object { $_ -ceq "GRADLE_CHECK_PROOF_MODE=$Mode" }).Count -ne 1 -or @($Row.Config.Env | Where-Object { $_ -like 'GRADLE_CHECK_PROOF_MODE=*' }).Count -ne 1) { throw 'Proof runner mode differs.' }
        if (-not $proofDaemon -or $hostConfig.NetworkMode -ne "container:$proofDaemon") { throw 'Proof runner network target rejected.' }
        if (($Row.Config.Entrypoint | ConvertTo-Json -Compress) -ne (@('/bin/bash') | ConvertTo-Json -Compress)) { throw 'Proof runner entrypoint rejected.' }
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
        if ($role -notin @('daemon', 'runner') -or $row.Config.Labels.'io.armoney.gradle-check-proof' -ne $Project -or $row.Name -ne "/${Project}-${role}-1" -or $row.Id -notmatch '^[a-f0-9]{64}$') { throw 'Unknown proof container; inventory refused.' }
        $known = if ($role -eq 'daemon') { $script:proofDaemon } else { $script:proofRunner }
        if ($known -and $known -ne $row.Id) { throw 'Proof container identity changed.' }
        if ($role -eq 'daemon') { $script:proofDaemon = $row.Id } else { $script:proofRunner = $row.Id }
        if (-not $OwnershipOnly) { Assert-ProofShape -Row $row -Role $role }
    }
    foreach ($kind in @('volume', 'network')) {
        $names = if ($kind -eq 'volume') { @('proof-data', 'proof-socket', 'proof-workspace', 'proof-artifacts') | ForEach-Object { "${Project}_$_" } } else { @("${Project}_default") }
        foreach ($row in @(Read-ProofRows $kind)) {
            if ($row.Name -notin $names -or $row.Labels.'io.armoney.gradle-check-proof' -ne $Project) { throw 'Unknown proof resource; inventory refused.' }
            $known = $proofResources[$row.Name]
            if ($known -and ($known.id -ne $row.Id -or $known.created -ne $row.CreatedAt)) { throw 'Proof resource identity changed.' }
            $proofResources[$row.Name] = @{ kind=$kind; id=$row.Id; created=$row.CreatedAt }
        }
    }
}
function Test-ProofSummary {
    param($summary)
    $proofExpectedStatus=if($Mode -eq 'Full'){'manual_check_passed'}else{'auth_migration_passed_scoped'}; $proofExpectedPurpose=if($Mode -eq 'Full'){'full-gradle-check'}else{'auth-migration-regressions'}; $proofRequiredAuth=@('LoginProofEligibilityIntegrationSpec','MigrationSourcePromotionIntegrationSpec','MigrationUserReleaseRecoveryIntegrationSpec') | ForEach-Object { 'com.arman.bank.authservice.infrastructure.'+$_ } | Sort-Object; $proofScopeMatches=($Mode -eq 'Full' -or (($summary.required_suites | Sort-Object | ConvertTo-Json -Compress) -eq ($proofRequiredAuth | ConvertTo-Json -Compress))); return ($proofScopeMatches -and $summary.mode -eq $Mode -and $summary.purpose -eq $proofExpectedPurpose -and $summary.fullCheckVerified -is [bool] -and $summary.fullCheckVerified -eq ($Mode -eq 'Full') -and $summary.scopedVerified -is [bool] -and $summary.scopedVerified -eq ($Mode -eq 'AuthMigration') -and $summary.status -eq $proofExpectedStatus -and $summary.gradle_exit_code -eq 0 -and $summary.integration_skipped -eq 0 -and $summary.skipped -eq 0 -and $summary.failures -eq 0 -and $summary.errors -eq 0 -and $summary.missing_integration_suites -eq 0 -and $summary.missing_nonempty_required_suites -eq 0 -and $summary.tests -gt 0 -and $summary.source_revision -eq $Revision -and $summary.source_archive_sha256 -eq $proofSourceArchiveSha -and $summary.githubCiGreen -eq $false)
}
function Invoke-ProofCleanup {
    Set-ProofPhase 'CLEANUP'
    try { Capture-ProofInventory -OwnershipOnly } catch { $proofCleanupErrors.Add('INVENTORY_REFUSED'); return }
    if ($proofRunner) {
        try { Invoke-ProofDocker -Arguments @('stop', '--time', '65', $proofRunner) -Seconds 80 -Cleanup | Out-Null } catch { $proofCleanupErrors.Add('RUNNER_STOP_FAILED') }
        try {
            Set-ProofPhase 'REPORT_COPY'
            Invoke-ProofDocker -Arguments @('cp', "${proofRunner}:/artifacts/gradle-check-proof", (Join-Path $proofOutput 'reports')) -Seconds 120 -Cleanup | Out-Null
            $script:proofReportsSaved = $true
        } catch { $proofCleanupErrors.Add('REPORTS_UNAVAILABLE') }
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
    foreach ($kind in @('container','volume','network')) { try { if (@(Read-ProofRows $kind).Count) { $proofCleanupErrors.Add('RESOURCE_REMAINS') } } catch { $proofCleanupErrors.Add('ABSENCE_UNVERIFIED') } }
}

try {
    $proofMutex = [Threading.Mutex]::new($false, 'Local\ArMoneyGradleCheckProofController')
    $proofMutexOwned = $proofMutex.WaitOne(0)
    if (-not $proofMutexOwned) { throw 'Another manual Gradle check controller owns this proof slot.' }
    # No generated source, untracked files, credentials or home caches enter this bundle.
    New-Item -ItemType Directory -Path $proofOutput | Out-Null
    $acl = Get-Acl -LiteralPath $proofOutput
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().Name,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $proofOutput -AclObject $acl
    [IO.File]::WriteAllText((Join-Path $proofOutput 'empty.env'), '')
    Assert-ProofCollisionFree
    Set-ProofPhase 'SOURCE_BUNDLE'
    $proofSourceTar = Join-Path $proofOutput 'tracked-head.tar'
    & git -c core.autocrlf=false -c core.eol=lf -C $proofRoot archive --format=tar --output=$proofSourceTar HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Tracked source archive failed.' }
    $proofSourceArchiveSha = (Get-FileHash -LiteralPath $proofSourceTar -Algorithm SHA256).Hash.ToLowerInvariant()
    $proofBundle = Join-Path $proofOutput 'source.bundle'
    & git -C $proofRoot bundle create $proofBundle HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Committed source bundle failed.' }
    $pins = @(
        'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
        'redis@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3',
        'docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0',
        'gradle@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7'
    )
    Set-ProofPhase 'DEPENDENCY_INSPECT'
    foreach ($pin in $pins) {
        $row = @(Invoke-ProofDocker -Arguments @('image', 'inspect', $pin) | ConvertFrom-Json)[0]
        if ($row.Os -ne 'linux' -or $row.Architecture -ne 'amd64' -or $row.RepoDigests -notcontains ($pin -replace ':4.3.1@', '@')) { throw 'Preprovisioned immutable dependency rejected.' }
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
    if (-not $inner.ID -or $inner.Containers -ne 0 -or $inner.Labels -notcontains "io.armoney.gradle-check-proof=$Project") { throw 'Fresh owned inner daemon required.' }
    Set-ProofPhase 'ARCHIVE_COPY'
    Invoke-ProofDocker -Arguments @('cp', $imageArchive, "${proofDaemon}:/work/dependencies.tar") -Seconds 1200 | Out-Null
    Assert-ProofArchive -ArchivePath $imageArchive -DaemonId $proofDaemon
    Set-ProofPhase 'ARCHIVE_LOAD'
    Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'load', '--input', '/work/dependencies.tar') -Seconds 1200 | Out-Null
    foreach ($pin in $pins) {
        $innerImage = $null
        try { $innerImage = @(Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'docker', '--host=unix:///run/inner-docker/docker.sock', 'image', 'inspect', $pin) | ConvertFrom-Json)[0] } catch { }
        $expectedDigest = $pin -replace ':4.3.1@', '@'
        if (-not $innerImage -or $innerImage.RepoDigests -notcontains $expectedDigest) {
            $pullPhase = 'PULL_DEPENDENCY'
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
            if ($resource.Name -notin $expectedNames -or $resource.Labels.'io.armoney.gradle-check-proof' -ne $Project) { throw 'Unexpected proof resource; not adopted.' }
            $proofResources[$resource.Name] = @{ kind=$kind; id=$resource.Id; created=$resource.CreatedAt }
        }
    }
    $proofAdmittedDaemon = @(Invoke-ProofDocker -Arguments @('container','inspect',$proofDaemon) | ConvertFrom-Json)[0]
    $proofAdmittedRunner = @(Invoke-ProofDocker -Arguments @('container','inspect',$proofRunner) | ConvertFrom-Json)[0]
    Assert-ProofShape -Row $proofAdmittedDaemon -Role 'daemon'
    Assert-ProofShape -Row $proofAdmittedRunner -Role 'runner'
    if ($proofAdmittedDaemon.Config.Hostname -ne $proofDaemon.Substring(0,12) -or $proofAdmittedRunner.HostConfig.NetworkMode -ne "container:$proofDaemon") { throw 'Admitted shared execution namespace differs.' }
    $proofCustody = @{
        version=1; execution_kind='manual-owned-dind'; project=$Project;
        source_revision=$Revision; source_archive_sha256=$proofSourceArchiveSha;
        compose_sha256=$proofComposeSha.ToLowerInvariant(); controller_sha256=$proofControllerSha.ToLowerInvariant();
        source_bundle_sha256=(Get-FileHash -LiteralPath $proofBundle -Algorithm SHA256).Hash.ToLowerInvariant();
        daemon_container=$proofDaemon; runner_container=$proofRunner; daemon_image=$proofDaemonImage;
        execution_hostname=$proofAdmittedDaemon.Config.Hostname; runner_network_mode=$proofAdmittedRunner.HostConfig.NetworkMode;
        runner_image=$runnerImage; inner_daemon_id=$inner.ID; docker_host='unix:///run/inner-docker/docker.sock';
        initial_empty=$true; expires_at=[DateTimeOffset]::new($proofDeadline).ToUnixTimeSeconds(); github_ci_green=$false
    }
    $proofCustodyPath = Join-Path $proofOutput 'custody.json'
    $proofCustody['mode']=$Mode
    $proofCustody['purpose']=if($Mode -eq 'Full'){'full-gradle-check'}else{'auth-migration-regressions'}
    $proofCustody | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $proofCustodyPath
    Invoke-ProofDocker -Arguments @('cp', $proofCustodyPath, "${proofRunner}:/work/gradle-check-proof-custody.json") | Out-Null
    Invoke-ProofDocker -Arguments @('exec', $proofDaemon, 'chmod', '600', '/work/gradle-check-proof-custody.json') | Out-Null
    Set-ProofPhase 'RUNNER_START'
    Invoke-ProofDocker -Arguments @('start', $proofRunner) | Out-Null
    Set-ProofPhase 'ACCEPTANCE'
    while ($true) {
        $state = Invoke-ProofDocker -Arguments @('inspect', '--format', '{{json .State}}', $proofRunner) | ConvertFrom-Json
        if (-not $state.Running) { $proofRunnerExitCode = [int]$state.ExitCode; if ($state.ExitCode -ne 0) { throw 'Manual Gradle check proof failed; inspect sanitized reports.' }; break }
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
    $proofSummaryValid=$false
    $summaryPath=Join-Path $proofOutput 'reports/summary.json'
    if (Test-Path -LiteralPath $summaryPath) {
        try { $summary=Get-Content -Raw -LiteralPath $summaryPath | ConvertFrom-Json; $proofSummaryValid=Test-ProofSummary $summary } catch { }
    }
    if (Test-Path -LiteralPath $proofOutput -PathType Container) {
        @{ project=$Project; revision=$Revision; originalFailure=[bool]$proofFailure; failureMetadata=$proofOriginalDiagnostic; lastPhase=$proofPhase; lastDockerFailure=$proofLastDockerFailure; composeSha256=$proofComposeSha; reportsSaved=$proofReportsSaved; runnerExitCode=$proofRunnerExitCode; cleanupErrors=@($proofCleanupErrors); daemonContainer=$proofDaemon; runnerContainer=$proofRunner; resources=$proofResources; execution_kind='manual-owned-dind'; source_archive_sha256=$proofSourceArchiveSha; mode=$Mode; fullCheckVerified=($Mode -eq 'Full' -and $proofReportsSaved -and $proofRunnerExitCode -eq 0 -and $proofSummaryValid -and $null -eq $proofFailure -and $proofCleanupErrors.Count -eq 0); scopedVerified=($Mode -eq 'AuthMigration' -and $proofReportsSaved -and $proofRunnerExitCode -eq 0 -and $proofSummaryValid -and $null -eq $proofFailure -and $proofCleanupErrors.Count -eq 0); verified=($Mode -eq 'Full' -and $null -eq $proofFailure -and $proofReportsSaved -and $proofCleanupErrors.Count -eq 0 -and $proofRunnerExitCode -eq 0 -and $proofSummaryValid); githubCiGreen=$false } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $proofOutput 'cleanup-receipt.json')
    }
    if ($proofMutexOwned -and $proofMutex) { $proofMutex.ReleaseMutex() }
    if ($proofMutex) { $proofMutex.Dispose() }
    $env:GRADLE_CHECK_PROOF_MODE = $proofOldMode
    $env:GRADLE_CHECK_PROOF_PROJECT = $proofOldProject
    $env:GRADLE_CHECK_PROOF_REVISION = $proofOldRevision
}
if ($proofFailure) { throw $proofFailure }
if (-not $proofReportsSaved -or $proofCleanupErrors.Count -or -not $proofSummaryValid) { throw 'Manual proof incomplete; see sanitized cleanup receipt.' }
Write-Host 'Manual Gradle check proof finished; this does not establish GitHub CI success.'
