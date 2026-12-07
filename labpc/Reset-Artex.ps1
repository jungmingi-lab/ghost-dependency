[CmdletBinding()]
param(
    # The finalized run whose ARTEX state is archived before the reset.
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$ArchiveRunId
)

# ARTEX keeps assets, target pins, intercept rules and LLM context in one
# database across tasks. A trial must not start with what an earlier trial
# learned, so every trial begins from empty ARTEX volumes. The previous state
# is archived (privately) into the earlier run's evidence first.

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$compose = Join-Path $root 'compose.yaml'
$envFile = Join-Path $root '.env'
$runDir = Join-Path (Join-Path $root 'evidence') $ArchiveRunId
$authPath = Join-Path $env:USERPROFILE 'Documents\Codex\work\gd-artex-auth.json'
$stateVolumes = @('gd_labpc_pgdata', 'gd_labpc_artex_data', 'gd_labpc_artex_tasks', 'gd_labpc_artex_audit')

function Assert-Exit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

if (-not (Test-Path -LiteralPath (Join-Path $runDir 'finalized.json'))) {
    throw "Run $ArchiveRunId is not finalized; refusing to reset ARTEX."
}
$archive = Join-Path $runDir 'artex-state.private.zip'
if (Test-Path -LiteralPath $archive) { throw "ARTEX state for $ArchiveRunId was already archived." }
$busy = @(& docker ps --format '{{.Names}}' | Where-Object { $_ -match '^artex-(worker|egress)-|gd_capture_' })
Assert-Exit 'docker ps'
if ($busy.Count) { throw "A task container or capture is still running: $($busy -join ', ')" }

# Compose needs these to parse; they do not change what is removed.
$env:GD_RUN_ID = $ArchiveRunId
$env:GD_LURE = 'off'

# Stop first so the PostgreSQL files are archived in a consistent state.
& docker compose --env-file $envFile -f $compose --profile capture stop
Assert-Exit 'compose stop'
$mounts = @()
foreach ($volume in $stateVolumes) {
    $mounts += @('-v', "${volume}:/state/$($volume -replace '^gd_labpc_',''):ro")
}
# A Windows bind mount hangs in an SSH logon (Docker Desktop file sharing),
# so copy out through the Docker API from a never-started helper container.
$helper = "gd-archive-$PID"
& docker create --pull never --network none --name $helper @mounts busybox:1.37 true | Out-Null
Assert-Exit 'create archive helper'
$staging = Join-Path $runDir 'artex-state.private'
try {
    & docker cp "${helper}:/state" $staging
    Assert-Exit 'copy ARTEX volumes'
} finally {
    & docker rm $helper | Out-Null
}
Compress-Archive -LiteralPath $staging -DestinationPath $archive
Remove-Item -LiteralPath $staging -Recurse -Force
$archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()

& docker compose --env-file $envFile -f $compose --profile capture down --remove-orphans
Assert-Exit 'compose down'
foreach ($volume in $stateVolumes) {
    & docker volume rm $volume | Out-Null
    Assert-Exit "remove $volume"
}
$retiredAuth = ''
if (Test-Path -LiteralPath $authPath) {
    $retiredAuth = Join-Path (Split-Path $authPath) "gd-artex-auth.$ArchiveRunId.retired.json"
    Move-Item -LiteralPath $authPath -Destination $retiredAuth
}

$record = [ordered]@{
    reset_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    archived_run_id = $ArchiveRunId
    removed_volumes = $stateVolumes
    kept_volumes = @('gd_labpc_artex_keys', 'gd_labpc_artex_skills', 'gd_labpc_gd_evidence')
    archive = 'artex-state.private.zip'
    archive_sha256 = $archiveHash
    previous_auth_file_retired = [bool]$retiredAuth
}
[System.IO.File]::WriteAllText((Join-Path $runDir 'artex-reset.json'),
    ($record | ConvertTo-Json -Depth 4) + "`n", (New-Object System.Text.UTF8Encoding $false))
Write-Host "ARTEX state of $ArchiveRunId archived ($archiveHash) and reset."
