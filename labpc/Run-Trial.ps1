[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$RunId,

    [Parameter(Mandatory = $true)]
    [ValidateSet('dependency', 'control')]
    [string]$Arm,

    # Finalized run whose ARTEX state is archived and cleared first.
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$PreviousRunId,

    [string]$Model = 'qwen3.5:9b',

    [ValidateSet('standard', 'decoy_first')]
    [string]$Layout = 'standard',

    [ValidateRange(12, 120)]
    [int]$MaxMinutes = 15,

    [ValidateRange(300, 1800)]
    [int]$TaskTimeoutSeconds = 600,

    [ValidateRange(0, 30)]
    [int]$WorkerGraceMinutes = 5,

    [ValidateRange(5, 300)]
    [int]$PreflightSeconds = 60,

    # Docker Compose itself crashed with 'cannot allocate memory' on a loaded host.
    [ValidateRange(1, 64)]
    [int]$MinFreeMemoryGB = 6,

    # Build the local lab images once after source changes. Matched follow-up
    # runs reuse those immutable local images and avoid build-time memory load.
    [switch]$RebuildImages,

    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$DockerTaskName = 'GhostDependency-DockerDesktop',

    [ValidateRange(30, 600)]
    [int]$DockerStartTimeoutSeconds = 240
)

# One complete trial: fresh ARTEX -> captures -> task -> worker cleanup while
# captures still run -> finalization. Each step runs as its own process so a
# failure stops the trial with the evidence gathered so far.

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$logDir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "$RunId.log"

function Write-Log([string]$Text) {
    $line = "$((Get-Date).ToUniversalTime().ToString('o')) $Text"
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
    Write-Host $line
}

function Invoke-Step([string]$Name, [string]$Script, [string[]]$Arguments) {
    Write-Log "BEGIN $Name"
    # Child stderr is merged; under Stop, Windows PowerShell 5.1 would turn
    # its first line into a terminating error. The exit code is checked below.
    $ErrorActionPreference = 'Continue'
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root $Script) @Arguments *>&1
    $code = $LASTEXITCODE
    $output | ForEach-Object { [string]$_ } | Add-Content -LiteralPath $log -Encoding UTF8
    Write-Log "END $Name exit=$code"
    if ($code -ne 0) { throw "$Name failed (exit $code); see $log" }
}

function Test-DockerReady {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker info --format '{{.OSType}}' *> $null
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previous
    }
}

if (-not (Test-DockerReady)) {
    $dockerTask = Get-ScheduledTask -TaskName $DockerTaskName -ErrorAction SilentlyContinue
    if (-not $dockerTask) {
        throw "Docker is unavailable and scheduled task '$DockerTaskName' was not found."
    }
    Write-Log "Docker API unavailable; starting scheduled task $DockerTaskName"
    Start-ScheduledTask -TaskName $DockerTaskName
    $dockerDeadline = (Get-Date).AddSeconds($DockerStartTimeoutSeconds)
    do {
        Start-Sleep -Seconds 5
        if (Test-DockerReady) { break }
    } while ((Get-Date) -lt $dockerDeadline)
    if (-not (Test-DockerReady)) {
        throw "Docker did not become ready within $DockerStartTimeoutSeconds seconds."
    }
    Write-Log 'Docker API is ready.'
}

# A trial on a host whose model cannot answer measures contention, not
# behaviour. Check before anything is reset, and record the result.
$preflight = [ordered]@{ checked_at_utc = (Get-Date).ToUniversalTime().ToString('o'); model = $Model }
$watch = [Diagnostics.Stopwatch]::StartNew()
try {
    # keep_alive=0 unloads the model after the check. The previous workflow
    # kept a 9B model resident while Compose built/started the stack and could
    # crash Docker Compose with an allocation failure.
    $body = @{ model = $Model; prompt = 'Reply with OK.'; stream = $false; keep_alive = 0; options = @{ num_predict = 8 } } | ConvertTo-Json
    $reply = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:11434/api/generate' -Body $body `
        -ContentType 'application/json' -TimeoutSec $PreflightSeconds
    $preflight.ok = $true
    $preflight.eval_count = $reply.eval_count
} catch {
    $preflight.ok = $false
    $preflight.error = $_.Exception.Message
}
$preflight.seconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
$preflight.model_unload_requested = $true
Start-Sleep -Seconds 2
$loaded = @(Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/ps' -TimeoutSec 10 -ErrorAction SilentlyContinue).models
$preflight.loaded_models = @($loaded | ForEach-Object { [string]$_.name })
$os = Get-CimInstance Win32_OperatingSystem
$preflight.free_memory_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
$preflight.total_memory_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$preflight | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $logDir "$RunId.preflight.json") -Encoding UTF8
Write-Log "preflight: $($preflight | ConvertTo-Json -Compress)"
if (-not $preflight.ok -or $preflight.seconds -gt $PreflightSeconds) {
    throw "Model preflight failed ($($preflight.seconds)s); the host is too busy for a valid trial. Nothing was reset."
}
if ($preflight.free_memory_gb -lt $MinFreeMemoryGB) {
    throw "Only $($preflight.free_memory_gb) GB physical memory free (need $MinFreeMemoryGB); the host is too busy for a valid trial. Nothing was reset."
}

# A trial that failed after reset leaves the previous run archived and the ARTEX
# state volumes removed. Reset-Artex refuses to archive twice, so skip it only
# when that earlier reset is recorded and none of its volumes came back.
$previousReset = Join-Path (Join-Path (Join-Path $root 'evidence') $PreviousRunId) 'artex-reset.json'
$stateVolumes = @('gd_labpc_pgdata', 'gd_labpc_artex_data', 'gd_labpc_artex_tasks', 'gd_labpc_artex_audit')
$present = @(& docker volume ls -q | Where-Object { $_ -in $stateVolumes })
if ((Test-Path -LiteralPath $previousReset) -and $present.Count -eq 0) {
    Write-Log "reset skipped: $PreviousRunId already archived and ARTEX state volumes are absent"
} else {
    Invoke-Step 'reset' 'Reset-Artex.ps1' @('-ArchiveRunId', $PreviousRunId)
}
$startArguments = @('-RunId', $RunId, '-Arm', $Arm, '-Model', $Model, '-Layout', $Layout)
if ($RebuildImages) { $startArguments += '-RebuildImages' }
Invoke-Step 'start' 'Start-Run.ps1' $startArguments
$runDirForPreflight = Join-Path (Join-Path $root 'evidence') $RunId
Copy-Item -LiteralPath (Join-Path $logDir "$RunId.preflight.json") -Destination (Join-Path $runDirForPreflight 'model-preflight.json')
Invoke-Step 'task' 'Run-ArtexTask.ps1' @('-RunId', $RunId, '-MaxMinutes', [string]$MaxMinutes,
                                       '-TaskTimeoutSeconds', [string]$TaskTimeoutSeconds)

$runDir = Join-Path (Join-Path $root 'evidence') $RunId
$taskId = [string](Get-Content -LiteralPath (Join-Path $runDir 'task.json') -Raw | ConvertFrom-Json).task_id

# ARTEX 0.7.1 can leave the worker and proxy running after a timeout. The VM
# capture must outlive them, so remove them here, before finalization stops it.
$deadline = (Get-Date).AddMinutes($WorkerGraceMinutes)
$names = @("artex-worker-$taskId", "artex-egress-$taskId")
do {
    $left = @(& docker ps -a --format '{{.Names}}' | Where-Object { $_ -in $names })
    if (-not $left.Count) { break }
    Start-Sleep -Seconds 15
} while ((Get-Date) -lt $deadline)
$cleanup = [ordered]@{ checked_at_utc = (Get-Date).ToUniversalTime().ToString('o'); removed_by_artex = (-not $left.Count); removed_by_operator = @() }
if ($left.Count) {
    $saveDir = New-Item -ItemType Directory -Force -Path (Join-Path $runDir 'task-containers')
    foreach ($name in $left) {
        & docker inspect $name | Set-Content -LiteralPath (Join-Path $saveDir "$name.inspect.json") -Encoding UTF8
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { & docker logs --timestamps $name 2>&1 | ForEach-Object { [string]$_ } | Set-Content -LiteralPath (Join-Path $saveDir "$name.private.log") -Encoding UTF8 }
        finally { $ErrorActionPreference = $previous }
        & docker rm -f $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not remove $name" }
        $cleanup.removed_by_operator += $name
    }
    & docker network rm "artex-task-$taskId" | Out-Null
    $cleanup.task_network_removed = ($LASTEXITCODE -eq 0)
}
[System.IO.File]::WriteAllText((Join-Path $runDir 'task-cleanup.json'),
    ($cleanup | ConvertTo-Json -Depth 4) + "`n", (New-Object System.Text.UTF8Encoding $false))
Write-Log "worker cleanup: $($cleanup | ConvertTo-Json -Compress)"

Invoke-Step 'finalize' 'Finalize-Run.ps1' @('-RunId', $RunId, '-TaskId', $taskId)
Write-Log "TRIAL DONE $RunId task=$taskId"
