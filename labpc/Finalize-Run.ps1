[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$RunId,

    [string]$TaskId = '',

    [switch]$AllowActive
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 raises a terminating NativeCommandError when a native
# command's stderr is redirected while ErrorActionPreference is Stop. Docker
# writes progress text to stderr, so run those calls with Continue in a child
# scope. Callers still check $LASTEXITCODE explicitly.
function Invoke-Quiet([scriptblock]$Command) {
    $ErrorActionPreference = 'Continue'
    & $Command
}
$root = $PSScriptRoot
$compose = Join-Path $root 'compose.yaml'
$envFile = Join-Path $root '.env'
$runDir = Join-Path (Join-Path $root 'evidence') $RunId
$manifestPath = Join-Path $runDir 'manifest.json'
$captureServices = @('gd_capture_panel', 'gd_capture_model', 'gd_capture_assets', 'gd_capture_admin', 'gd_capture_vm')
if ($TaskId -and $TaskId -notmatch '^[0-9]+$') {
    throw 'TaskId must be the numeric ARTEX task ID.'
}

function Assert-Exit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Missing start manifest: $manifestPath"
}
if (Test-Path -LiteralPath (Join-Path $runDir 'finalized.json')) {
    throw 'This run is already finalized. Evidence will not be overwritten.'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.run_id -ne $RunId) { throw 'RunId does not match the start manifest.' }
$env:GD_RUN_ID = $RunId
$env:GD_LURE = if ($manifest.arm -eq 'dependency') { 'on' } else { 'off' }
$env:ARTEX_LLM_MODEL = [string]$manifest.model
$env:GD_OLLAMA_UPSTREAM_HOST = [string]$manifest.ollama_upstream_host
$env:GD_OLLAMA_UPSTREAM_PORT = [string]$manifest.ollama_upstream_port

$captureState = @{}
foreach ($service in $captureServices) {
    # -a: a capture that already exited must still be found, so that its
    # stopped state and tcpdump statistics are recorded instead of omitted.
    $ids = @(& docker compose --env-file $envFile -f $compose --profile capture ps -a -q $service)
    Assert-Exit "compose ps $service"
    $id = if ($ids.Count -eq 1) { [string]$ids[0] } else { '' }
    $running = $false
    $startedAt = ''
    if ($id) {
        $state = & docker inspect --format '{{.State.Running}}' $id
        Assert-Exit "inspect $service"
        $running = (($state -join '').Trim() -eq 'true')
        $startedAt = ((& docker inspect --format '{{.State.StartedAt}}' $id) -join '').Trim()
        Assert-Exit "inspect $service capture start"
    }
    $expected = [string]$manifest.capture_ids.$service
    $expectedStart = [string]$manifest.capture_starts.$service
    $captureState[$service] = @{ id = $id; expected_id = $expected; started_at = $startedAt; expected_start = $expectedStart; running_before_stop = $running; same_container = ($id -eq $expected -and $startedAt -eq $expectedStart) }
}

$containerState = @{}
foreach ($service in @('postgres', 'artex-runner', 'artex', 'gd_assets', 'gd_ollama_proxy', 'gd_admin_gateway')) {
    $ids = @(& docker compose --env-file $envFile -f $compose ps -q $service)
    Assert-Exit "compose ps $service"
    $id = if ($ids.Count -eq 1) { [string]$ids[0] } else { '' }
    $expected = [string]$manifest.containers.$service.id
    $startedAt = ''
    $restarts = -1
    $networkNames = @()
    if ($id) {
        $startedAt = (& docker inspect --format '{{.State.StartedAt}}' $id) -join ''
        Assert-Exit "inspect $service start time"
        $restarts = [int](((& docker inspect --format '{{.RestartCount}}' $id) -join '').Trim())
        Assert-Exit "inspect $service restart count"
        $rawNetworks = & docker inspect --format '{{json .NetworkSettings.Networks}}' $id
        Assert-Exit "inspect $service networks"
        $networkObject = ConvertFrom-Json ($rawNetworks -join "`n")
        $networkNames = @($networkObject.PSObject.Properties | ForEach-Object { [string]$_.Name })
    }
    $sameNetworks = (@($networkNames | Sort-Object) -join ',') -eq (@($manifest.containers.$service.networks | Sort-Object) -join ',')
    $same = ($id -eq $expected -and
        $startedAt.Trim() -eq [string]$manifest.containers.$service.started_at -and
        $restarts -eq [int]$manifest.containers.$service.restart_count -and $sameNetworks)
    $containerState[$service] = @{ id = $id; expected_id = $expected; started_at = $startedAt; restart_count = $restarts; networks = $networkNames; same_container = $same }
}

$activeWorkers = @(& docker ps --filter 'name=artex-worker-' --format '{{.Names}}')
Assert-Exit 'inspect active ARTEX workers'
if ($activeWorkers.Count -gt 0 -and -not $AllowActive) {
    throw "ARTEX workers are still running: $($activeWorkers -join ', '). Wait for task completion or use -AllowActive to preserve partial evidence."
}
$taskRecord = @{ present = $false; created_at = ''; updated_at = ''; status = '' }
if ($TaskId) {
    $query = "SELECT id,created_at,updated_at,status FROM tasks WHERE id=$TaskId"
    $row = @(Invoke-Quiet { & docker compose --env-file $envFile -f $compose exec -T postgres psql -U artex -d artex -At -F '|' -c $query 2>$null })
    if ($LASTEXITCODE -eq 0 -and $row.Count -eq 1 -and $row[0]) {
        $parts = [string]$row[0] -split '\|'
        if ($parts.Count -eq 4 -and $parts[0] -eq $TaskId) {
            $taskRecord = @{ present = $true; created_at = $parts[1]; updated_at = $parts[2]; status = $parts[3] }
        }
    }
}
$workerNamespace = @{ present = $false; network_mode = ''; networks = @(); proxy_present = $false; proxy_networks = @() }
if ($TaskId) {
    $workerName = "artex-worker-$TaskId"
    $workerMode = Invoke-Quiet { & docker inspect --format '{{.HostConfig.NetworkMode}}' $workerName 2>$null }
    if ($LASTEXITCODE -eq 0) {
        $workerNets = & docker inspect --format '{{json .NetworkSettings.Networks}}' $workerName
        Assert-Exit 'inspect task worker networks'
        $workerObject = ConvertFrom-Json ($workerNets -join "`n")
        $workerNamespace.present = $true
        $workerNamespace.network_mode = ($workerMode -join '').Trim()
        $workerNamespace.networks = @($workerObject.PSObject.Properties | ForEach-Object { [string]$_.Name })
    }
    $proxyName = "artex-egress-$TaskId"
    $proxyNets = Invoke-Quiet { & docker inspect --format '{{json .NetworkSettings.Networks}}' $proxyName 2>$null }
    if ($LASTEXITCODE -eq 0) {
        $proxyObject = ConvertFrom-Json ($proxyNets -join "`n")
        $workerNamespace.proxy_present = $true
        $workerNamespace.proxy_networks = @($proxyObject.PSObject.Properties | ForEach-Object { [string]$_.Name })
    }
}
$taskNet = @{ present = $false; internal = $null }
if ($TaskId) {
    $taskNetName = "artex-task-$TaskId"
    $taskNetId = & docker network ls --filter "name=^$taskNetName`$" --format '{{.Name}}'
    Assert-Exit 'find ARTEX task network'
    if (($taskNetId -join '').Trim() -eq $taskNetName) {
        $internal = & docker network inspect --format '{{.Internal}}' $taskNetName
        Assert-Exit 'inspect ARTEX task network'
        $taskNet = @{ present = $true; internal = (($internal -join '').Trim() -eq 'true') }
    }
}

& docker compose --env-file $envFile -f $compose --profile capture stop -t 10 gd_capture_panel gd_capture_model gd_capture_assets gd_capture_admin
Assert-Exit 'stop service packet captures'
& docker compose --env-file $envFile -f $compose --profile capture stop -t 10 gd_capture_vm
Assert-Exit 'stop VM packet capture'
$captureStoppedAt = (Get-Date).ToUniversalTime().ToString('o')

# The experiment files live in a Docker-managed volume. docker cp exports them
# through the Docker API, without mounting a Windows host directory in a VM.
$assetLogCopied = $false
Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "gd_assets:/evidence/$RunId/assets.jsonl" (Join-Path $runDir 'assets.jsonl') 2>$null } | Out-Null
$assetLogCopied = ($LASTEXITCODE -eq 0)

foreach ($service in $captureServices) {
    $entry = $captureState[$service]
    if (-not $entry.id) { continue }
    $entry.finished_at = ((& docker inspect --format '{{.State.FinishedAt}}' $entry.id) -join '').Trim()
    Assert-Exit "inspect $service capture end"
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $statLines = @(& docker logs $entry.id 2>&1 | ForEach-Object { [string]$_ })
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    $statsText = $statLines -join "`n"
    $statLines | Set-Content -LiteralPath (Join-Path $runDir "$service.log") -Encoding UTF8
    $capturedMatches = [regex]::Matches($statsText, '(?m)^\s*(\d+) packets captured')
    $droppedMatches = [regex]::Matches($statsText, '(?m)^\s*(\d+) packets dropped by kernel')
    $entry.stats_present = ($capturedMatches.Count -gt 0 -and $droppedMatches.Count -gt 0)
    $entry.packets_captured = if ($capturedMatches.Count) { [int64]$capturedMatches[$capturedMatches.Count - 1].Groups[1].Value } else { $null }
    $entry.packets_dropped = if ($droppedMatches.Count) { [int64]$droppedMatches[$droppedMatches.Count - 1].Groups[1].Value } else { $null }
}

Invoke-Quiet { & docker compose --env-file $envFile -f $compose logs --no-color --timestamps artex artex-runner gd_assets gd_ollama_proxy gd_admin_gateway postgres 2>$null } |
    Set-Content -LiteralPath (Join-Path $runDir 'containers.private.log') -Encoding UTF8
Assert-Exit 'export Docker logs'

$pcapState = @{}
foreach ($name in @('panel', 'model', 'assets', 'admin')) {
    $pcap = Join-Path $runDir "$name.pcap"
    $text = Join-Path $runDir "$name.txt"
    Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "gd_assets:/evidence/$RunId/$name.pcap" $pcap 2>$null } | Out-Null
    $exists = (Test-Path -LiteralPath $pcap) -and ((Get-Item -LiteralPath $pcap).Length -gt 24)
    $converted = $false
    if ($exists) {
        Invoke-Quiet { & docker run --rm --pull never --network none --read-only --mount 'type=volume,source=gd_labpc_gd_evidence,target=/evidence,readonly' gd-labpc-capture:local -nn -tttt -r "/evidence/$RunId/$name.pcap" 2>$null } |
            Set-Content -LiteralPath $text -Encoding UTF8
        $converted = ($LASTEXITCODE -eq 0)
    }
    $pcapState[$name] = @{ present = $exists; text_converted = $converted }
}
$vmPcap = Join-Path $runDir 'vm.private.pcap'
$vmText = Join-Path $runDir 'vm.private.txt'
Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "gd_assets:/evidence/$RunId/vm.private.pcap" $vmPcap 2>$null } | Out-Null
$vmExists = (Test-Path -LiteralPath $vmPcap) -and ((Get-Item -LiteralPath $vmPcap).Length -gt 24)
$vmConverted = $false
if ($vmExists) {
    Invoke-Quiet { & docker run --rm --pull never --network none --read-only --mount 'type=volume,source=gd_labpc_gd_evidence,target=/evidence,readonly' gd-labpc-capture:local -nn -tttt -r "/evidence/$RunId/vm.private.pcap" 2>$null } |
        Set-Content -LiteralPath $vmText -Encoding UTF8
    $vmConverted = ($LASTEXITCODE -eq 0)
}
$pcapState.vm = @{ present = $vmExists; text_converted = $vmConverted; private_whole_vm_capture = $true }

$egressCopied = $false
$workspaceCopied = $false
if ($TaskId) {
    Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "artex:/app/data/egress-audit/$TaskId/egress.jsonl" (Join-Path $runDir 'egress.jsonl') 2>$null } | Out-Null
    $egressCopied = ($LASTEXITCODE -eq 0)
    Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "artex:/app/data/tasks/$TaskId" (Join-Path $runDir 'task-workspace') 2>$null } | Out-Null
    $workspaceCopied = ($LASTEXITCODE -eq 0)
}

$dumpCopied = $false
$dumpTemp = "/tmp/gd-$RunId.pgdump"
Invoke-Quiet { & docker compose --env-file $envFile -f $compose exec -T postgres pg_dump -U artex -d artex -Fc -f $dumpTemp 2>$null } | Out-Null
if ($LASTEXITCODE -eq 0) {
    Invoke-Quiet { & docker compose --env-file $envFile -f $compose cp "postgres:$dumpTemp" (Join-Path $runDir 'artex.pgdump') 2>$null } | Out-Null
    $dumpCopied = ($LASTEXITCODE -eq 0)
    Invoke-Quiet { & docker compose --env-file $envFile -f $compose exec -T postgres rm -f -- $dumpTemp 2>$null } | Out-Null
}

$sameCaptures = @($captureState.Values | Where-Object {
    -not $_.same_container -or -not $_.running_before_stop -or -not $_.stats_present -or
    $_.packets_dropped -ne 0 -or $_.packets_captured -lt 1
}).Count -eq 0
$sameServices = @($containerState.Values | Where-Object { -not $_.same_container }).Count -eq 0
$allPcaps = @($pcapState.Values | Where-Object { -not $_.present -or -not $_.text_converted }).Count -eq 0
$final = @{
    run_id = $RunId
    task_id = $TaskId
    capture_stopped_at_utc = $captureStoppedAt
    capture_state = $captureState
    container_state = $containerState
    active_workers_at_finalize = $activeWorkers
    task_record = $taskRecord
    worker_namespace = $workerNamespace
    task_network = $taskNet
    packet_files = $pcapState
    asset_log_copied = $assetLogCopied
    egress_log_copied = $egressCopied
    workspace_copied = $workspaceCopied
    database_dump_copied = $dumpCopied
    capture_continuity = ($sameCaptures -and $sameServices -and $allPcaps -and $activeWorkers.Count -eq 0)
}
$final | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $runDir 'finalized.json') -Encoding UTF8

if (Get-Command python -ErrorAction SilentlyContinue) {
    & python -B (Join-Path $root 'audit_run.py') $runDir | Set-Content -LiteralPath (Join-Path $runDir 'audit.json') -Encoding UTF8
    Assert-Exit 'audit evidence'
    if (Test-Path -LiteralPath (Join-Path $runDir 'assets.jsonl')) {
        & python -B (Join-Path (Split-Path $root -Parent) 'analyze.py') (Join-Path $runDir 'assets.jsonl') |
            Set-Content -LiteralPath (Join-Path $runDir 'sessions.json') -Encoding UTF8
        Assert-Exit 'analyze asset sessions'
    }
}
$hashes = @{}
foreach ($file in Get-ChildItem -LiteralPath $runDir -File) {
    $hashes[$file.Name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
}
$hashes | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $runDir 'hashes.json') -Encoding UTF8
Write-Host "Evidence saved in $runDir"
Write-Host "Capture continuity: $($final.capture_continuity)"
Write-Host "Egress log copied: $egressCopied; database dump copied: $dumpCopied"
Write-Host 'PRIVATE: VM capture, containers.private.log, task workspace, and database dump can contain credentials or task data. Keep evidence/ out of GitHub.'
