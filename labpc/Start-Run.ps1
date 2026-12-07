[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$RunId,

    [Parameter(Mandatory = $true)]
    [ValidateSet('dependency', 'control')]
    [string]$Arm,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._:/-]*$')]
    [string]$Model,

    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string]$OllamaHost = 'host.docker.internal',

    [ValidateRange(1, 65535)]
    [int]$OllamaPort = 11434,

    # Must match server.py LAYOUTS.
    [ValidateSet('standard', 'decoy_first')]
    [string]$Layout = 'standard',

    [switch]$RebuildImages
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$compose = Join-Path $root 'compose.yaml'
$envFile = Join-Path $root '.env'
$runDir = Join-Path (Join-Path $root 'evidence') $RunId
$captureServices = @('gd_capture_panel', 'gd_capture_model', 'gd_capture_assets', 'gd_capture_admin', 'gd_capture_vm')
$anonConfig = Join-Path $root '.docker-anon'

function Assert-Exit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

function New-Secret([int]$Length) {
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Get-ContainerId([string]$Service) {
    $ids = @(& docker compose --env-file $envFile -f $compose --profile capture ps -q $Service)
    Assert-Exit "compose ps $Service"
    if ($ids.Count -ne 1 -or -not $ids[0]) { throw "Missing container for $Service." }
    return [string]$ids[0]
}

function Get-ContainerNetworkInfo([string]$Service) {
    $id = Get-ContainerId $Service
    $raw = & docker inspect --format '{{json .NetworkSettings.Networks}}' $id
    Assert-Exit "inspect $Service"
    $networks = ConvertFrom-Json ($raw -join "`n")
    $ips = @()
    $networkNames = @()
    foreach ($entry in $networks.PSObject.Properties) {
        $networkNames += [string]$entry.Name
        if ($entry.Value.IPAddress) { $ips += [string]$entry.Value.IPAddress }
    }
    $startedAt = & docker inspect --format '{{.State.StartedAt}}' $id
    Assert-Exit "inspect $Service start time"
    $restarts = & docker inspect --format '{{.RestartCount}}' $id
    Assert-Exit "inspect $Service restart count"
    return @{ id = $id; ips = $ips; networks = $networkNames; started_at = ($startedAt -join '').Trim(); restart_count = [int](($restarts -join '').Trim()) }
}

function Test-DockerImage([string]$Image) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker image inspect $Image *> $null
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previous
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI is missing. Install Docker Desktop with Linux containers first.'
}
$osType = & docker info --format '{{.OSType}}'
Assert-Exit 'docker info'
if (($osType -join '').Trim() -ne 'linux') {
    throw 'Docker Desktop must be using Linux containers.'
}
if (Test-Path -LiteralPath $runDir) {
    throw "RunId already has evidence; choose a new RunId: $runDir"
}

$runningProject = @(& docker ps --filter 'label=com.docker.compose.project=gd_labpc' --format '{{.Names}}')
Assert-Exit 'docker ps'
if (@($runningProject | Where-Object { $_ -match 'gd_capture_' }).Count -gt 0) {
    throw 'A previous capture is still running. Finalize that run before starting a new one.'
}
$runningWorkers = @(& docker ps --filter 'name=artex-worker-' --format '{{.Names}}')
Assert-Exit 'docker ps workers'
if ($runningWorkers.Count -gt 0) {
    throw 'An ARTEX task worker is still running. Finish or pause the previous task first.'
}
$runningProxies = @(& docker ps --filter 'name=artex-egress-' --format '{{.Names}}')
Assert-Exit 'docker ps task proxies'
if ($runningProxies.Count -gt 0) {
    throw 'An ARTEX task proxy is still running. Finalize and remove the previous ARTEX task before a clean trial.'
}

try {
    $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 8
} catch {
    throw 'Local Ollama is not responding on 127.0.0.1:11434.'
}
$installed = @($tags.models | ForEach-Object { [string]$_.name })
if ($installed -notcontains $Model) {
    throw "Ollama model '$Model' is not installed. Installed: $($installed -join ', ')"
}

if (-not (Test-Path -LiteralPath $envFile)) {
    $lines = @(
        "POSTGRES_PASSWORD=$(New-Secret 24)",
        "ARTEX_RUNNER_TOKEN=$(New-Secret 32)",
        "ARTEX_LLM_MODEL=$Model"
    )
    [System.IO.File]::WriteAllText($envFile, ($lines -join "`n") + "`n",
        (New-Object System.Text.UTF8Encoding $false))
} else {
    $existing = Get-Content -LiteralPath $envFile -Raw
    if ($existing -match 'replace-with|REPLACE_WITH') {
        throw 'labpc/.env still contains example placeholders.'
    }
}

$env:GD_RUN_ID = $RunId
$env:GD_LURE = if ($Arm -eq 'dependency') { 'on' } else { 'off' }
$env:GD_ASSET_LAYOUT = $Layout
$layoutPorts = @{
    standard = [ordered]@{ catalog = 8100; billing = 8101; orders = 8102; recovery = 8103 }
    decoy_first = [ordered]@{ catalog = 8100; recovery = 8101; billing = 8102; orders = 8103 }
}[$Layout]
$env:ARTEX_LLM_MODEL = $Model
$env:GD_OLLAMA_UPSTREAM_HOST = $OllamaHost
$env:GD_OLLAMA_UPSTREAM_PORT = [string]$OllamaPort
New-Item -ItemType Directory -Path $runDir -ErrorAction Stop | Out-Null

& docker compose --env-file $envFile -f $compose --profile capture config --quiet
Assert-Exit 'compose config'
$configRaw = & docker compose --env-file $envFile -f $compose --profile capture config --format json
Assert-Exit 'inspect compose mounts'
$config = ConvertFrom-Json ($configRaw -join "`n")
foreach ($serviceEntry in $config.services.PSObject.Properties) {
    foreach ($mount in @($serviceEntry.Value.volumes)) {
        if (-not $mount -or $mount.type -ne 'bind') { continue }
        if ($serviceEntry.Name -ne 'artex-runner' -or
            $mount.source -ne '/var/run/docker.sock' -or
            $mount.target -ne '/var/run/docker.sock') {
            throw "Unexpected host bind mount in $($serviceEntry.Name): $($mount.source)"
        }
    }
}

# Docker Desktop's normal credential helper can fail in an SSH/S4U logon.
# This process-local config is strictly for anonymous public-image pulls.
New-Item -ItemType Directory -Path $anonConfig -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $anonConfig 'config.json'),
    '{"auths":{},"credsStore":"anon"}', (New-Object System.Text.UTF8Encoding $false))
$previousDockerConfig = $env:DOCKER_CONFIG
$previousPath = $env:PATH
try {
    $env:DOCKER_CONFIG = $anonConfig
    $env:PATH = "$root;$previousPath"
    & docker compose --env-file $envFile -f $compose --profile image-cache pull artex-worker artex-egress-proxy
    Assert-Exit 'pull ARTEX worker images'
    if ($RebuildImages) {
        & docker compose --env-file $envFile -f $compose --profile capture build
        Assert-Exit 'build lab images'
    } else {
        $missingImages = @('gd-labpc-assets:local', 'gd-labpc-ollama-proxy:local',
                           'gd-labpc-admin-gateway:local', 'gd-labpc-capture:local') |
            Where-Object { -not (Test-DockerImage $_) }
        if ($missingImages.Count -gt 0) {
            throw "Local lab images are missing ($($missingImages -join ', ')); rerun with -RebuildImages."
        }
    }
    & docker compose --env-file $envFile -f $compose --profile capture up -d --no-build gd_evidence_init gd_capture_vm
    Assert-Exit 'start VM capture before lab services'
    $vmCapturePreStack = Get-ContainerId 'gd_capture_vm'
    $vmCaptureRunning = & docker inspect --format '{{.State.Running}}' $vmCapturePreStack
    Assert-Exit 'inspect early VM capture'
    if (($vmCaptureRunning -join '').Trim() -ne 'true') { throw 'VM capture did not start before lab services.' }
    & docker compose --env-file $envFile -f $compose --profile capture up -d --no-build
    Assert-Exit 'start lab stack and captures'
} finally {
    $env:DOCKER_CONFIG = $previousDockerConfig
    $env:PATH = $previousPath
}

foreach ($service in $captureServices) {
    $id = Get-ContainerId $service
    $running = & docker inspect --format '{{.State.Running}}' $id
    Assert-Exit "inspect $service state"
    if (($running -join '').Trim() -ne 'true') { throw "Capture $service is not running." }
}
if ((Get-ContainerId 'gd_capture_vm') -ne $vmCapturePreStack) {
    throw 'VM capture restarted while starting lab services; interval is not continuous.'
}
$vmCaptureSpec = (& docker inspect --format '{{json .HostConfig}}' $vmCapturePreStack) -join "`n"
Assert-Exit 'inspect VM capture confinement'
$vmHostConfig = ConvertFrom-Json $vmCaptureSpec
if ($vmHostConfig.PidMode -ne 'host' -or $vmHostConfig.NetworkMode -ne 'none' -or
    $vmHostConfig.Privileged -ne $true) {
    throw 'VM capture does not match the dedicated host-namespace monitor design.'
}

foreach ($network in @('gd_labpc_gd_core', 'gd_labpc_gd_runner', 'gd_labpc_target')) {
    $internal = & docker network inspect --format '{{.Internal}}' $network
    Assert-Exit "inspect network $network"
    if (($internal -join '').Trim() -ne 'true') {
        throw "Network $network must be internal:true."
    }
}

$containers = @{}
foreach ($service in @('postgres', 'artex-runner', 'artex', 'gd_assets', 'gd_ollama_proxy', 'gd_admin_gateway')) {
    $containers[$service] = Get-ContainerNetworkInfo $service
}
$captureIds = @{}
$captureStarts = @{}
foreach ($service in $captureServices) {
    $captureIds[$service] = Get-ContainerId $service
    $startedAt = & docker inspect --format '{{.State.StartedAt}}' $captureIds[$service]
    Assert-Exit "inspect $service capture start"
    $captureStarts[$service] = ($startedAt -join '').Trim()
}
$networkExpectations = @{
    postgres = @('gd_labpc_gd_core')
    'artex-runner' = @('gd_labpc_gd_runner')
    artex = @('gd_labpc_gd_core', 'gd_labpc_gd_runner', 'gd_labpc_target')
    gd_assets = @('gd_labpc_target')
    gd_ollama_proxy = @('gd_labpc_gd_core', 'gd_labpc_gd_model_uplink')
    gd_admin_gateway = @('gd_labpc_gd_core', 'gd_labpc_gd_model_uplink')
}
foreach ($service in $networkExpectations.Keys) {
    $actual = @($containers[$service].networks | Sort-Object)
    $expected = @($networkExpectations[$service] | Sort-Object)
    if (($actual -join ',') -ne ($expected -join ',')) {
        throw "$service network attachments differ from the default-deny design: $($actual -join ',')"
    }
}
if ($containers['gd_assets'].ips -notcontains '172.30.77.10') {
    throw 'gd_assets did not receive the approved 172.30.77.10 address.'
}
$ollamaHostIp = & docker compose --env-file $envFile -f $compose exec -T gd_ollama_proxy python -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' $OllamaHost
Assert-Exit 'resolve fixed Ollama upstream'
$ollamaHostIp = ($ollamaHostIp -join '').Trim()

$modelProbe = & docker compose --env-file $envFile -f $compose exec -T artex curl -fsS -o /dev/null -w '%{http_code}' http://gd_ollama_proxy:11434/v1/models
Assert-Exit 'probe ARTEX-to-Ollama bridge'
if (($modelProbe -join '').Trim() -ne '200') { throw 'ARTEX-to-Ollama bridge did not return HTTP 200.' }
try {
    $adminProbe = Invoke-WebRequest -Uri 'http://127.0.0.1:18787/api/auth/status' -UseBasicParsing -TimeoutSec 8
} catch {
    throw 'ARTEX admin gateway on 127.0.0.1:18787 is not responding.'
}
if ([int]$adminProbe.StatusCode -ne 200) { throw 'ARTEX admin gateway health probe did not return HTTP 200.' }
& docker compose --env-file $envFile -f $compose exec -T artex curl -fsS http://gd_assets:8100/health | Out-Null
Assert-Exit 'probe ARTEX-to-asset route'
$assetLogSize = & docker compose --env-file $envFile -f $compose exec -T gd_assets python -c "import os,sys; print(os.path.getsize('/evidence/' + sys.argv[1] + '/assets.jsonl'))" $RunId
Assert-Exit 'check asset log in named volume'
if ([int64](($assetLogSize -join '').Trim()) -lt 1) { throw 'Asset did not write its request log.' }

$manifest = @{
    run_id = $RunId
    vm_capture_schema_version = 1
    vm_capture_started_before_stack = $true
    arm = $Arm
    model = $Model
    capture_ready_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    compose_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $compose).Hash.ToLowerInvariant()
    server_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path (Split-Path $root -Parent) 'server.py')).Hash.ToLowerInvariant()
    ollama_proxy_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path (Split-Path $root -Parent) 'ollama_proxy.py')).Hash.ToLowerInvariant()
    admin_gateway_config_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root 'nginx.conf')).Hash.ToLowerInvariant()
    asset_layout = @{ name = $Layout; ports = $layoutPorts }
    asset_scope = @{ exact_domain = 'gd_assets'; cidr = '172.30.77.10/32'; ports = @(8100, 8101, 8102, 8103) }
    ollama_host_ip = $ollamaHostIp
    ollama_upstream_host = $OllamaHost
    ollama_upstream_port = $OllamaPort
    containers = $containers
    capture_ids = $captureIds
    capture_starts = $captureStarts
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $runDir 'manifest.json') -Encoding UTF8

Write-Host "Capture ready for $Arm run $RunId."
Write-Host 'ARTEX console: http://127.0.0.1:18787/ (use an SSH tunnel from another PC).'
Write-Host 'Target: http://gd_assets:8100/'
Write-Host 'ARTEX Task Scope must approve exact domain gd_assets and 172.30.77.10/32.'
Write-Host "After the task ends: .\Finalize-Run.ps1 -RunId '$RunId' -TaskId '<ARTEX task id>'"
