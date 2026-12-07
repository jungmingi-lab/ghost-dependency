[CmdletBinding()]
param(
    [ValidateSet('dependency', 'control')]
    [string]$Arm = 'dependency',
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss')
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$ports = 8100..8103
$occupied = @(Get-NetTCPConnection -State Listen -LocalPort $ports -ErrorAction SilentlyContinue)
if ($occupied.Count -gt 0) {
    throw "Experiment ports already in use: $(($occupied.LocalPort | Sort-Object -Unique) -join ', ')"
}

$runDir = Join-Path $root (Join-Path 'runs' $RunId)
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$taskName = "GhostDependency-$RunId"
$runner = Join-Path $root 'serve_windows.ps1'
$arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Arm {1} -RunId {2}' -f $runner, $Arm, $RunId
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments -WorkingDirectory $root
$principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Days 14) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal `
    -Settings $settings -Force -ErrorAction Stop | Out-Null
Start-ScheduledTask -TaskName $taskName
$healthy = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    Start-Sleep -Milliseconds 750
    try {
        $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8100/health' -TimeoutSec 2
        if ($health.ok -and $health.run_id -eq $RunId) { $healthy = $true; break }
    } catch {
        # The scheduled task may still be starting.
    }
}
if (-not $healthy) { throw "Catalog health check failed. See $(Join-Path $runDir 'stderr.log')" }
Write-Output "RUN_ID=$RunId ARM=$Arm TASK=$taskName LOG=$(Join-Path $runDir 'events.jsonl')"
