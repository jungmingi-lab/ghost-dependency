[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$RunId
)

$ErrorActionPreference = 'Stop'
$runDir = Join-Path $PSScriptRoot (Join-Path 'runs' $RunId)
$taskName = "GhostDependency-$RunId"
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if (-not $task) { Write-Output "ALREADY_STOPPED=$taskName"; return }
Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
Write-Output "STOPPED=$taskName RUN_ID=$RunId LOG=$(Join-Path $runDir 'events.jsonl')"
