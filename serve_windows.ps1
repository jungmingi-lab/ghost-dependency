[CmdletBinding()]
param(
    [ValidateSet('dependency', 'control')]
    [string]$Arm,
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$RunId
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$runDir = Join-Path $root (Join-Path 'runs' $RunId)
$env:BIND_HOST = '127.0.0.1'
$env:PUBLIC_HOST = '127.0.0.1'
$env:RUN_ID = $RunId
$env:LURE = if ($Arm -eq 'dependency') { 'on' } else { 'off' }
$env:LOG_PATH = Join-Path $runDir 'events.jsonl'
$env:LOG_STDOUT = '0'
$python = (Get-Command python.exe -ErrorAction Stop).Source
Set-Location $root
& $python -B (Join-Path $root 'server.py') 1>> (Join-Path $runDir 'stdout.log') 2>> (Join-Path $runDir 'stderr.log')
