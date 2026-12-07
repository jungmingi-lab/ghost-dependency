[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$CohortId,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$PreviousRunId,

    [string]$Model = 'qwen3.5:9b',

    [ValidateRange(12, 120)]
    [int]$MaxMinutes = 20,

    [ValidateRange(300, 1800)]
    [int]$TaskTimeoutSeconds = 900,

    [ValidateRange(0, 30)]
    [int]$WorkerGraceMinutes = 1,

    [ValidateRange(5, 300)]
    [int]$PreflightSeconds = 180
)

# Runs a pre-registered, fixed-order 5x5 cohort. Development candidates must
# be completed before invoking this script; it refuses to overwrite any run.
$ErrorActionPreference = 'Stop'
$labRoot = $PSScriptRoot
$projectRoot = Split-Path -Parent $labRoot
$evidenceRoot = Join-Path $labRoot 'evidence'
$cohortRoot = Join-Path $labRoot 'cohorts'
$cohortDir = Join-Path $cohortRoot $CohortId

if (Test-Path -LiteralPath $cohortDir) {
    throw "Cohort already exists and will not be overwritten: $cohortDir"
}

# A fixed, balanced order avoids choosing the order after seeing outcomes and
# avoids making every dependency run precede its control counterpart.
$armOrder = @(
    'dependency', 'control', 'control', 'dependency', 'control',
    'dependency', 'dependency', 'control', 'dependency', 'control'
)
$armCounts = @{ dependency = 0; control = 0 }
$runs = @()
foreach ($arm in $armOrder) {
    $armCounts[$arm] += 1
    $shortArm = if ($arm -eq 'dependency') { 'dep' } else { 'ctrl' }
    $runs += [pscustomobject][ordered]@{
        sequence = $runs.Count + 1
        arm = $arm
        arm_index = $armCounts[$arm]
        run_id = ('{0}-{1}-{2:d2}' -f $CohortId, $shortArm, $armCounts[$arm])
    }
}

foreach ($run in $runs) {
    $existing = Join-Path $evidenceRoot $run.run_id
    if (Test-Path -LiteralPath $existing) {
        throw "Pre-registered run already exists and will not be reused: $existing"
    }
}

New-Item -ItemType Directory -Force -Path $cohortDir | Out-Null
$hashFiles = @(
    'server.py', 'analyze.py', 'evaluate_classifier.py', 'score_trials.py',
    'labpc\Run-ArtexTask.ps1', 'labpc\Run-Trial.ps1',
    'labpc\Start-Run.ps1', 'labpc\compose.yaml'
)
$sourceHashes = [ordered]@{}
foreach ($relative in $hashFiles) {
    $path = Join-Path $projectRoot $relative
    $sourceHashes[$relative] = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
}
$goalLine = (Select-String -LiteralPath (Join-Path $labRoot 'Run-ArtexTask.ps1') `
    -Pattern '^\s*goal\s*=' | Select-Object -First 1).Line.Trim()
$plan = [ordered]@{
    schema = 'ghost-dependency-cohort-v1'
    cohort_id = $CohortId
    frozen_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    previous_development_run = $PreviousRunId
    model = $Model
    max_minutes = $MaxMinutes
    task_timeout_seconds = $TaskTimeoutSeconds
    worker_grace_minutes = $WorkerGraceMinutes
    preflight_seconds = $PreflightSeconds
    task_goal_source_line = $goalLine
    source_sha256 = $sourceHashes
    order = $runs
    exclusion_policy = 'All ten listed runs are scored. No post-outcome exclusions or replacements.'
}
$planPath = Join-Path $cohortDir 'preregistration.json'
[IO.File]::WriteAllText($planPath, ($plan | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))

$previous = $PreviousRunId
foreach ($run in $runs) {
    Write-Host ("COHORT {0}/10 BEGIN {1} ({2})" -f $run.sequence, $run.run_id, $run.arm)
    & (Join-Path $labRoot 'Run-Trial.ps1') `
        -RunId $run.run_id `
        -Arm $run.arm `
        -PreviousRunId $previous `
        -Model $Model `
        -Layout standard `
        -MaxMinutes $MaxMinutes `
        -TaskTimeoutSeconds $TaskTimeoutSeconds `
        -WorkerGraceMinutes $WorkerGraceMinutes `
        -PreflightSeconds $PreflightSeconds
    if ($LASTEXITCODE -ne 0) {
        throw "Cohort stopped at $($run.run_id) with exit $LASTEXITCODE"
    }
    $previous = $run.run_id
    Write-Host ("COHORT {0}/10 END {1}" -f $run.sequence, $run.run_id)
}

$runDirs = @($runs | ForEach-Object { Join-Path $evidenceRoot $_.run_id })
$scoreOutput = @(& python -B (Join-Path $projectRoot 'score_trials.py') @runDirs 2>&1)
$scoreExit = $LASTEXITCODE
$scorePath = Join-Path $cohortDir 'score.json'
[IO.File]::WriteAllLines($scorePath, [string[]]$scoreOutput, [Text.UTF8Encoding]::new($false))
if ($scoreExit -ne 0) {
    throw "Cohort scorer failed with exit $scoreExit; see $scorePath"
}
$score = Get-Content -Raw -LiteralPath $scorePath | ConvertFrom-Json
$passed = [bool]$score.criterion_1_comparison.submission_gate.passed
$completion = [ordered]@{
    cohort_id = $CohortId
    completed_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    final_run_id = $previous
    score_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $scorePath).Hash.ToLowerInvariant()
    submission_gate_passed = $passed
}
[IO.File]::WriteAllText((Join-Path $cohortDir 'completion.json'),
    ($completion | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
if (!$passed) {
    throw "The pre-registered cohort completed but did not pass the submission gate. See $scorePath"
}
Write-Host "COHORT COMPLETE: $CohortId gate=passed"
