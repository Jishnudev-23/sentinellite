<#
.SYNOPSIS
    Runs the lab validation for SentinelLite in a Windows VM. Never run it on your own computer.

.DESCRIPTION
    Attacks mode runs the Atomic Red Team tests for every ATT&CK technique the rules cover, one at a
    time, records when each ran, and cleans up after it. Normal mode only records a period of
    ordinary use, to count false positives. Both sample the agent's CPU and memory use.

    tools/coverage.py then asks the server which alerts fell in each period and writes
    docs/coverage.md. See docs/validation.md.

.EXAMPLE
    .\validation\Invoke-Validation.ps1 -Mode Attacks -ConfirmLabVM

.EXAMPLE
    .\validation\Invoke-Validation.ps1 -Mode Normal -Minutes 120

.EXAMPLE
    .\validation\Invoke-Validation.ps1 -Mode Attacks -ConfirmLabVM -Techniques T1564.003 -ListOnly
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Attacks', 'Normal')] [string] $Mode,
    # Required for attacks: you confirm that this is a lab VM with a snapshot to go back to.
    [switch] $ConfirmLabVM,
    # Only these techniques. By default, every technique in rules\*.yaml.
    [string[]] $Techniques,
    # Show which tests would run, and run nothing.
    [switch] $ListOnly,
    # Let Atomic Red Team download what its tests need first. Needs internet access.
    [switch] $GetPrereqs,
    [string] $AtomicsFolder = 'C:\AtomicRedTeam\atomics',
    # How long to wait after each test for the agent to notice it and report.
    [int] $SettleSeconds = 20,
    # How long to wait after each cleanup, so that the next test does not get its alerts. Longer than
    # the agent's 10 seconds between autostart checks.
    [int] $CleanupSeconds = 12,
    [int] $TimeoutSeconds = 120,
    # Normal mode: how long to record.
    [int] $Minutes = 120
)

$ErrorActionPreference = 'Stop'
# Atomic Red Team sets a variable named root when it loads, so this one must not be called that.
$projectFolder = Split-Path $PSScriptRoot -Parent
$resultsFolder = Join-Path $PSScriptRoot 'results'
$resultPath = Join-Path $resultsFolder ('{0}-{1:yyyyMMdd-HHmmss}.json' -f $Mode.ToLower(), (Get-Date))

function Test-VirtualMachine {
    $computer = Get-CimInstance Win32_ComputerSystem
    $text = "$($computer.Manufacturer) $($computer.Model)"
    return $text -match 'Virtual|VMware|VirtualBox|innotek|QEMU|KVM|Xen|Parallels|Hyper-V'
}

function Get-RuleTechnique {
    # Each rule lists its techniques on one line, such as: techniques: [T1059.001, T1105]
    $found = foreach ($file in Get-ChildItem (Join-Path $projectFolder 'rules') -Filter *.yaml) {
        $line = Select-String -Path $file.FullName -Pattern '^techniques:\s*\[(.*)\]' | Select-Object -First 1
        if ($line) { $line.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } }
    }
    return $found | Where-Object { $_ } | Sort-Object -Unique
}

function Get-AgentProcess {
    Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" |
        Where-Object { $_.CommandLine -match 'agent\.main' }
}

# The agent's total CPU time and memory now. A venv starts the agent as two processes.
function Get-AgentSample {
    $cpu = 0.0
    $memory = 0
    foreach ($item in Get-AgentProcess) {
        $process = Get-Process -Id $item.ProcessId -ErrorAction SilentlyContinue
        if ($process) {
            $cpu += $process.TotalProcessorTime.TotalSeconds
            $memory += $process.WorkingSet64
        }
    }
    return [pscustomobject]@{ Time = [DateTime]::UtcNow; CpuSeconds = $cpu; MemoryBytes = $memory }
}

function Get-UsageSummary($Samples) {
    $first = $Samples[0]
    $last = $Samples[-1]
    $seconds = ($last.Time - $first.Time).TotalSeconds
    $cores = [Environment]::ProcessorCount
    return [ordered]@{
        cpu_percent  = if ($seconds -gt 0) { [math]::Round(100 * ($last.CpuSeconds - $first.CpuSeconds) / $seconds / $cores, 2) } else { 0 }
        peak_memory_mb = [math]::Round(($Samples | Measure-Object MemoryBytes -Maximum).Maximum / 1MB, 1)
        samples      = $Samples.Count
        cores        = $cores
    }
}

# Called after every step, so that a crash of the VM loses only the step it happened in.
function Save-Result($Data) {
    New-Item -ItemType Directory -Force $resultsFolder | Out-Null
    $Data | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 "$resultPath.new"
    Move-Item -Force "$resultPath.new" $resultPath
}

function Save-NormalResult {
    Save-Result ([ordered]@{
        mode  = 'normal'
        host  = $env:COMPUTERNAME
        start = $started.ToString('o')
        end   = [DateTime]::UtcNow.ToString('o')
        agent = Get-UsageSummary $samples
    })
}

function Save-AttackResult {
    Save-Result ([ordered]@{
        mode  = 'attacks'
        host  = $env:COMPUTERNAME
        start = $started.ToString('o')
        end   = [DateTime]::UtcNow.ToString('o')
        tests = $tests
        agent = Get-UsageSummary $samples
    })
}

# What a test needs that this VM does not have, such as Office. Empty if nothing is missing.
function Get-MissingPrereq($Common) {
    # Atomic Red Team only prints the answer, so read what it prints.
    $text = (Invoke-AtomicTest @Common -CheckPrereqs 6>&1 | ForEach-Object { "$_" }) -join ' '
    if ($text -notmatch 'Prerequisites not met') { return '' }
    $reasons = ($text -replace 'Try installing prereq.*$', '') -split '\[\*\]' | Select-Object -Skip 1
    return 'Needs: ' + (($reasons | ForEach-Object { ($_ -replace '\s+', ' ').Trim() }) -join '; ')
}

# The Atomic Red Team installer puts the module next to the atomics folder, where PowerShell does
# not look by itself.
function Find-AtomicModule {
    $installed = Join-Path (Split-Path $AtomicsFolder -Parent) 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'
    if (Test-Path $installed) {
        return $installed
    } elseif (Get-Module -ListAvailable invoke-atomicredteam) {
        return 'invoke-atomicredteam'
    } else {
        throw "Invoke-AtomicRedTeam is not installed: $installed is missing. See docs/validation.md."
    }
}

# Runs a test, or its cleanup, in a PowerShell of its own. Atomic Red Team has a time limit too, but
# then it waits until every process of the test is gone. One that does not end would block the run.
# Returns a note if something went wrong.
function Invoke-AtomicStep([string] $Module, $Common, [int] $LimitSeconds, [string] $Options) {
    $quote = { "'" + ($args[0] -replace "'", "''") + "'" }
    $command = 'try {{ Import-Module {0}; Invoke-AtomicTest {1} -TestNumbers {2} -PathToAtomicsFolder {3} {4} }} catch {{ Write-Warning $_; exit 9 }}; exit 0' -f (
        (& $quote $Module), $Common.AtomicTechnique, $Common.TestNumbers, (& $quote $Common.PathToAtomicsFolder), $Options)
    $process = Start-Process powershell.exe -ArgumentList "-NoProfile -Command $command" -NoNewWindow -PassThru
    $null = $process.Handle  # Without this, ExitCode stays empty.
    if (-not $process.WaitForExit($LimitSeconds * 1000)) {
        cmd.exe /c "taskkill /PID $($process.Id) /T /F >nul 2>&1"
        return "Stopped after $LimitSeconds seconds"
    }
    if ($process.ExitCode -ne 0) { return 'Error: Atomic Red Team could not run this step' }
    return ''
}

if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') { throw 'Run this on Windows.' }
if (-not (Get-AgentProcess)) {
    Write-Warning 'No SentinelLite agent is running. Start it first, or nothing will be detected.'
}

if ($Mode -eq 'Normal') {
    Write-Host "Recording $Minutes minutes of normal use. Use the computer as usual; press Ctrl+C to stop early."
    $started = [DateTime]::UtcNow
    $samples = @(Get-AgentSample)
    try {
        while (([DateTime]::UtcNow - $started).TotalMinutes -lt $Minutes) {
            Start-Sleep -Seconds 30
            $samples += Get-AgentSample
            Save-NormalResult
        }
    } finally {
        Save-NormalResult
        Write-Host "Saved $resultPath"
    }
    return
}

# Attacks

if (-not $ConfirmLabVM) {
    throw 'Attack simulations run only in a lab VM. Add -ConfirmLabVM to confirm that this is one, with a snapshot.'
}
if (-not (Test-VirtualMachine)) {
    throw 'This computer does not look like a virtual machine, so nothing was run.'
}
# Not inside a function: the types that the module defines would be gone when it returns.
$module = Find-AtomicModule
Import-Module $module -Global
if (-not $Techniques) { $Techniques = Get-RuleTechnique }
# "powershell -File" passes T1564.003,T1490 as one text.
$Techniques = @($Techniques -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$plan = foreach ($technique in $Techniques) {
    $file = Join-Path $AtomicsFolder "$technique\$technique.yaml"
    if (-not (Test-Path $file)) {
        [pscustomobject]@{ Technique = $technique; Number = $null; Name = 'No Atomic Red Team test for this technique' }
        continue
    }
    $number = 0
    foreach ($test in (Get-AtomicTechnique -Path $file).atomic_tests) {
        $number++
        if ($test.supported_platforms -contains 'windows') {
            [pscustomobject]@{ Technique = $technique; Number = $number; Name = $test.name }
        }
    }
}

$plan | Format-Table -AutoSize
if ($ListOnly) { return }

$tests = @()
$samples = @(Get-AgentSample)
$started = [DateTime]::UtcNow
foreach ($item in $plan) {
    if ($null -eq $item.Number) {
        $tests += [ordered]@{ technique = $item.Technique; number = $null; name = $item.Name; start = $null; end = $null; ran = $false }
        continue
    }
    Write-Host "`n=== $($item.Technique)-$($item.Number): $($item.Name)"
    $common = @{ AtomicTechnique = $item.Technique; TestNumbers = $item.Number; PathToAtomicsFolder = $AtomicsFolder }
    $note = ''
    try {
        if ($GetPrereqs) { Invoke-AtomicTest @common -GetPrereqs | Out-Host }
        $missing = Get-MissingPrereq $common
        if ($missing) {
            Write-Host "Not run. $missing"
            $tests += [ordered]@{
                technique = $item.Technique; number = $item.Number; name = $item.Name
                start = $null; end = $null; ran = $false; note = $missing
            }
            Save-AttackResult
            continue
        }
        $start = [DateTime]::UtcNow
        # Atomic Red Team's own limit comes first, because it also saves what the test printed.
        $note = Invoke-AtomicStep $module $common ($TimeoutSeconds + 60) "-TimeoutSeconds $TimeoutSeconds"
        if ($note) { Write-Warning $note }
    } catch {
        $start = if ($start) { $start } else { [DateTime]::UtcNow }
        $note = "Error: $($_.Exception.Message)"
        Write-Warning $note
    }
    Start-Sleep -Seconds $SettleSeconds
    $end = [DateTime]::UtcNow
    $samples += Get-AgentSample
    $cleanupNote = Invoke-AtomicStep $module $common ($TimeoutSeconds + 60) '-Cleanup'
    if ($cleanupNote) { Write-Warning "Cleanup: $cleanupNote" }
    Start-Sleep -Seconds $CleanupSeconds
    $tests += [ordered]@{
        technique = $item.Technique; number = $item.Number; name = $item.Name
        start = $start.ToString('o'); end = $end.ToString('o'); ran = $true; note = $note
    }
    $start = $null
    Save-AttackResult
}

Save-AttackResult
Write-Host "Saved $resultPath"
Write-Host 'Done. Revert the VM to its snapshot when you have made the report.'
