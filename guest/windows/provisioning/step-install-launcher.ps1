# Installs argus-launcher and registers the on-demand scheduled task
# `ArgusLauncher`, which M2 triggers with `schtasks /Run /TN ArgusLauncher`
# over QGA. The task runs as the non-privileged `argus` user (Interactive,
# Limited), never as SYSTEM.
#
# Contract paths (aligned with argus-hypervisor / QemuConfig):
#   executable : C:\ProgramData\ARGUS\argus-launcher.exe
#   run dir    : C:\ProgramData\ARGUS\run
#   job        : C:\ProgramData\ARGUS\run\job.json
#                {"sample_path":"C:\\Users\\Public\\Downloads\\argus-sample.bin","timeout_seconds":N}
#   started    : C:\ProgramData\ARGUS\run\started.json  {"pid":N}
#   resume     : C:\ProgramData\ARGUS\run\resume.flag   bytes "resume\n"
#   result     : C:\ProgramData\ARGUS\run\result.json   {"exit_code":N|null,"timed_out":bool}

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$MediaRoot,
    [Parameter(Mandatory = $true)][string]$LockPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

$lock = Read-ArgusLock -Path $LockPath
$mediaLock = Read-ArgusLock -Path (Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'versions.lock.json')

$launcherSrc = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'argus-launcher.exe'
Assert-ArgusFileSha256 -Path $launcherSrc -ExpectedSha256 $mediaLock.artifacts.argus_launcher.sha256 -Label 'argus-launcher.exe' | Out-Null
if (([string]$mediaLock.artifacts.argus_launcher.sha256).ToLowerInvariant() -ne ([string]$lock.artifacts.argus_launcher.sha256).ToLowerInvariant()) {
    throw 'versions.lock.json mismatch between media copy and installed copy for argus-launcher.'
}

Copy-Item -LiteralPath $launcherSrc -Destination $script:ArgusLauncherExe -Force
$installedSha = Get-ArgusSha256Hex -Path $script:ArgusLauncherExe
if ($installedSha -ne ([string]$lock.artifacts.argus_launcher.sha256).ToLowerInvariant()) {
    throw "Installed launcher hash mismatch: $installedSha"
}

$argusUser = "$env:COMPUTERNAME\argus"
$localUser = Get-LocalUser -Name 'argus' -ErrorAction SilentlyContinue
if ($null -eq $localUser) {
    throw "Required standard user 'argus' does not exist."
}

# No trigger: M2 triggers the task per analysis via QGA `schtasks /Run`.
$action = New-ScheduledTaskAction -Execute $script:ArgusLauncherExe -WorkingDirectory $script:ArgusRunDir
$principal = New-ScheduledTaskPrincipal -UserId $argusUser -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2) -RestartCount 0
Register-ScheduledTask -TaskName $script:ArgusLauncherTask -Action $action -Principal $principal `
    -Settings $settings `
    -Description 'ARGUS sample launcher: runs sample suspended as argus, controlled by run\job.json and run\resume.flag' -Force | Out-Null

$task = Get-ScheduledTask -TaskName $script:ArgusLauncherTask -ErrorAction Stop
if ($task.Principal.UserId -notmatch '\\argus$') {
    throw "Unexpected principal for $($script:ArgusLauncherTask): $($task.Principal.UserId)"
}
if ($null -ne $task.Triggers -and @($task.Triggers).Count -gt 0) {
    throw "$($script:ArgusLauncherTask) must be on-demand only (no triggers)."
}

Write-ArgusLog "argus-launcher $($lock.artifacts.argus_launcher.version) installed at $($script:ArgusLauncherExe); task $($script:ArgusLauncherTask) runs as $argusUser on demand."
