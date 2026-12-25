# Installs frida-server and the versioned guest trace script for the
# non-privileged analysis user `argus`.
#
# M2 contract:
#   - frida-server listens on 0.0.0.0:27042 inside the guest (the only NIC is
#     the isolated QEMU user-mode management network, restrict=on; hostfwd
#     tcp:127.0.0.1:<port>-:27042 reaches it).
#   - runs as the standard `argus` user via the logon scheduled task
#     `ArgusFridaServer` (Interactive, Limited) — never as a SYSTEM service.
#   - firewall rule allows inbound TCP 27042 only from the QEMU user-net
#     gateway 10.0.2.2.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$MediaRoot,
    [Parameter(Mandatory = $true)][string]$LockPath,
    [string]$ListenHost = '0.0.0.0',
    [ValidateRange(1, 65535)][int]$Port = 27042
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

$lock = Read-ArgusLock -Path $LockPath
$mediaLock = Read-ArgusLock -Path (Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'versions.lock.json')

$fridaServerSrc = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'frida-server.exe'
$scriptSrc = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'argus-trace.js'
$apiListSrc = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'api-list.json'

Assert-ArgusFileSha256 -Path $fridaServerSrc -ExpectedSha256 $mediaLock.artifacts.frida_server.sha256 -Label 'frida-server.exe' | Out-Null
Assert-ArgusFileSha256 -Path $scriptSrc -ExpectedSha256 $mediaLock.configs.frida_script.sha256 -Label 'argus-trace.js' | Out-Null
Assert-ArgusFileSha256 -Path $apiListSrc -ExpectedSha256 $mediaLock.configs.frida_api_list.sha256 -Label 'api-list.json' | Out-Null

if (([string]$mediaLock.artifacts.frida_server.sha256).ToLowerInvariant() -ne ([string]$lock.artifacts.frida_server.sha256).ToLowerInvariant() -or
    ([string]$mediaLock.configs.frida_script.sha256).ToLowerInvariant() -ne ([string]$lock.configs.frida_script.sha256).ToLowerInvariant() -or
    ([string]$mediaLock.configs.frida_api_list.sha256).ToLowerInvariant() -ne ([string]$lock.configs.frida_api_list.sha256).ToLowerInvariant()) {
    throw 'versions.lock.json mismatch between media copy and installed copy for Frida assets.'
}

Copy-Item -LiteralPath $fridaServerSrc -Destination $script:ArgusFridaExe -Force
Copy-Item -LiteralPath $scriptSrc -Destination $script:FridaScriptPath -Force
Copy-Item -LiteralPath $apiListSrc -Destination $script:FridaApiListPath -Force

# Keep executable/read ACLs explicit (bin/ inherits read+execute for Users).
$argusUser = "$env:COMPUTERNAME\argus"
$localUser = Get-LocalUser -Name 'argus' -ErrorAction SilentlyContinue
if ($null -eq $localUser) {
    throw "Required standard user 'argus' does not exist."
}

$ruleName = "ArgusFridaServer-$Port"
$existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if ($null -ne $existingRule) {
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
}
$localAddress = $ListenHost
if ($ListenHost -eq '0.0.0.0') { $localAddress = 'Any' }
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol TCP `
    -LocalAddress $localAddress -LocalPort $Port -RemoteAddress '10.0.2.2' -Profile Any `
    -Description 'ARGUS management-only Frida server (QEMU user-net hostfwd source)' -ErrorAction Stop | Out-Null
Write-ArgusLog "Firewall rule '$ruleName' allows TCP $Port from 10.0.2.2 only."

$action = New-ScheduledTaskAction -Execute $script:ArgusFridaExe -Argument ("-l {0}:{1}" -f $ListenHost, $Port) -WorkingDirectory $script:ArgusBinDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $argusUser
$principal = New-ScheduledTaskPrincipal -UserId $argusUser -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $script:ArgusFridaTask -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'ARGUS Frida server: analysis user argus, logon start, management port 27042 only' -Force | Out-Null

$task = Get-ScheduledTask -TaskName $script:ArgusFridaTask -ErrorAction Stop
if ($task.Principal.UserId -notmatch '\\argus$') {
    throw "Unexpected principal for $($script:ArgusFridaTask): $($task.Principal.UserId)"
}
Write-ArgusLog "Frida $($lock.artifacts.frida_server.version) installed at $($script:ArgusFridaExe); task $($script:ArgusFridaTask) runs as $argusUser on logon listening on ${ListenHost}:$Port."
