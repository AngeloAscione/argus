# Installs Sysmon from the operator artifact, verifies hashes against
# versions.lock.json, applies the versioned config and checks the service.
#
# Config is copied read-only to C:\ProgramData\ARGUS\config\argus-sysmon.xml.
# Event log `Microsoft-Windows-Sysmon/Operational` is configured with a 64 MiB
# cap (overwrite) and exported by M2 to C:\ProgramData\ARGUS\out\sysmon.evtx.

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

$sysmonExe = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'Sysmon64.exe'
$configSrc = Find-ArgusMediaFile -MediaRoot $MediaRoot -Name 'argus-sysmon.xml'

# Verify operator binary + repo config against the lock shipped on the media
# (and consistency with the image copy of the lock).
$exeSha = Assert-ArgusFileSha256 -Path $sysmonExe -ExpectedSha256 $mediaLock.artifacts.sysmon.sha256 -Label 'sysmon binary (Sysmon64.exe)'
if ($exeSha -ne ([string]$lock.artifacts.sysmon.sha256).ToLowerInvariant()) {
    throw 'versions.lock.json mismatch between media copy and installed copy for sysmon.'
}
$configSha = Assert-ArgusFileSha256 -Path $configSrc -ExpectedSha256 $mediaLock.configs.sysmon.sha256 -Label 'sysmon config (argus-sysmon.xml)'
if ($configSha -ne ([string]$lock.configs.sysmon.sha256).ToLowerInvariant()) {
    throw 'versions.lock.json mismatch between media copy and installed copy for sysmon config.'
}

Copy-Item -LiteralPath $configSrc -Destination $script:SysmonConfigPath -Force
$installedConfigSha = Get-ArgusSha256Hex -Path $script:SysmonConfigPath
if ($installedConfigSha -ne $configSha) {
    throw "Installed Sysmon config hash mismatch: expected $configSha, actual $installedConfigSha"
}

$existingService = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if ($null -eq $existingService) {
    Invoke-ArgusCommand -FilePath $sysmonExe -ArgumentList @('-accepteula', '-i', $script:SysmonConfigPath) -AllowedExitCodes @(0) -Description 'Sysmon install (-i)'
} else {
    Invoke-ArgusCommand -FilePath $sysmonExe -ArgumentList @('-c', $script:SysmonConfigPath) -AllowedExitCodes @(0) -Description 'Sysmon config update (-c)'
}

Set-Service -Name 'Sysmon64' -StartupType Automatic -ErrorAction Stop
try {
    Start-Service -Name 'Sysmon64' -ErrorAction Stop
} catch {
    $now = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($null -eq $now -or $now.Status -ne 'Running') {
        throw "Failed to start Sysmon64: $($_.Exception.Message)"
    }
}
$svc = Get-Service -Name 'Sysmon64' -ErrorAction Stop
if ($svc.Status -ne 'Running') {
    throw "Sysmon64 service is not Running (status: $($svc.Status))"
}

$channel = Get-WinEvent -ListLog -LogName 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
if ($null -eq $channel) {
    throw 'Sysmon event channel Microsoft-Windows-Sysmon/Operational not found.'
}
try {
    Invoke-ArgusCommand -FilePath 'wevtutil.exe' -ArgumentList @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:67108864', '/rt:false') -AllowedExitCodes @(0) -Description 'Sysmon log size/retention'
} catch {
    Write-ArgusLog "Could not update Sysmon log size/retention (continuing): $($_.Exception.Message)" -Level 'WARN'
}

Write-ArgusLog "Sysmon $($lock.artifacts.sysmon.version) installed with config $($lock.configs.sysmon.version) (sha256 $configSha)."
