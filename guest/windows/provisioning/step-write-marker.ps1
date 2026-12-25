# Writes the image marker contract:
#   - C:\ProgramData\ARGUS\image-id.txt  : one line, deterministic image ID
#                                          `argus-win-x86_64-<first16 of lock sha256>`
#   - C:\ProgramData\ARGUS\image-marker.json : rich audit metadata (versions,
#                                          config hashes, paths, listen address)
#
# The image ID is derived from the SHA-256 of the installed
# versions.lock.json so it can be reproduced by scripts/manifest.sh from the
# same lock file without booting the image.

[CmdletBinding()]
param(
    [string]$LockPath = 'C:\ProgramData\ARGUS\config\versions.lock.json',
    [string]$FridaListenHost = '0.0.0.0',
    [ValidateRange(1, 65535)][int]$FridaPort = 27042
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

$lock = Read-ArgusLock -Path $LockPath
$lockSha = Get-ArgusSha256Hex -Path $LockPath
$imageId = 'argus-win-x86_64-' + $lockSha.Substring(0, 16)
$builtAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$currentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$productName = [string](Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'ProductName')
$displayVersion = [string](Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'DisplayVersion')
if ([string]::IsNullOrWhiteSpace($displayVersion)) {
    $displayVersion = [string](Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'ReleaseId')
}
$build = [string](Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'CurrentBuild')
if ([string]::IsNullOrWhiteSpace($build)) {
    $build = [string](Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'CurrentBuildNumber')
}
$ubr = Get-ArgusRegistryValueOrNull -Path $currentVersion -Name 'UBR'
$family = 'windows-unknown'
if ($build -match '^\d+$') {
    if ([int]$build -ge 22000) { $family = 'windows-11' } else { $family = 'windows-10' }
}

$marker = [ordered]@{
    schema_version = '1.0'
    type           = 'argus.golden_image.marker'
    image_id       = $imageId
    built_at_utc   = $builtAt
    lock_sha256    = $lockSha
    hostname       = $env:COMPUTERNAME
    windows        = [ordered]@{
        product_name    = $productName
        display_version = $displayVersion
        build           = $build
        ubr             = $ubr
        family          = $family
        architecture    = 'x86_64'
    }
    versions       = [ordered]@{
        windows           = $lock.windows.version
        virtio_win        = $lock.virtio_win.version
        qemu_guest_agent  = $lock.virtio_win.version
        qemu_host         = $lock.qemu.host_version
        sysmon            = $lock.artifacts.sysmon.version
        frida_server      = $lock.artifacts.frida_server.version
        argus_launcher    = $lock.artifacts.argus_launcher.version
    }
    configs        = [ordered]@{
        sysmon          = [ordered]@{ version = $lock.configs.sysmon.version; sha256 = ([string]$lock.configs.sysmon.sha256).ToLowerInvariant() }
        frida_script    = [ordered]@{ version = $lock.configs.frida_script.version; sha256 = ([string]$lock.configs.frida_script.sha256).ToLowerInvariant() }
        frida_api_list  = [ordered]@{ version = $lock.configs.frida_api_list.version; sha256 = ([string]$lock.configs.frida_api_list.sha256).ToLowerInvariant() }
    }
    launcher       = [ordered]@{
        path        = $script:ArgusLauncherExe
        task_name   = $script:ArgusLauncherTask
        run_dir     = $script:ArgusRunDir
        job_file    = (Join-Path $script:ArgusRunDir 'job.json')
        started_file = (Join-Path $script:ArgusRunDir 'started.json')
        resume_flag = (Join-Path $script:ArgusRunDir 'resume.flag')
        result_file = (Join-Path $script:ArgusRunDir 'result.json')
    }
    frida          = [ordered]@{
        task_name   = $script:ArgusFridaTask
        listen_host = $FridaListenHost
        port        = $FridaPort
    }
    paths          = [ordered]@{
        argus_root     = $script:ArgusRoot
        config_dir     = $script:ArgusConfigDir
        bin_dir        = $script:ArgusBinDir
        run_dir        = $script:ArgusRunDir
        out_dir        = $script:ArgusOutDir
        sample_dir     = $script:PublicSampleDir
        sample_path    = $script:PublicSamplePath
        sysmon_evtx    = $script:SysmonExportPath
        image_marker   = $script:ArgusMarkerJson
        image_id_file  = $script:ArgusImageIdFile
    }
}

Write-ArgusFileUtf8NoBom -Path $script:ArgusMarkerJson -Content ($marker | ConvertTo-Json -Depth 10)
Write-ArgusFileUtf8NoBom -Path $script:ArgusImageIdFile -Content ($imageId + "`n")
Write-ArgusLog "Image marker written: image_id=$imageId lock_sha256=$lockSha"
