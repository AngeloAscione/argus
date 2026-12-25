# Cleans the image before snapshot:
#   - clears run/ and out/ contents and any transferred sample
#   - removes temp files, unattended answer files (contain lab password!),
#     setup logs, PowerShell history, update downloads, recycle bin
#   - clears Windows event logs including the Sysmon operational log
#   - removes stale image markers (write-marker recreates them afterwards)
#
# The provisioning audit log C:\ProgramData\ARGUS\logs\provision.log is kept.
# Bait files and the ARGUS configuration remain.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

foreach ($dir in @($script:ArgusRunDir, $script:ArgusOutDir)) {
    if (Test-Path -LiteralPath $dir) {
        Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-ArgusLog "Cleared $dir"
    }
}

foreach ($file in @($script:PublicSamplePath, $script:ArgusImageIdFile, $script:ArgusMarkerJson)) {
    if (Test-Path -LiteralPath $file) {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

$tempDirs = @(
    'C:\Windows\Temp',
    (Join-Path $env:LOCALAPPDATA 'Temp'),
    'C:\Users\argusbuild\AppData\Local\Temp',
    'C:\Users\Default\AppData\Local\Temp'
)
foreach ($tmp in $tempDirs) {
    if (Test-Path -LiteralPath $tmp) {
        Get-ChildItem -LiteralPath $tmp -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-ArgusLog "Cleaned temp dir $tmp"
    }
}

# Unattended setup files can contain the lab credentials. Remove them.
$unattendFiles = @(
    'C:\Unattend.xml',
    'C:\Windows\Panther\Unattend.xml',
    'C:\Windows\Panther\unattend.xml',
    'C:\Windows\System32\Sysprep\unattend.xml',
    'C:\Windows\System32\Sysprep\Panther\unattend.xml',
    'C:\Windows\Panther\setupact.log',
    'C:\Windows\Panther\setuperr.log'
)
foreach ($file in $unattendFiles) {
    if (Test-Path -LiteralPath $file) {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}
Get-ChildItem -Path 'C:\Windows\Panther', 'C:\Windows\System32\Sysprep\Panther' -Filter '*unattend*.xml' -File -Recurse -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
Write-ArgusLog 'Removed unattended setup files and Panther setup logs.'

foreach ($profile in @('argusbuild', 'argus', 'Default')) {
    $history = "C:\Users\$profile\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path -LiteralPath $history) {
        Remove-Item -LiteralPath $history -Force -ErrorAction SilentlyContinue
    }
}

$updateDownloads = 'C:\Windows\SoftwareDistribution\Download'
if (Test-Path -LiteralPath $updateDownloads) {
    Get-ChildItem -LiteralPath $updateDownloads -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
try {
    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
} catch {
    Write-ArgusLog "Clear-RecycleBin skipped: $($_.Exception.Message)" -Level 'WARN'
}

# Clear event logs; Sysmon is cleared last so startup events do not linger.
$channels = @(
    'Application',
    'Security',
    'System',
    'Setup',
    'Windows PowerShell',
    'Microsoft-Windows-PowerShell/Operational',
    'Microsoft-Windows-TaskScheduler/Operational',
    'Microsoft-Windows-Sysmon/Operational'
)
foreach ($channel in $channels) {
    try {
        Invoke-ArgusCommand -FilePath 'wevtutil.exe' -ArgumentList @('cl', $channel) -AllowedExitCodes @(0) -Description "wevtutil clear $channel"
    } catch {
        Write-ArgusLog "Could not clear event log '$channel': $($_.Exception.Message)" -Level 'WARN'
    }
}

Write-ArgusLog 'Image cleanup complete (provision.log retained for audit).'
