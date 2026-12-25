# ARGUS Windows Golden Image — main provisioning entry point.
#
# Invoked on first logon by autounattend/Autounattend.xml, running as the
# administrator build account `argusbuild`:
#   provision.ps1 -MediaRoot <drive:\>
#
# Steps (all scripts live next to this file on the ARGUS_PROV media, or in
# C:\ProgramData\ARGUS\bin for smoke-time verification):
#   1. validate layout/ACLs, locate media, copy + parse versions.lock.json
#   2. QGA from virtio-win ISO; Sysmon; Frida server (as argus, logon task);
#      argus-launcher (as argus, scheduled task `ArgusLauncher`)
#   3. disable Windows Update/telemetry/Defender for the disposable analysis
#      profile (loud lab-only warnings), configure AutoLogon as `argus`
#   4. create synthetic bait files
#   5. clear logs/temp/setup leftovers, verify readiness, write image marker
#   6. power off so Packer can finalize the qcow2
#
# On failure the script writes C:\ProgramData\ARGUS\provision-failed.flag and
# still powers off (Packer uses communicator "none"); scripts/smoke-test.sh
# rejects an image without the image marker or with the failure flag.

[CmdletBinding()]
param(
    [AllowEmptyString()][string]$MediaRoot = '',
    # LAB-ONLY default matching autounattend/Autounattend.xml. Rotate before
    # using the image outside an isolated, disposable lab.
    [string]$ArgusPassword = 'Argus-Lab-Only-2026!',
    [string]$FridaListenHost = '0.0.0.0',
    [ValidateRange(1, 65535)][int]$FridaPort = 27042,
    [switch]$DisableBuildAccount,
    [switch]$SkipShutdown
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$exitCode = 1
try {
    Assert-ArgusAdministrator
    if (-not (Test-Path -LiteralPath $script:ArgusRoot)) {
        New-Item -ItemType Directory -Path $script:ArgusRoot -Force | Out-Null
    }
    if (Test-Path -LiteralPath $script:ArgusFailureFlag) {
        Remove-Item -LiteralPath $script:ArgusFailureFlag -Force
    }
    Write-ArgusLog 'ARGUS Golden Image provisioning started.'
    if ($ArgusPassword -eq 'Argus-Lab-Only-2026!') {
        Write-ArgusLog 'Using LAB-ONLY default credentials; rotate before any non-isolated use.' -Level 'WARN'
    }

    Ensure-ArgusLayout

    $resolvedMediaRoot = Resolve-ArgusMediaRoot -MediaRoot $MediaRoot
    Write-ArgusLog "Provisioning media root: $resolvedMediaRoot"

    $mediaLockPath = Find-ArgusMediaFile -MediaRoot $resolvedMediaRoot -Name 'versions.lock.json'
    $lock = Read-ArgusLock -Path $mediaLockPath
    Copy-Item -LiteralPath $mediaLockPath -Destination $script:LockPathInImage -Force
    Write-ArgusLog "Copied versions.lock.json to $($script:LockPathInImage)"

    # Copy readiness tooling into the image so smoke tests can invoke it
    # without the provisioning media.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'common.ps1') -Destination (Join-Path $script:ArgusBinDir 'common.ps1') -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'step-verify-readiness.ps1') -Destination (Join-Path $script:ArgusBinDir 'step-verify-readiness.ps1') -Force

    Write-ArgusLog '--- Step: install QEMU Guest Agent (virtio-win ISO) ---'
    & (Join-Path $PSScriptRoot 'step-install-qga.ps1')

    Write-ArgusLog '--- Step: install Sysmon + versioned config ---'
    & (Join-Path $PSScriptRoot 'step-install-sysmon.ps1') -MediaRoot $resolvedMediaRoot -LockPath $script:LockPathInImage

    Write-ArgusLog '--- Step: install Frida server (argus user, logon task) ---'
    & (Join-Path $PSScriptRoot 'step-install-frida.ps1') -MediaRoot $resolvedMediaRoot -LockPath $script:LockPathInImage -ListenHost $FridaListenHost -Port $FridaPort

    Write-ArgusLog '--- Step: install argus-launcher ---'
    & (Join-Path $PSScriptRoot 'step-install-launcher.ps1') -MediaRoot $resolvedMediaRoot -LockPath $script:LockPathInImage

    Write-ArgusLog '--- Step: configure analysis profile ---'
    & (Join-Path $PSScriptRoot 'step-configure-profile.ps1') -ArgusPassword $ArgusPassword

    Write-ArgusLog '--- Step: create synthetic bait files ---'
    & (Join-Path $PSScriptRoot 'step-create-bait.ps1')

    Write-ArgusLog '--- Step: clean image (logs/temp/setup leftovers) ---'
    & (Join-Path $PSScriptRoot 'step-cleanup-image.ps1')

    Write-ArgusLog '--- Step: verify readiness ---'
    & (Join-Path $PSScriptRoot 'step-verify-readiness.ps1') -MediaRoot $resolvedMediaRoot -LockPath $script:LockPathInImage -FridaListenHost $FridaListenHost -FridaPort $FridaPort

    Write-ArgusLog '--- Step: write image marker ---'
    & (Join-Path $PSScriptRoot 'step-write-marker.ps1') -LockPath $script:LockPathInImage -FridaListenHost $FridaListenHost -FridaPort $FridaPort

    if ($DisableBuildAccount) {
        try {
            Disable-LocalUser -Name 'argusbuild' -ErrorAction Stop
            Write-ArgusLog 'Disabled build administrator account argusbuild (opt-in -DisableBuildAccount).' -Level 'WARN'
        } catch {
            Write-ArgusLog "Could not disable argusbuild: $($_.Exception.Message)" -Level 'WARN'
        }
    }

    Write-ArgusLog 'ARGUS provisioning completed successfully.'
    $exitCode = 0
} catch {
    $message = $_.Exception.Message
    try {
        Write-ArgusLog "Provisioning FAILED: $message" -Level 'ERROR'
    } catch {
        Write-Host "Provisioning FAILED: $message"
    }
    try {
        if (-not (Test-Path -LiteralPath $script:ArgusRoot)) {
            New-Item -ItemType Directory -Path $script:ArgusRoot -Force | Out-Null
        }
        Write-ArgusFileUtf8NoBom -Path $script:ArgusFailureFlag -Content ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + "`n" + $message + "`n")
    } catch {
        # Best effort only.
    }
    $exitCode = 1
}

if (-not $SkipShutdown) {
    # Packer runs with communicator "none" and waits for QEMU to exit on
    # poweroff. Always shut down so a failed build terminates instead of
    # hanging until shutdown_timeout; failure is detected by smoke-test.sh
    # via the failure flag / missing image marker.
    try {
        Write-ArgusLog 'Powering off VM for image finalization.'
        & shutdown.exe /s /t 0 /f | Out-Null
    } catch {
        Write-Host "Shutdown request failed: $($_.Exception.Message)"
    }
}

exit $exitCode
