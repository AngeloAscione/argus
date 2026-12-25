# Installs QEMU Guest Agent from the operator-supplied virtio-win ISO.
#
# The virtio-win ISO is attached as an extra CD-ROM by Packer. This script
# searches D:..J: for guest-agent/qemu-ga-x86_64.msi, best-effort installs the
# virtio driver packages for the configured driver_dir from versions.lock.json
# (so M2 can later switch devices without reinstalling), installs the MSI and
# verifies the qemu-ga service is Automatic + Running.
#
# M2 contract: QGA is exposed as virtio-serial port
# `org.qemu.guest_agent.0`; QGA remains for service operations only and must
# never execute the sample (ADR-0005).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

$lock = Read-ArgusLock -Path $script:LockPathInImage
$driverDir = [string]$lock.virtio_win.driver_dir
if ($driverDir -notin @('w10', 'w11')) {
    throw "versions.lock.json virtio_win.driver_dir must be 'w10' or 'w11' (got '$driverDir')"
}

$virtioRoot = $null
$msiPath = $null
foreach ($letter in @('D', 'E', 'F', 'G', 'H', 'I', 'J')) {
    $candidateRoot = $letter + ':\'
    $candidateMsi = Join-Path $candidateRoot 'guest-agent\qemu-ga-x86_64.msi'
    if (Test-Path -LiteralPath $candidateMsi -PathType Leaf) {
        $virtioRoot = $candidateRoot
        $msiPath = $candidateMsi
        break
    }
}
if ($null -eq $msiPath) {
    throw 'virtio-win ISO not found: expected guest-agent\qemu-ga-x86_64.msi on drives D:..J:.'
}
Write-ArgusLog "virtio-win ISO located at $virtioRoot"

# Best-effort driver package installation (setup already injected these during
# WinPE; re-installing keeps the driver store complete for M2 device changes).
foreach ($driver in @('viostor', 'vioscsi', 'NetKVM', 'Balloon', 'vioserial')) {
    $infDir = Join-Path $virtioRoot "$driver\$driverDir\amd64"
    if (-not (Test-Path -LiteralPath $infDir -PathType Container)) {
        Write-ArgusLog "virtio driver directory missing (skipped): $infDir" -Level 'WARN'
        continue
    }
    $inf = Get-ChildItem -LiteralPath $infDir -Filter '*.inf' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $inf) {
        Write-ArgusLog "No .inf found in $infDir (skipped)." -Level 'WARN'
        continue
    }
    try {
        Invoke-ArgusCommand -FilePath 'pnputil.exe' -ArgumentList @('/add-driver', $inf.FullName, '/install') -AllowedExitCodes @(0) -Description "pnputil $driver ($driverDir)"
    } catch {
        Write-ArgusLog "Driver install for $driver failed (continuing; setup should have installed it): $($_.Exception.Message)" -Level 'WARN'
    }
}

$service = Get-Service -Name 'qemu-ga' -ErrorAction SilentlyContinue
if ($null -eq $service) {
    $msiLog = Join-Path $script:ArgusLogDir 'qemu-ga-install.log'
    Invoke-ArgusCommand -FilePath 'msiexec.exe' -ArgumentList @('/i', $msiPath, '/qn', '/norestart', '/l*v', $msiLog) -AllowedExitCodes @(0, 3010) -Description 'QEMU Guest Agent MSI install'
} else {
    Write-ArgusLog 'QEMU Guest Agent service already present; skipping MSI install.'
}

Set-Service -Name 'qemu-ga' -StartupType Automatic -ErrorAction Stop
try {
    Start-Service -Name 'qemu-ga' -ErrorAction Stop
} catch {
    $svcNow = Get-Service -Name 'qemu-ga' -ErrorAction SilentlyContinue
    if ($null -eq $svcNow -or $svcNow.Status -ne 'Running') {
        throw "Failed to start qemu-ga: $($_.Exception.Message)"
    }
}
$svc = Get-Service -Name 'qemu-ga' -ErrorAction Stop
if ($svc.Status -ne 'Running') {
    throw "qemu-ga service is not Running (status: $($svc.Status))"
}
Write-ArgusLog 'QEMU Guest Agent installed and running (service qemu-ga, Automatic).'
