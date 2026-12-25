# Configures the disposable analysis profile:
#   - UTC timezone, no sleep/display-off/hibernate
#   - Windows Update disabled (policies + services + tasks)
#   - telemetry/diagnostics disabled (DiagTrack, CEIP, consumer features)
#   - Microsoft Defender real-time protection disabled for the analysis VM
#   - AutoLogon switched from `argusbuild` to the standard user `argus`
#
# WARNING: this intentionally weakens security controls so the sample is not
# quarantined and does not phone home. It is ONLY appropriate inside an
# isolated, disposable ARGUS analysis VM. Never apply these settings to a
# workstation, server, or any network-connected production system.

[CmdletBinding()]
param(
    # LAB-ONLY default matching autounattend/Autounattend.xml.
    [string]$ArgusPassword = 'Argus-Lab-Only-2026!'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

Assert-ArgusAdministrator

Write-ArgusLog 'WARNING: applying ARGUS analysis-profile weakening (Windows Update, telemetry, Defender). Lab VM only.' -Level 'WARN'

# --- Time and power -------------------------------------------------------
try {
    Set-TimeZone -Id 'UTC' -ErrorAction Stop
    Write-ArgusLog 'Timezone set to UTC.'
} catch {
    Write-ArgusLog "Could not set timezone UTC: $($_.Exception.Message)" -Level 'WARN'
}

$powerChanges = @(
    @('/change', 'standby-timeout-ac', '0'),
    @('/change', 'monitor-timeout-ac', '0'),
    @('/change', 'hibernate-timeout-ac', '0'),
    @('/change', 'disk-timeout-ac', '0'),
    @('/hibernate', 'off')
)
foreach ($pcArgs in $powerChanges) {
    try {
        Invoke-ArgusCommand -FilePath 'powercfg.exe' -ArgumentList ([string[]]$pcArgs) -AllowedExitCodes @(0) -Description 'powercfg'
    } catch {
        Write-ArgusLog "powercfg $($pcArgs -join ' ') failed (continuing): $($_.Exception.Message)" -Level 'WARN'
    }
}

# --- Windows Update -------------------------------------------------------
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'AUOptions' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name 'DoNotConnectToWindowsUpdateInternetLocations' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name 'DisableWindowsUpdateAccess' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update' -Name 'AUOptions' -Value 1
Write-ArgusLog 'Windows Update policies applied (NoAutoUpdate=1).' -Level 'WARN'

Set-ArgusServiceStateOptional -Name 'wuauserv' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'UsoSvc' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'WaaSMedicSvc' -StartupType Disabled -Stop

foreach ($taskPath in @(
    '\Microsoft\Windows\WindowsUpdate\Scheduled Start',
    '\Microsoft\Windows\WindowsUpdate\sih',
    '\Microsoft\Windows\WindowsUpdate\sihboot',
    '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan',
    '\Microsoft\Windows\UpdateOrchestrator\Schedule Wake To Work',
    '\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker',
    '\Microsoft\Windows\UpdateOrchestrator\Report policies'
)) {
    Disable-ArgusScheduledTaskOptional -TaskPath $taskPath
}

# --- Telemetry / diagnostics ----------------------------------------------
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Value 0
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowDeviceNameInTelemetry' -Value 0
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DoNotShowFeedbackNotifications' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'LimitDiagnosticLogCollection' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'LimitDumpCollection' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' -Name 'AllowTelemetry' -Value 0
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableWindowsConsumerFeatures' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableSoftLanding' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableWindowsSpotlightFeatures' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting' -Name 'Disabled' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' -Name 'Disabled' -Value 1
Write-ArgusLog 'Telemetry/diagnostics policies applied (AllowTelemetry=0).' -Level 'WARN'

Set-ArgusServiceStateOptional -Name 'DiagTrack' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'dmwappushservice' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'WSearch' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'WerSvc' -StartupType Disabled -Stop

foreach ($taskPath in @(
    '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
    '\Microsoft\Windows\Application Experience\ProgramDataUpdater',
    '\Microsoft\Windows\Application Experience\StartupAppTask',
    '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
    '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
    '\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask',
    '\Microsoft\Windows\Feedback\Siuf\DmClient',
    '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload',
    '\Microsoft\Windows\Windows Error Reporting\QueueReporting',
    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector'
)) {
    Disable-ArgusScheduledTaskOptional -TaskPath $taskPath
}

# --- Microsoft Defender (analysis profile only) ---------------------------
Write-ArgusLog 'WARNING: disabling Microsoft Defender for the analysis profile. Sample containment relies on VM isolation, not AV.' -Level 'WARN'
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableAntiSpyware' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableAntiVirus' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name 'DisableRealtimeMonitoring' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name 'DisableBehaviorMonitoring' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name 'DisableOnAccessProtection' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name 'DisableScanOnRealtimeEnable' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' -Name 'SpynetReporting' -Value 0
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' -Name 'SubmitSamplesConsent' -Value 2
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true `
        -DisableIOAVProtection $true -DisableScriptScanning $true `
        -DisableArchiveScanning $true -DisableRemovableDriveScanning $true `
        -MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction Stop
    Write-ArgusLog 'Set-MpPreference applied.'
} catch {
    Write-ArgusLog "Set-MpPreference failed (policy + service settings may still apply after reboot): $($_.Exception.Message)" -Level 'WARN'
}
Set-ArgusServiceStateOptional -Name 'WinDefend' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'WdNisSvc' -StartupType Disabled -Stop
Set-ArgusServiceStateOptional -Name 'Sense' -StartupType Disabled -Stop
foreach ($taskPath in @(
    '\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan',
    '\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance',
    '\Microsoft\Windows\Windows Defender\Windows Defender Cleanup',
    '\Microsoft\Windows\Windows Defender\Windows Defender Verification'
)) {
    Disable-ArgusScheduledTaskOptional -TaskPath $taskPath
}

# --- Lock screen / first-run noise ----------------------------------------
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name 'NoLockScreen' -Value 1
Set-ArgusRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs' -Value 0

# --- AutoLogon as standard analysis user `argus` --------------------------
# LAB-ONLY: the password is stored in plaintext in the registry so the
# isolated analysis VM boots straight into the non-privileged argus desktop
# (needed for interactive Frida/launcher scheduled tasks). Rotate credentials
# before any non-isolated use.
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ArgusRegistryValue -Path $winlogon -Name 'AutoAdminLogon' -Value '1' -Type String
Set-ArgusRegistryValue -Path $winlogon -Name 'DefaultUserName' -Value 'argus' -Type String
Set-ArgusRegistryValue -Path $winlogon -Name 'DefaultDomainName' -Value $env:COMPUTERNAME -Type String
Set-ArgusRegistryValue -Path $winlogon -Name 'DefaultPassword' -Value $ArgusPassword -Type String
Set-ArgusRegistryValue -Path $winlogon -Name 'ForceAutoLogon' -Value '0' -Type String
Remove-ItemProperty -LiteralPath $winlogon -Name 'AutoLogonCount' -ErrorAction SilentlyContinue
Write-ArgusLog 'AutoLogon configured for standard user argus (LAB-ONLY plaintext registry credential).' -Level 'WARN'

Write-ArgusLog 'Analysis profile configuration complete.'
