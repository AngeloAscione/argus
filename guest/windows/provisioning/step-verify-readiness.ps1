# Verifies the Golden Image is ready for M2/M4:
#   - services qemu-ga + Sysmon64 running/automatic, Sysmon channel present
#   - scheduled tasks ArgusLauncher + ArgusFridaServer exist, run as
#     non-privileged `argus` (Interactive, Limited), point at the right binaries
#   - installed binaries/config hashes match versions.lock.json; when
#     -MediaRoot is supplied, source media artifacts are also re-verified
#   - AutoLogon is configured for `argus`
#   - analysis-profile policies (Update/telemetry/Defender) are present
#   - run/ and out/ exist and are empty, bait files exist, argus is not admin
#   - with -RequireMarker: image-id.txt + image-marker.json match the lock hash
#
# Run during provisioning (with -MediaRoot) and from smoke-test.sh inside a
# booted clone (from C:\ProgramData\ARGUS\bin, with -RequireMarker).
# Prints "ARGUS image readiness: OK" and exits 0 on success; throws otherwise.

[CmdletBinding()]
param(
    [AllowEmptyString()][string]$MediaRoot = '',
    [string]$LockPath = 'C:\ProgramData\ARGUS\config\versions.lock.json',
    [string]$FridaListenHost = '0.0.0.0',
    [ValidateRange(1, 65535)][int]$FridaPort = 27042,
    [switch]$RequireMarker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$script:VerifyFailures = @()
function Add-VerifyFailure {
    param([Parameter(Mandatory = $true)][string]$Message)
    $script:VerifyFailures += $Message
    Write-ArgusLog "READINESS FAILURE: $Message" -Level 'ERROR'
}

function Test-ArgusExpectedSha {
    param([string]$Path, [AllowNull()][string]$ExpectedSha256, [string]$Label)
    try {
        Assert-ArgusFileSha256 -Path $Path -ExpectedSha256 $ExpectedSha256 -Label $Label | Out-Null
    } catch {
        Add-VerifyFailure $_.Exception.Message
    }
}

function Test-ArgusRegistryEquals {
    param([string]$Path, [string]$Name, [string]$Expected, [string]$Label)
    $value = Get-ArgusRegistryValueOrNull -Path $Path -Name $Name
    if ($null -eq $value) {
        Add-VerifyFailure "Registry value missing: $Path\$Name ($Label)"
        return
    }
    if ([string]$value -ne $Expected) {
        Add-VerifyFailure "Registry value $Path\$Name is '$value', expected '$Expected' ($Label)"
    }
}

try {
    $lock = Read-ArgusLock -Path $LockPath
} catch {
    Add-VerifyFailure "Cannot read versions.lock.json at $LockPath`: $($_.Exception.Message)"
    $lock = $null
}

$lockSha = $null
if ($null -ne $lock) {
    try {
        $lockSha = Get-ArgusSha256Hex -Path $LockPath
    } catch {
        Add-VerifyFailure "Cannot hash versions.lock.json: $($_.Exception.Message)"
    }
}

# --- Services -------------------------------------------------------------
foreach ($svcName in @('qemu-ga', 'Sysmon64')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Add-VerifyFailure "Required service '$svcName' is not installed."
        continue
    }
    if ($svc.Status -ne 'Running') {
        Add-VerifyFailure "Service '$svcName' is not Running (status: $($svc.Status))."
    }
    $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
    if ($null -eq $wmiSvc) {
        Add-VerifyFailure "Cannot query service '$svcName' WMI start mode."
    } elseif ($wmiSvc.StartMode -ne 'Auto') {
        Add-VerifyFailure "Service '$svcName' start mode is '$($wmiSvc.StartMode)', expected Auto."
    }
}

try {
    $sysmonLog = Get-WinEvent -ListLog -LogName 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
    if ($null -eq $sysmonLog) { Add-VerifyFailure 'Sysmon event log channel missing.' }
} catch {
    Add-VerifyFailure "Sysmon event log channel unavailable: $($_.Exception.Message)"
}

# --- Scheduled tasks ------------------------------------------------------
$argusUser = "$env:COMPUTERNAME\argus"
$launcherTask = Get-ScheduledTask -TaskName $script:ArgusLauncherTask -ErrorAction SilentlyContinue
if ($null -eq $launcherTask) {
    Add-VerifyFailure "Scheduled task $($script:ArgusLauncherTask) not found."
} else {
    if ($launcherTask.Principal.UserId -notmatch '\\argus$') {
        Add-VerifyFailure "Task $($script:ArgusLauncherTask) principal is '$($launcherTask.Principal.UserId)', expected $argusUser."
    }
    if ([string]$launcherTask.Principal.RunLevel -ne 'Limited') {
        Add-VerifyFailure "Task $($script:ArgusLauncherTask) RunLevel is '$($launcherTask.Principal.RunLevel)', expected Limited."
    }
    if (@($launcherTask.Actions).Count -ne 1) {
        Add-VerifyFailure "Task $($script:ArgusLauncherTask) must have exactly one action."
    } else {
        $launchExe = [string]$launcherTask.Actions[0].Execute
        if ($launchExe -ne $script:ArgusLauncherExe) {
            Add-VerifyFailure "Task $($script:ArgusLauncherTask) executes '$launchExe', expected '$($script:ArgusLauncherExe)'."
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$launcherTask.Actions[0].Arguments)) {
            Add-VerifyFailure "Task $($script:ArgusLauncherTask) must not pass sample arguments."
        }
    }
    if ($null -ne $launcherTask.Triggers -and @($launcherTask.Triggers).Count -ne 0) {
        Add-VerifyFailure "Task $($script:ArgusLauncherTask) must be on-demand (no triggers)."
    }
}

$fridaTask = Get-ScheduledTask -TaskName $script:ArgusFridaTask -ErrorAction SilentlyContinue
if ($null -eq $fridaTask) {
    Add-VerifyFailure "Scheduled task $($script:ArgusFridaTask) not found."
} else {
    if ($fridaTask.Principal.UserId -notmatch '\\argus$') {
        Add-VerifyFailure "Task $($script:ArgusFridaTask) principal is '$($fridaTask.Principal.UserId)', expected $argusUser (never SYSTEM)."
    }
    if ([string]$fridaTask.Principal.RunLevel -ne 'Limited') {
        Add-VerifyFailure "Task $($script:ArgusFridaTask) RunLevel is '$($fridaTask.Principal.RunLevel)', expected Limited."
    }
    if (@($fridaTask.Actions).Count -ne 1) {
        Add-VerifyFailure "Task $($script:ArgusFridaTask) must have exactly one action."
    } else {
        $fridaExe = [string]$fridaTask.Actions[0].Execute
        $fridaArgs = [string]$fridaTask.Actions[0].Arguments
        $expectedArgs = "-l {0}:{1}" -f $FridaListenHost, $FridaPort
        if ($fridaExe -ne $script:ArgusFridaExe) {
            Add-VerifyFailure "Task $($script:ArgusFridaTask) executes '$fridaExe', expected '$($script:ArgusFridaExe)'."
        }
        if ($fridaArgs -ne $expectedArgs) {
            Add-VerifyFailure "Task $($script:ArgusFridaTask) arguments are '$fridaArgs', expected '$expectedArgs'."
        }
    }
    if (@($fridaTask.Triggers).Count -lt 1) {
        Add-VerifyFailure "Task $($script:ArgusFridaTask) must have an AtLogOn trigger."
    }
}

$fwRule = Get-NetFirewallRule -DisplayName "ArgusFridaServer-$FridaPort" -ErrorAction SilentlyContinue
if ($null -eq $fwRule) {
    Add-VerifyFailure "Firewall rule ArgusFridaServer-$FridaPort not found."
} elseif ([string]$fwRule.Enabled -ne 'True') {
    Add-VerifyFailure "Firewall rule ArgusFridaServer-$FridaPort is not enabled."
}

# --- Users ----------------------------------------------------------------
$argusAccount = Get-LocalUser -Name 'argus' -ErrorAction SilentlyContinue
if ($null -eq $argusAccount) {
    Add-VerifyFailure "Standard analysis user 'argus' does not exist."
} elseif (-not $argusAccount.Enabled) {
    Add-VerifyFailure "Standard analysis user 'argus' is disabled."
}
try {
    $adminNames = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    foreach ($name in $adminNames) {
        if ($name -match '\\argus$') {
            Add-VerifyFailure "User argus must not be a member of Administrators."
        }
    }
} catch {
    Add-VerifyFailure "Cannot inspect Administrators group: $($_.Exception.Message)"
}

# --- Hashes (installed + media) -------------------------------------------
if ($null -ne $lock) {
    Test-ArgusExpectedSha -Path $script:ArgusLauncherExe -ExpectedSha256 $lock.artifacts.argus_launcher.sha256 -Label 'installed argus-launcher.exe'
    Test-ArgusExpectedSha -Path $script:ArgusFridaExe -ExpectedSha256 $lock.artifacts.frida_server.sha256 -Label 'installed frida-server.exe'
    Test-ArgusExpectedSha -Path $script:SysmonConfigPath -ExpectedSha256 $lock.configs.sysmon.sha256 -Label 'installed argus-sysmon.xml'
    Test-ArgusExpectedSha -Path $script:FridaScriptPath -ExpectedSha256 $lock.configs.frida_script.sha256 -Label 'installed frida-trace.js'
    Test-ArgusExpectedSha -Path $script:FridaApiListPath -ExpectedSha256 $lock.configs.frida_api_list.sha256 -Label 'installed api-list.json'

    if (-not [string]::IsNullOrWhiteSpace($MediaRoot)) {
        try {
            $mediaRootResolved = Resolve-ArgusMediaRoot -MediaRoot $MediaRoot
            $mediaLockPath = Find-ArgusMediaFile -MediaRoot $mediaRootResolved -Name 'versions.lock.json'
            $mediaLockSha = Get-ArgusSha256Hex -Path $mediaLockPath
            if ($null -ne $lockSha -and $mediaLockSha -ne $lockSha) {
                Add-VerifyFailure "Media versions.lock.json differs from installed lock ($mediaLockSha vs $lockSha)."
            }
            $mediaChecks = @(
                @{ Name = 'Sysmon64.exe'; Sha = $lock.artifacts.sysmon.sha256; Label = 'media Sysmon64.exe' },
                @{ Name = 'frida-server.exe'; Sha = $lock.artifacts.frida_server.sha256; Label = 'media frida-server.exe' },
                @{ Name = 'argus-launcher.exe'; Sha = $lock.artifacts.argus_launcher.sha256; Label = 'media argus-launcher.exe' },
                @{ Name = 'argus-sysmon.xml'; Sha = $lock.configs.sysmon.sha256; Label = 'media argus-sysmon.xml' },
                @{ Name = 'argus-trace.js'; Sha = $lock.configs.frida_script.sha256; Label = 'media argus-trace.js' },
                @{ Name = 'api-list.json'; Sha = $lock.configs.frida_api_list.sha256; Label = 'media api-list.json' }
            )
            foreach ($check in $mediaChecks) {
                $path = Find-ArgusMediaFile -MediaRoot $mediaRootResolved -Name $check.Name
                Test-ArgusExpectedSha -Path $path -ExpectedSha256 $check.Sha -Label $check.Label
            }
        } catch {
            Add-VerifyFailure "Media verification failed: $($_.Exception.Message)"
        }
    }
}

# --- AutoLogon / profile policies -----------------------------------------
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Test-ArgusRegistryEquals -Path $winlogon -Name 'AutoAdminLogon' -Expected '1' -Label 'AutoLogon enabled'
Test-ArgusRegistryEquals -Path $winlogon -Name 'DefaultUserName' -Expected 'argus' -Label 'AutoLogon user'
Test-ArgusRegistryEquals -Path $winlogon -Name 'DefaultDomainName' -Expected $env:COMPUTERNAME -Label 'AutoLogon domain'
$defaultPassword = Get-ArgusRegistryValueOrNull -Path $winlogon -Name 'DefaultPassword'
if ([string]::IsNullOrEmpty([string]$defaultPassword)) {
    Add-VerifyFailure 'AutoLogon DefaultPassword is missing.'
}
Test-ArgusRegistryEquals -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate' -Expected '1' -Label 'Windows Update disabled'
Test-ArgusRegistryEquals -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Expected '0' -Label 'Telemetry disabled'
Test-ArgusRegistryEquals -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableAntiSpyware' -Expected '1' -Label 'Defender policy disabled'

# --- Paths / cleanliness / bait -------------------------------------------
foreach ($requiredDir in @($script:ArgusRunDir, $script:ArgusOutDir, $script:ArgusConfigDir, $script:ArgusBinDir, $script:PublicSampleDir)) {
    if (-not (Test-Path -LiteralPath $requiredDir -PathType Container)) {
        Add-VerifyFailure "Required directory missing: $requiredDir"
    }
}
foreach ($emptyDir in @($script:ArgusRunDir, $script:ArgusOutDir)) {
    if (Test-Path -LiteralPath $emptyDir -PathType Container) {
        $leftovers = @(Get-ChildItem -LiteralPath $emptyDir -Force -ErrorAction SilentlyContinue)
        if ($leftovers.Count -ne 0) {
            Add-VerifyFailure "Directory $emptyDir is not empty before snapshot."
        }
    }
}
if (Test-Path -LiteralPath $script:ArgusFailureFlag) {
    Add-VerifyFailure 'provision-failed.flag is present.'
}
if (Test-Path -LiteralPath $script:PublicSamplePath) {
    Add-VerifyFailure 'Sample file must not be baked into the Golden Image.'
}

$baitFiles = @(
    'corporate-vpn-credentials.txt',
    'crypto-wallet-backup.txt',
    'invoice-2026-0142.txt'
)
foreach ($bait in $baitFiles) {
    $baitPath = Join-Path $script:BaitDir $bait
    if (-not (Test-Path -LiteralPath $baitPath -PathType Leaf)) {
        Add-VerifyFailure "Missing bait file: $baitPath"
    } else {
        $content = Get-Content -LiteralPath $baitPath -Raw -ErrorAction SilentlyContinue
        if ([string]$content -notmatch 'SYNTHETIC') {
            Add-VerifyFailure "Bait file $baitPath does not look synthetic."
        }
    }
}

# --- Image marker (smoke test) --------------------------------------------
if ($RequireMarker) {
    if (-not (Test-Path -LiteralPath $script:ArgusImageIdFile -PathType Leaf)) {
        Add-VerifyFailure "Missing $($script:ArgusImageIdFile)."
    } else {
        $imageIdText = (Get-Content -LiteralPath $script:ArgusImageIdFile -Raw).Trim()
        if ($imageIdText -notmatch '^argus-win-x86_64-[0-9a-f]{16}$') {
            Add-VerifyFailure "image-id.txt has unexpected content: '$imageIdText'."
        }
        if ($null -ne $lockSha) {
            $expectedId = 'argus-win-x86_64-' + $lockSha.Substring(0, 16)
            if ($imageIdText -ne $expectedId) {
                Add-VerifyFailure "image-id.txt '$imageIdText' does not match lock-derived '$expectedId'."
            }
        }
    }
    if (-not (Test-Path -LiteralPath $script:ArgusMarkerJson -PathType Leaf)) {
        Add-VerifyFailure "Missing $($script:ArgusMarkerJson)."
    } else {
        try {
            $marker = Get-Content -LiteralPath $script:ArgusMarkerJson -Raw | ConvertFrom-Json
            if ($marker.schema_version -ne '1.0') { Add-VerifyFailure "Marker schema_version is '$($marker.schema_version)'." }
            if ($marker.image_id -ne ([string](Get-Content -LiteralPath $script:ArgusImageIdFile -Raw).Trim())) {
                Add-VerifyFailure 'Marker image_id does not match image-id.txt.'
            }
            if ($null -ne $lockSha -and $marker.lock_sha256 -ne $lockSha) {
                Add-VerifyFailure 'Marker lock_sha256 does not match installed versions.lock.json.'
            }
            if ([string]$marker.frida.port -ne [string]$FridaPort) {
                Add-VerifyFailure "Marker frida.port '$($marker.frida.port)' != $FridaPort."
            }
            if ([string]$marker.paths.sysmon_evtx -ne $script:SysmonExportPath) {
                Add-VerifyFailure "Marker paths.sysmon_evtx '$($marker.paths.sysmon_evtx)' unexpected."
            }
            if ([string]$marker.launcher.task_name -ne $script:ArgusLauncherTask) {
                Add-VerifyFailure "Marker launcher.task_name '$($marker.launcher.task_name)' unexpected."
            }
        } catch {
            Add-VerifyFailure "Cannot parse image-marker.json: $($_.Exception.Message)"
        }
    }
}

if ($script:VerifyFailures.Count -gt 0) {
    throw "ARGUS readiness verification failed with $($script:VerifyFailures.Count) issue(s)."
}
Write-ArgusLog 'ARGUS image readiness: OK'
Write-Output 'ARGUS image readiness: OK'
