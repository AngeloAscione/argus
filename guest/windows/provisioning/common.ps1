# ARGUS Windows Golden Image provisioning — shared helpers.
# Dot-sourced by provision.ps1 and every step-*.ps1:
#   . (Join-Path $PSScriptRoot 'common.ps1')
#
# All scripts are Windows PowerShell 5.1 compatible (no PS7-only syntax) and
# fail closed on hash mismatches / missing lock fields.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ArgusRoot      = 'C:\ProgramData\ARGUS'
$script:ArgusConfigDir = Join-Path $script:ArgusRoot 'config'
$script:ArgusBinDir    = Join-Path $script:ArgusRoot 'bin'
$script:ArgusLogDir    = Join-Path $script:ArgusRoot 'logs'
$script:ArgusRunDir    = Join-Path $script:ArgusRoot 'run'
$script:ArgusOutDir    = Join-Path $script:ArgusRoot 'out'
$script:ArgusMarkerJson = Join-Path $script:ArgusRoot 'image-marker.json'
$script:ArgusImageIdFile = Join-Path $script:ArgusRoot 'image-id.txt'
$script:ArgusFailureFlag = Join-Path $script:ArgusRoot 'provision-failed.flag'

$script:ArgusLauncherTask = 'ArgusLauncher'
$script:ArgusFridaTask    = 'ArgusFridaServer'
$script:ArgusLauncherExe  = Join-Path $script:ArgusBinDir 'argus-launcher.exe'
$script:ArgusFridaExe     = Join-Path $script:ArgusBinDir 'frida-server.exe'
$script:SysmonConfigPath  = Join-Path $script:ArgusConfigDir 'argus-sysmon.xml'
$script:FridaScriptPath   = Join-Path $script:ArgusConfigDir 'frida-trace.js'
$script:FridaApiListPath  = Join-Path $script:ArgusConfigDir 'api-list.json'
$script:LockPathInImage   = Join-Path $script:ArgusConfigDir 'versions.lock.json'
$script:PublicSampleDir   = 'C:\Users\Public\Downloads'
$script:PublicSamplePath  = 'C:\Users\Public\Downloads\argus-sample.bin'
$script:SysmonExportPath  = Join-Path $script:ArgusOutDir 'sysmon.evtx'
$script:BaitDir           = 'C:\Users\Public\Documents\ARGUS'

function Write-ArgusLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    Write-Host $line
    try {
        if (-not (Test-Path -LiteralPath $script:ArgusLogDir)) {
            New-Item -ItemType Directory -Path $script:ArgusLogDir -Force | Out-Null
        }
        Add-Content -LiteralPath (Join-Path $script:ArgusLogDir 'provision.log') -Value $line -Encoding ASCII
    } catch {
        # Logging must never mask the real error.
    }
}

function Assert-ArgusAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'ARGUS provisioning must run elevated (Administrator).'
    }
}

function Get-ArgusSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Cannot hash missing file: $Path"
    }
    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
    return $hash.Hash.ToLowerInvariant()
}

function Test-ArgusSha256Hex {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value -match '^[0-9a-fA-F]{64}$')
}

function Assert-ArgusFileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowNull()][AllowEmptyString()][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing artifact '$Label': $Path"
    }
    if (-not (Test-ArgusSha256Hex -Value $ExpectedSha256)) {
        throw "versions.lock.json has missing/invalid sha256 for '$Label' (value: '$ExpectedSha256'). The operator must fill and verify it."
    }
    $expected = $ExpectedSha256.ToLowerInvariant()
    $actual = Get-ArgusSha256Hex -Path $Path
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for '$Label' ($Path): expected $expected, actual $actual"
    }
    Write-ArgusLog "Verified SHA-256 for $Label ($actual)"
    return $actual
}

function Read-ArgusLock {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing versions.lock.json: $Path"
    }
    try {
        $lock = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw "versions.lock.json is not valid JSON ($Path): $($_.Exception.Message)"
    }
    if ($lock.schema_version -ne '1.0') {
        throw "Unsupported versions.lock.json schema_version '$($lock.schema_version)' (expected 1.0)"
    }
    return $lock
}

function Resolve-ArgusMediaRoot {
    param([AllowEmptyString()][string]$MediaRoot = '')
    if (-not [string]::IsNullOrWhiteSpace($MediaRoot)) {
        $candidate = $MediaRoot.TrimEnd('\') + '\'
        if (Test-Path -LiteralPath (Join-Path $candidate 'provision.ps1')) { return $candidate }
        if (Test-Path -LiteralPath (Join-Path $candidate 'provisioning\provision.ps1')) { return $candidate }
        throw "MediaRoot '$MediaRoot' does not contain provision.ps1."
    }
    foreach ($letter in @('D', 'E', 'F', 'G', 'H', 'I', 'J')) {
        $root = $letter + ':\'
        if (Test-Path -LiteralPath (Join-Path $root 'provision.ps1')) { return $root }
        if (Test-Path -LiteralPath (Join-Path $root 'provisioning\provision.ps1')) { return $root }
    }
    throw 'ARGUS provisioning media not found on drives D:..J:.'
}

function Find-ArgusMediaFile {
    param(
        [Parameter(Mandatory = $true)][string]$MediaRoot,
        [Parameter(Mandatory = $true)][string]$Name,
        [switch]$Optional
    )
    $direct = Join-Path $MediaRoot $Name
    if (Test-Path -LiteralPath $direct -PathType Leaf) {
        return (Resolve-Path -LiteralPath $direct).Path
    }
    $found = Get-ChildItem -LiteralPath $MediaRoot -Recurse -File -Filter $Name -ErrorAction SilentlyContinue |
        Sort-Object FullName |
        Select-Object -First 1
    if ($null -eq $found) {
        if ($Optional) { return $null }
        throw "Required file '$Name' not found on provisioning media '$MediaRoot'."
    }
    return $found.FullName
}

function New-ArgusDirectoryRule {
    param(
        [Parameter(Mandatory = $true)][string]$Identity,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemRights]$Rights
    )
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    return [System.Security.AccessControl.FileSystemAccessRule]::new(
        $Identity,
        $Rights,
        $inherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
}

function Set-ArgusDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rules
    )
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in $Rules) {
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Ensure-ArgusLayout {
    $argusUser = "$env:COMPUTERNAME\argus"
    $localUser = Get-LocalUser -Name 'argus' -ErrorAction SilentlyContinue
    if ($null -eq $localUser) {
        throw "Required standard user 'argus' does not exist. Autounattend must create it."
    }
    foreach ($dir in @($script:ArgusRoot, $script:ArgusConfigDir, $script:ArgusBinDir,
                       $script:ArgusLogDir, $script:ArgusRunDir, $script:ArgusOutDir,
                       $script:PublicSampleDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    $adminFull = @(
        (New-ArgusDirectoryRule -Identity 'NT AUTHORITY\SYSTEM' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl)),
        (New-ArgusDirectoryRule -Identity 'BUILTIN\Administrators' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl))
    )
    $adminAndUsersRead = @(
        (New-ArgusDirectoryRule -Identity 'NT AUTHORITY\SYSTEM' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl)),
        (New-ArgusDirectoryRule -Identity 'BUILTIN\Administrators' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl)),
        (New-ArgusDirectoryRule -Identity 'BUILTIN\Users' -Rights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute))
    )
    # run/ is writable by the non-privileged argus user: launcher writes
    # started.json/result*.json and reads job.json/resume.flag there. The sample
    # also runs as argus, so treat launcher result files as untrusted telemetry.
    $runRules = @(
        (New-ArgusDirectoryRule -Identity 'NT AUTHORITY\SYSTEM' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl)),
        (New-ArgusDirectoryRule -Identity 'BUILTIN\Administrators' -Rights ([System.Security.AccessControl.FileSystemRights]::FullControl)),
        (New-ArgusDirectoryRule -Identity $argusUser -Rights ([System.Security.AccessControl.FileSystemRights]::Modify))
    )

    Set-ArgusDirectoryAcl -Path $script:ArgusRoot -Rules $adminAndUsersRead
    Set-ArgusDirectoryAcl -Path $script:ArgusConfigDir -Rules $adminAndUsersRead
    Set-ArgusDirectoryAcl -Path $script:ArgusBinDir -Rules $adminAndUsersRead
    Set-ArgusDirectoryAcl -Path $script:ArgusLogDir -Rules $adminFull
    Set-ArgusDirectoryAcl -Path $script:ArgusOutDir -Rules $adminFull
    Set-ArgusDirectoryAcl -Path $script:ArgusRunDir -Rules $runRules
    Write-ArgusLog 'ARGUS directory layout and ACLs ensured.'
}

function Invoke-ArgusCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ArgumentList,
        [int[]]$AllowedExitCodes = @(0),
        [string]$Description = $FilePath
    )
    Write-ArgusLog "Executing: $FilePath $($ArgumentList -join ' ')"
    $global:LASTEXITCODE = 0
    & $FilePath @ArgumentList | Out-Null
    $code = $LASTEXITCODE
    if ($AllowedExitCodes -notcontains $code) {
        throw "$Description failed with exit code $code"
    }
    Write-ArgusLog "$Description completed (exit $code)"
}

function Set-ArgusRegistryValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][object]$Value,
        [ValidateSet('DWord', 'QWord', 'String', 'ExpandString')][string]$Type = 'DWord'
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Get-ArgusRegistryValueOrNull {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Disable-ArgusScheduledTaskOptional {
    param([Parameter(Mandatory = $true)][string]$TaskPath)
    try {
        $parent = (Split-Path -Parent $TaskPath) + '\'
        $leaf = Split-Path -Leaf $TaskPath
        Disable-ScheduledTask -TaskPath $parent -TaskName $leaf -ErrorAction Stop | Out-Null
        Write-ArgusLog "Disabled scheduled task $TaskPath"
    } catch {
        Write-ArgusLog "Scheduled task not disabled (may not exist): $TaskPath" -Level 'WARN'
    }
}

function Set-ArgusServiceStateOptional {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [ValidateSet('Disabled', 'Manual', 'Automatic')][string]$StartupType = 'Disabled',
        [switch]$Stop
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-ArgusLog "Service '$Name' not present; skipping." -Level 'WARN'
        return
    }
    try {
        if ($Stop -and $svc.Status -eq 'Running') {
            Stop-Service -Name $Name -Force -ErrorAction Stop
        }
        Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop
        Write-ArgusLog "Service '$Name' set to $StartupType."
    } catch {
        Write-ArgusLog "Could not change service '$Name' to $StartupType`: $($_.Exception.Message)" -Level 'WARN'
    }
}

function Write-ArgusFileUtf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}
