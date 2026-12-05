[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Apply', 'Restore')]
    [string]$Mode = 'Audit',
    [string]$WorkspacePath = 'X:\path\to\wechat-archive-kit-data',
    [string]$BackupPath = (Join-Path $PSScriptRoot '..\runtime\security\workspace-acl-before.json'),
    [string]$ExpectedBackupSha256,
    [switch]$AllowNonEmptyRestore
)

$ErrorActionPreference = 'Stop'

function Get-NormalizedPath {
    param([Parameter(Mandatory)][string]$Path)

    [IO.Path]::GetFullPath($Path).TrimEnd('\')
}

function Get-AclRecord {
    param([Parameter(Mandatory)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path
    [pscustomobject]@{
        path       = $Path
        sddl       = $acl.GetSecurityDescriptorSddlForm(
            [Security.AccessControl.AccessControlSections]::All
        )
        attributes = [int][IO.File]::GetAttributes($Path)
    }
}

function New-DirectoryAcl {
    param(
        [Parameter(Mandatory)]
        [Security.Principal.SecurityIdentifier[]]$AllowedSids
    )

    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow

    foreach ($sid in $AllowedSids) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            $propagation,
            $allow
        )
        $null = $acl.AddAccessRule($rule)
    }

    return $acl
}

function Show-Audit {
    param([Parameter(Mandatory)][string[]]$Paths)

    foreach ($path in $Paths) {
        $acl = Get-Acl -LiteralPath $path
        [pscustomobject]@{
            Path                  = $path
            Owner                 = $acl.Owner
            InheritanceProtected  = $acl.AreAccessRulesProtected
            NotContentIndexed     = [bool](
                [IO.File]::GetAttributes($path) -band
                [IO.FileAttributes]::NotContentIndexed
            )
            Access                = (
                $acl.Access |
                    ForEach-Object {
                        "$($_.IdentityReference):$($_.FileSystemRights):$($_.AccessControlType)"
                    }
            ) -join '; '
        }
    }
}

$workspace = Get-NormalizedPath -Path $WorkspacePath
$expectedWorkspace = Get-NormalizedPath -Path 'X:\path\to\wechat-archive-kit-data'
if ($workspace -ne $expectedWorkspace) {
    throw "WorkspacePath must be exactly $expectedWorkspace"
}
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) {
    throw "Workspace does not exist: $workspace"
}

$childNames = @(
    'archive',
    'derived',
    'experiments',
    'exports',
    'secrets',
    'snapshots',
    'staging'
)
$paths = @($workspace)
foreach ($name in $childNames) {
    $child = Get-NormalizedPath -Path (Join-Path $workspace $name)
    if (-not $child.StartsWith("$workspace\", [StringComparison]::OrdinalIgnoreCase)) {
        throw "Child path escaped workspace: $child"
    }
    if (-not (Test-Path -LiteralPath $child -PathType Container)) {
        throw "Expected child directory does not exist: $child"
    }
    $paths += $child
}

foreach ($path in $paths) {
    if (
        [IO.File]::GetAttributes($path) -band
        [IO.FileAttributes]::ReparsePoint
    ) {
        throw "Workspace paths must not be reparse points: $path"
    }
}

if ($Mode -eq 'Audit') {
    Show-Audit -Paths $paths
    exit 0
}

$resolvedBackup = [IO.Path]::GetFullPath($BackupPath)

if ($Mode -eq 'Restore') {
    if (-not (Test-Path -LiteralPath $resolvedBackup -PathType Leaf)) {
        throw "ACL backup does not exist: $resolvedBackup"
    }
    if ($ExpectedBackupSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'Restore requires -ExpectedBackupSha256 from a trusted project record'
    }
    $actualBackupSha256 = (
        Get-FileHash -LiteralPath $resolvedBackup -Algorithm SHA256
    ).Hash
    if ($actualBackupSha256 -ne $ExpectedBackupSha256) {
        throw "ACL backup hash mismatch: $actualBackupSha256"
    }
    $workspaceFiles = @(
        Get-ChildItem -LiteralPath $workspace -Recurse -File -Force
    )
    if ($workspaceFiles.Count -gt 0 -and -not $AllowNonEmptyRestore) {
        throw (
            'Workspace is not empty; Restore requires the explicit ' +
            '-AllowNonEmptyRestore high-risk switch'
        )
    }

    $records = @(
        Get-Content -LiteralPath $resolvedBackup -Raw | ConvertFrom-Json
    )
    if ($records.Count -ne $paths.Count) {
        throw "ACL backup path count mismatch: $($records.Count)"
    }
    $expectedPaths = @{}
    foreach ($path in $paths) {
        $expectedPaths[$path.ToLowerInvariant()] = $path
    }
    $validatedRecords = @()
    $seenPaths = @{}
    foreach ($record in $records) {
        if ($record.path -isnot [string] -or $record.sddl -isnot [string]) {
            throw 'ACL backup contains an invalid record'
        }
        $recordPath = Get-NormalizedPath -Path $record.path
        $recordKey = $recordPath.ToLowerInvariant()
        if (-not $expectedPaths.ContainsKey($recordKey)) {
            throw "ACL backup contains an unexpected path: $recordPath"
        }
        if ($seenPaths.ContainsKey($recordKey)) {
            throw "ACL backup contains a duplicate path: $recordPath"
        }
        $seenPaths[$recordKey] = $true
        $validatedRecords += [pscustomobject]@{
            path       = $expectedPaths[$recordKey]
            sddl       = $record.sddl
            attributes = $record.attributes
        }
    }

    foreach ($record in $validatedRecords | Sort-Object { $_.path.Length }) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm(
            $record.sddl,
            [Security.AccessControl.AccessControlSections]::All
        )
        Set-Acl -LiteralPath $record.path -AclObject $acl
        [IO.File]::SetAttributes(
            $record.path,
            [IO.FileAttributes][int]$record.attributes
        )
    }

    Show-Audit -Paths $paths
    exit 0
}

if (Test-Path -LiteralPath $resolvedBackup) {
    throw "Refusing to overwrite original ACL backup: $resolvedBackup"
}

$backupDirectory = Split-Path -Parent $resolvedBackup
New-Item -ItemType Directory -Force -Path $backupDirectory | Out-Null
$records = foreach ($path in $paths) {
    Get-AclRecord -Path $path
}
$json = $records | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText($resolvedBackup, $json, [Text.UTF8Encoding]::new($false))

try {
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $administratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

    $rootAcl = New-DirectoryAcl -AllowedSids @(
        $currentSid,
        $systemSid,
        $administratorsSid
    )
    Set-Acl -LiteralPath $workspace -AclObject $rootAcl

    $secretsPath = Join-Path $workspace 'secrets'
    $secretsAcl = New-DirectoryAcl -AllowedSids @(
        $currentSid,
        $systemSid
    )
    Set-Acl -LiteralPath $secretsPath -AclObject $secretsAcl

    foreach ($path in $paths) {
        $attributes = [IO.File]::GetAttributes($path)
        [IO.File]::SetAttributes(
            $path,
            $attributes -bor [IO.FileAttributes]::NotContentIndexed
        )
    }

    $smokeToken = [Guid]::NewGuid().ToString('N')
    $smokeRoot = Join-Path $workspace "experiments\acl-smoke-$smokeToken"
    $smokeRenamed = Join-Path $workspace "experiments\acl-smoke-renamed-$smokeToken"
    $secretSmoke = Join-Path $secretsPath "acl-smoke-$smokeToken.txt"
    $smokeRootCreated = $false
    $smokeRenamedCreated = $false
    $secretSmokeCreated = $false

    try {
        New-Item -ItemType Directory -Path $smokeRoot -ErrorAction Stop | Out-Null
        $smokeRootCreated = $true
        $smokeFile = Join-Path $smokeRoot 'probe.txt'
        [IO.File]::WriteAllText(
            $smokeFile,
            'acl-smoke',
            [Text.UTF8Encoding]::new($false)
        )
        if ([IO.File]::ReadAllText($smokeFile) -ne 'acl-smoke') {
            throw 'Workspace ACL smoke read did not match write'
        }
        Move-Item -LiteralPath $smokeRoot -Destination $smokeRenamed
        $smokeRootCreated = $false
        $smokeRenamedCreated = $true

        $secretBytes = [Text.UTF8Encoding]::new($false).GetBytes('acl-smoke')
        $secretStream = [IO.File]::Open(
            $secretSmoke,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        $secretSmokeCreated = $true
        try {
            $secretStream.Write($secretBytes, 0, $secretBytes.Length)
            $secretStream.Flush($true)
        }
        finally {
            $secretStream.Dispose()
        }
        if ([IO.File]::ReadAllText($secretSmoke) -ne 'acl-smoke') {
            throw 'Secrets ACL smoke read did not match write'
        }
    }
    finally {
        if ($secretSmokeCreated -and (Test-Path -LiteralPath $secretSmoke)) {
            Remove-Item -LiteralPath $secretSmoke -Force
        }
        if ($smokeRenamedCreated -and (Test-Path -LiteralPath $smokeRenamed)) {
            Remove-Item -LiteralPath $smokeRenamed -Recurse -Force
        }
        if ($smokeRootCreated -and (Test-Path -LiteralPath $smokeRoot)) {
            Remove-Item -LiteralPath $smokeRoot -Recurse -Force
        }
    }

    Show-Audit -Paths $paths
}
catch {
    $applyError = $_.Exception.Message
    $rollbackFailures = @()
    foreach ($record in @($records) | Sort-Object { $_.path.Length }) {
        try {
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetSecurityDescriptorSddlForm(
                $record.sddl,
                [Security.AccessControl.AccessControlSections]::All
            )
            Set-Acl -LiteralPath $record.path -AclObject $acl
            [IO.File]::SetAttributes(
                $record.path,
                [IO.FileAttributes][int]$record.attributes
            )
        }
        catch {
            $rollbackFailures += "$($record.path): $($_.Exception.Message)"
        }
    }
    if ($rollbackFailures.Count -gt 0) {
        throw (
            "ACL Apply failed: $applyError. Rollback also failed: " +
            ($rollbackFailures -join '; ')
        )
    }
    throw "ACL Apply failed and original ACL/attributes were restored: $applyError"
}
