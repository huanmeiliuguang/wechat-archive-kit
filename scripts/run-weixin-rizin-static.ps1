[CmdletBinding()]
param(
    [string]$DllPath = 'C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll',
    [string]$RizinRoot = (Join-Path $PSScriptRoot '..\runtime\tools\rizin-0.9.1\rizin-win-installer-clang_cl-64'),
    [string]$ZipPath = (Join-Path $PSScriptRoot '..\runtime\downloads\rizin-windows-shared64-v0.9.1.zip'),
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\runtime\static-analysis\rizin\runs')
)

$ErrorActionPreference = 'Stop'

$expectedDllHash = '260e7b50797fb52ce6d86af215865b54628904fce67cf629c86190f6878111d8'
$expectedZipHash = '45ffa004e26653eaee8d262b8e6eeae09402a7d319c1f20a2ba794bd6af1cc28'
$expectedRizinHash = '4e23543e17d41242152cd38f8bbeafd161ce50af970848794de407f86cc5cca7'
$expectedRzBinHash = '1610095273e80d3dd93c68f81c8d4114d01510f6fc0c4335af5a04299c1c0236'
$zipRoot = 'rizin-win-installer-clang_cl-64/'

function Get-LowerSha256 {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Sha256 {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Expected
    )

    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "Required file does not exist: $resolved"
    }
    $actual = Get-LowerSha256 -Path $resolved
    if ($actual -ne $Expected) {
        throw "SHA-256 mismatch for ${resolved}: expected $Expected, got $actual"
    }
    return $resolved
}

function Assert-RizinTreeMatchesZip {
    param(
        [Parameter(Mandatory)][string]$ArchivePath,
        [Parameter(Mandatory)][string]$TreeRoot,
        [Parameter(Mandatory)][string]$EntryRoot
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $resolvedTree = [IO.Path]::GetFullPath($TreeRoot)
    if (-not (Test-Path -LiteralPath $resolvedTree -PathType Container)) {
        throw "Rizin tree does not exist: $resolvedTree"
    }
    $treeItem = Get-Item -LiteralPath $resolvedTree -Force
    if ($treeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Rizin tree root must not be a reparse point: $resolvedTree"
    }
    $reparseItems = @(
        Get-ChildItem -LiteralPath $resolvedTree -Recurse -Force |
            Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }
    )
    if ($reparseItems.Count) {
        throw "Rizin tree contains a reparse point: $($reparseItems[0].FullName)"
    }

    $actualFiles = @(
        Get-ChildItem -LiteralPath $resolvedTree -File -Recurse -Force |
            ForEach-Object {
                $_.FullName.Substring($resolvedTree.Length + 1).Replace('\', '/')
            }
    )
    $archive = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    $expectedFiles = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal
    )
    $canonicalLines = [Collections.Generic.List[string]]::new()
    try {
        foreach ($entry in $archive.Entries) {
            if (-not $entry.FullName.StartsWith($EntryRoot, [StringComparison]::Ordinal)) {
                throw "ZIP entry is outside the expected root: $($entry.FullName)"
            }
            if ($entry.FullName.EndsWith('/')) {
                continue
            }
            $relative = $entry.FullName.Substring($EntryRoot.Length)
            if (-not $expectedFiles.Add($relative)) {
                throw "Duplicate ZIP file entry: $relative"
            }
            $target = [IO.Path]::GetFullPath(
                (Join-Path $resolvedTree $relative.Replace('/', '\'))
            )
            $prefix = $resolvedTree + [IO.Path]::DirectorySeparatorChar
            if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry escapes the Rizin tree: $relative"
            }
            if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
                throw "Extracted Rizin file is missing: $relative"
            }
            if ((Get-Item -LiteralPath $target).Length -ne $entry.Length) {
                throw "Extracted Rizin file length mismatch: $relative"
            }
            $entryStream = $entry.Open()
            try {
                $entryHashBytes = [Security.Cryptography.SHA256]::HashData($entryStream)
            }
            finally {
                $entryStream.Dispose()
            }
            $entryHash = [Convert]::ToHexString($entryHashBytes).ToLowerInvariant()
            $actualHash = Get-LowerSha256 -Path $target
            if ($actualHash -ne $entryHash) {
                throw "Extracted Rizin file hash mismatch: $relative"
            }
            $canonicalLines.Add("$relative`t$entryHash")
        }
    }
    finally {
        $archive.Dispose()
    }
    if ($actualFiles.Count -ne $expectedFiles.Count) {
        throw "Extracted Rizin file count mismatch: expected $($expectedFiles.Count), got $($actualFiles.Count)"
    }
    foreach ($relative in $actualFiles) {
        if (-not $expectedFiles.Contains($relative)) {
            throw "Unexpected file in extracted Rizin tree: $relative"
        }
    }
    [string[]]$sortedLines = @($canonicalLines)
    [Array]::Sort($sortedLines, [StringComparer]::Ordinal)
    $canonical = [Text.Encoding]::UTF8.GetBytes(
        ($sortedLines -join "`n") + "`n"
    )
    return [ordered]@{
        file_count = $expectedFiles.Count
        canonical_manifest_sha256 = [Convert]::ToHexString(
            [Security.Cryptography.SHA256]::HashData($canonical)
        ).ToLowerInvariant()
    }
}

$resolvedDll = Assert-Sha256 -Path $DllPath -Expected $expectedDllHash
$resolvedZip = Assert-Sha256 -Path $ZipPath -Expected $expectedZipHash
$resolvedRizinRoot = [IO.Path]::GetFullPath($RizinRoot)
$rizin = Assert-Sha256 -Path (Join-Path $resolvedRizinRoot 'bin\rizin.exe') -Expected $expectedRizinHash
$rzBin = Assert-Sha256 -Path (Join-Path $resolvedRizinRoot 'bin\rz-bin.exe') -Expected $expectedRzBinHash
$treeEvidence = Assert-RizinTreeMatchesZip `
    -ArchivePath $resolvedZip `
    -TreeRoot $resolvedRizinRoot `
    -EntryRoot $zipRoot

$resolvedOutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$outputPrefix = $resolvedOutputRoot + [IO.Path]::DirectorySeparatorChar
$toolPrefix = $resolvedRizinRoot + [IO.Path]::DirectorySeparatorChar
if (
    $resolvedOutputRoot.Equals($resolvedRizinRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $resolvedOutputRoot.StartsWith($toolPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    $resolvedRizinRoot.StartsWith($outputPrefix, [StringComparison]::OrdinalIgnoreCase)
) {
    throw 'OutputRoot and RizinRoot must not overlap'
}
$ancestor = [IO.DirectoryInfo]::new($resolvedOutputRoot)
while ($null -ne $ancestor) {
    if (
        $ancestor.Exists -and
        ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)
    ) {
        throw "OutputRoot ancestor must not be a reparse point: $($ancestor.FullName)"
    }
    $ancestor = $ancestor.Parent
}
New-Item -ItemType Directory -Force -Path $resolvedOutputRoot | Out-Null
$runId = '{0}-{1}' -f (
    [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
), ([Guid]::NewGuid().ToString('N').Substring(0, 8))
$staging = Join-Path $resolvedOutputRoot ".staging-$runId"
$published = Join-Path $resolvedOutputRoot "run-$runId"
if (
    (Test-Path -LiteralPath $staging) -or
    (Test-Path -LiteralPath $published)
) {
    throw "Refusing an existing analysis run path: $runId"
}
New-Item -ItemType Directory -Path $staging | Out-Null

# Execute a private, byte-for-byte verified tool tree so concurrent changes to
# the reusable extraction cannot affect this run.
$privateToolRoot = Join-Path $staging 'rizin-tool'
Copy-Item -LiteralPath $resolvedRizinRoot -Destination $privateToolRoot -Recurse
$privateTreeEvidence = Assert-RizinTreeMatchesZip `
    -ArchivePath $resolvedZip `
    -TreeRoot $privateToolRoot `
    -EntryRoot $zipRoot
$privateRizin = Assert-Sha256 `
    -Path (Join-Path $privateToolRoot 'bin\rizin.exe') `
    -Expected $expectedRizinHash

$python = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe'))
$pythonScript = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'inspect-weixin-xrefs.py'))
$powerShellScript = [IO.Path]::GetFullPath($PSCommandPath)
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python does not exist: $python"
}

# Rizin reads this byte-identical private copy. It is removed before publication.
$analysisInput = Join-Path $staging 'Weixin.dll'
Copy-Item -LiteralPath $resolvedDll -Destination $analysisInput
Assert-Sha256 -Path $analysisInput -Expected $expectedDllHash | Out-Null

& $python $pythonScript `
    --dll $analysisInput `
    --output (Join-Path $staging 'weixin-xrefs.json')
if ($LASTEXITCODE -ne 0) {
    throw "Bounded PE candidate scan failed with exit code $LASTEXITCODE"
}

# Each context begins at a .pdata function boundary. pD decodes sequential bytes.
$evidenceWindows = [ordered]@{
    new_backup_key_gate = [ordered]@{
        command = 's 0x18312d620;pD 0x168;q'
        anchors = @('0x18312d692', '0x18312d767', '0x18312d7e0')
    }
    new_backup_key_flag_consumer = [ordered]@{
        command = 's 0x18312d7e0;pD 0x158;q'
        anchors = @('0x18312d806', '0x188623680')
    }
    old_backup_key_consumer = [ordered]@{
        command = 's 0x180301500;pD 0x1901;q'
        anchors = @('0x180301b08', '0x18030259d', '_upgradeToV4.kSyncOldBackupKey')
    }
    cipher_page_size_wrapper = [ordered]@{
        command = 's 0x18157b770;pD 0x47;q'
        anchors = @('0x18157b786', 'cipher_page_size')
    }
    sqlcipher_pragma_handler = [ordered]@{
        command = 's 0x1853d0cc0;pD 0x167a;q'
        anchors = @('0x1853d121e', '0x1853d15bc', '0x1853d1f9d')
    }
    msg_segments_constructor = [ordered]@{
        command = 's 0x185498b50;pD 0xb3;q'
        anchors = @('0x185498b71', 'MsgSegments')
    }
    msg_segments_caller = [ordered]@{
        command = 's 0x1834a4630;pD 0xfd;q'
        anchors = @('0x1834a467d', '0x185498b50')
    }
}

$previousNoPlugins = $env:RZ_NOPLUGINS
$previousColor = $env:RZ_COLOR
try {
    $env:RZ_NOPLUGINS = '1'
    $env:RZ_COLOR = '0'
    foreach ($entry in $evidenceWindows.GetEnumerator()) {
        Assert-Sha256 -Path $analysisInput -Expected $expectedDllHash | Out-Null
        $outputPath = Join-Path $staging ("{0}.txt" -f $entry.Key)
        $output = & $privateRizin -NN -x -q `
            -e 'scr.color=0' `
            -e 'bin.strings=false' `
            -c $entry.Value.command `
            $analysisInput 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Rizin failed for $($entry.Key) with exit code $LASTEXITCODE"
        }
        [IO.File]::WriteAllLines(
            $outputPath,
            [string[]]$output,
            [Text.UTF8Encoding]::new($false)
        )
        $renderedOutput = [IO.File]::ReadAllText($outputPath)
        if ([string]::IsNullOrWhiteSpace($renderedOutput)) {
            throw "Rizin returned empty evidence for $($entry.Key)"
        }
        if ($renderedOutput -match '(?im)\b(?:ERROR|WARNING|invalid)\b|Cannot open') {
            throw "Rizin returned an error marker for $($entry.Key)"
        }
        foreach ($anchor in $entry.Value.anchors) {
            if (-not $renderedOutput.Contains($anchor, [StringComparison]::Ordinal)) {
                throw "Rizin evidence $($entry.Key) is missing anchor: $anchor"
            }
        }
    }
}
finally {
    $env:RZ_NOPLUGINS = $previousNoPlugins
    $env:RZ_COLOR = $previousColor
}
Assert-Sha256 -Path $analysisInput -Expected $expectedDllHash | Out-Null
Remove-Item -LiteralPath $analysisInput -Force
$versionOutput = & $privateRizin -NN -v
if ($LASTEXITCODE -ne 0) {
    throw "Rizin version check failed with exit code $LASTEXITCODE"
}
$version = $versionOutput | Select-Object -First 1
if ($version -ne 'rizin 0.9.1 @ windows-x86-64') {
    throw "Unexpected Rizin version: $version"
}
$privateTreeEvidenceAfter = Assert-RizinTreeMatchesZip `
    -ArchivePath $resolvedZip `
    -TreeRoot $privateToolRoot `
    -EntryRoot $zipRoot
if (
    $privateTreeEvidenceAfter.canonical_manifest_sha256 -ne
    $privateTreeEvidence.canonical_manifest_sha256
) {
    throw 'Private Rizin tree changed during analysis'
}
$privateToolFullPath = [IO.Path]::GetFullPath($privateToolRoot)
$stagingPrefix = [IO.Path]::GetFullPath($staging) + [IO.Path]::DirectorySeparatorChar
if (-not $privateToolFullPath.StartsWith($stagingPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to remove a private tool tree outside staging: $privateToolFullPath"
}
Remove-Item -LiteralPath $privateToolFullPath -Recurse -Force

$metadata = [ordered]@{
    schema_version = 2
    scope = 'offline_static_analysis_only'
    run_id = $runId
    dll = [ordered]@{
        source_path = $resolvedDll
        sha256 = $expectedDllHash
        analyzed_as_private_copy = $true
    }
    tool = [ordered]@{
        release_url = 'https://github.com/rizinorg/rizin/releases/tag/v0.9.1'
        zip_path = $resolvedZip
        zip_sha256 = $expectedZipHash
        extracted_tree_root = $resolvedRizinRoot
        extracted_tree_file_count = $treeEvidence.file_count
        extracted_tree_manifest_sha256 = $treeEvidence.canonical_manifest_sha256
        rizin_sha256 = $expectedRizinHash
        rz_bin_sha256 = $expectedRzBinHash
        version = $version
        authenticode = (Get-AuthenticodeSignature -LiteralPath $rizin).Status.ToString()
        startup_isolation = '-NN -x'
    }
    scripts = [ordered]@{
        powershell_sha256 = Get-LowerSha256 -Path $powerShellScript
        python_sha256 = Get-LowerSha256 -Path $pythonScript
    }
    constraints = @(
        'target_weixin_dll_is_not_loaded_as_code_or_executed'
        'does_not_attach_to_or_read_process_memory'
        'does_not_read_backups_or_keys'
        'does_not_modify_path_registry_or_services'
    )
    evidence_files = @($evidenceWindows.Keys | ForEach-Object { "$_.txt" })
    candidate_xref_report = 'weixin-xrefs.json'
}
$metadataPath = Join-Path $staging 'analysis-metadata.json'
[IO.File]::WriteAllText(
    $metadataPath,
    ($metadata | ConvertTo-Json -Depth 8),
    [Text.UTF8Encoding]::new($false)
)

$manifestFiles = @(
    Get-ChildItem -LiteralPath $staging -File |
        Sort-Object Name |
        ForEach-Object {
            [ordered]@{
                path = $_.Name
                size = $_.Length
                sha256 = Get-LowerSha256 -Path $_.FullName
            }
        }
)
$manifest = [ordered]@{
    schema_version = 1
    run_id = $runId
    files = $manifestFiles
}
$manifestPath = Join-Path $staging 'analysis-manifest.json'
[IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json -Depth 6),
    [Text.UTF8Encoding]::new($false)
)
$complete = [ordered]@{
    run_id = $runId
    manifest_sha256 = Get-LowerSha256 -Path $manifestPath
}
[IO.File]::WriteAllText(
    (Join-Path $staging 'COMPLETE'),
    ($complete | ConvertTo-Json),
    [Text.UTF8Encoding]::new($false)
)
Move-Item -LiteralPath $staging -Destination $published

[pscustomobject]@{
    RunDirectory = $published
    ManifestSha256 = $complete.manifest_sha256
    FileCount = $manifestFiles.Count
}
