[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$releaseUri = 'https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-windows-shared64-v0.9.1.zip'
$expectedZipHash = '45ffa004e26653eaee8d262b8e6eeae09402a7d319c1f20a2ba794bd6af1cc28'
$expectedEntryCount = 730
$expectedFileCount = 661
$expectedUncompressedBytes = 67848862
$maximumUncompressedBytes = 256MB
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$downloadDirectory = Join-Path $projectRoot 'runtime\downloads'
$downloadPath = Join-Path $downloadDirectory 'rizin-windows-shared64-v0.9.1.zip'
$toolParent = Join-Path $projectRoot 'runtime\tools'
$toolRoot = Join-Path $toolParent 'rizin-0.9.1'

New-Item -ItemType Directory -Force -Path $downloadDirectory, $toolParent | Out-Null
if (-not (Test-Path -LiteralPath $downloadPath -PathType Leaf)) {
    $partial = Join-Path $downloadDirectory (
        '.partial-rizin-v0.9.1-{0}.zip' -f [Guid]::NewGuid().ToString('N')
    )
    Invoke-WebRequest -Uri $releaseUri -OutFile $partial
    $partialHash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($partialHash -ne $expectedZipHash) {
        throw "Downloaded Rizin ZIP SHA-256 mismatch: $partialHash"
    }
    Move-Item -LiteralPath $partial -Destination $downloadPath
}
$zipHash = (Get-FileHash -LiteralPath $downloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($zipHash -ne $expectedZipHash) {
    throw "Existing Rizin ZIP SHA-256 mismatch: $zipHash"
}
if (Test-Path -LiteralPath $toolRoot) {
    throw "Tool root already exists; refusing to merge or overwrite: $toolRoot"
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($downloadPath)
$seen = [Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase
)
$totalBytes = [int64]0
$fileCount = 0
try {
    if ($archive.Entries.Count -ne $expectedEntryCount) {
        throw "Unexpected ZIP entry count: $($archive.Entries.Count)"
    }
    foreach ($entry in $archive.Entries) {
        $name = $entry.FullName
        if (
            [string]::IsNullOrWhiteSpace($name) -or
            $name.Contains([char]0) -or
            $name.Contains(':') -or
            $name.StartsWith('/') -or
            $name.StartsWith('\') -or
            -not $seen.Add($name)
        ) {
            throw "Unsafe or duplicate ZIP entry: $name"
        }
        $parts = $name.Replace('\', '/').Split(
            '/',
            [StringSplitOptions]::RemoveEmptyEntries
        )
        if ($parts -contains '.' -or $parts -contains '..') {
            throw "ZIP path traversal entry: $name"
        }
        $unixType = (([uint32]$entry.ExternalAttributes -shr 16) -band 0xF000)
        if ($unixType -eq 0xA000) {
            throw "ZIP symlink entry is forbidden: $name"
        }
        if (-not $name.EndsWith('/')) {
            $fileCount++
            $totalBytes += $entry.Length
            if ($totalBytes -gt $maximumUncompressedBytes) {
                throw 'Rizin ZIP exceeds the uncompressed size limit'
            }
        }
    }
    if ($fileCount -ne $expectedFileCount) {
        throw "Unexpected ZIP file count: $fileCount"
    }
    if ($totalBytes -ne $expectedUncompressedBytes) {
        throw "Unexpected ZIP uncompressed size: $totalBytes"
    }

    $staging = Join-Path $toolParent (
        '.staging-rizin-v0.9.1-{0}' -f [Guid]::NewGuid().ToString('N')
    )
    New-Item -ItemType Directory -Path $staging | Out-Null
    $stagingPrefix = [IO.Path]::GetFullPath($staging) + [IO.Path]::DirectorySeparatorChar
    foreach ($entry in $archive.Entries) {
        $relative = $entry.FullName.Replace('/', '\')
        $target = [IO.Path]::GetFullPath((Join-Path $staging $relative))
        if (-not $target.StartsWith($stagingPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "ZIP entry escapes staging: $($entry.FullName)"
        }
        if ($entry.FullName.EndsWith('/')) {
            New-Item -ItemType Directory -Force -Path $target | Out-Null
            continue
        }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        $input = $entry.Open()
        $output = [IO.File]::Open(
            $target,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None
        )
        try {
            $input.CopyTo($output)
        }
        finally {
            $output.Dispose()
            $input.Dispose()
        }
    }
}
finally {
    $archive.Dispose()
}

if (@(Get-ChildItem -LiteralPath $staging -Recurse -Force |
    Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
    throw "Extracted Rizin staging contains a reparse point: $staging"
}
Move-Item -LiteralPath $staging -Destination $toolRoot

[pscustomobject]@{
    DownloadPath = $downloadPath
    ZipSha256 = $zipHash
    ToolRoot = $toolRoot
    FileCount = $fileCount
    UncompressedBytes = $totalBytes
}
