[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RunDirectory
)

$ErrorActionPreference = 'Stop'

function Get-LowerSha256 {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

$run = [IO.Path]::GetFullPath($RunDirectory)
if (-not (Test-Path -LiteralPath $run -PathType Container)) {
    throw "Run directory does not exist: $run"
}
$runItem = Get-Item -LiteralPath $run -Force
if ($runItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Run directory must not be a reparse point: $run"
}
$unexpectedItems = @(
    Get-ChildItem -LiteralPath $run -Force |
        Where-Object {
            $_.PSIsContainer -or
            ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
        }
)
if ($unexpectedItems.Count) {
    throw "Run contains a directory or reparse point: $($unexpectedItems[0].Name)"
}

$completePath = Join-Path $run 'COMPLETE'
$manifestPath = Join-Path $run 'analysis-manifest.json'
if (-not (Test-Path -LiteralPath $completePath -PathType Leaf)) {
    throw 'Run is incomplete: COMPLETE is missing'
}
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw 'Run is incomplete: analysis-manifest.json is missing'
}
$complete = Get-Content -LiteralPath $completePath -Raw | ConvertFrom-Json
$manifestHash = Get-LowerSha256 -Path $manifestPath
if ($complete.manifest_sha256 -ne $manifestHash) {
    throw 'COMPLETE does not match analysis-manifest.json'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.run_id -ne $complete.run_id) {
    throw 'Run ID mismatch between COMPLETE and manifest'
}
if ($runItem.Name -ne "run-$($manifest.run_id)") {
    throw 'Run directory name does not match the manifest run ID'
}

$expected = [Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase
)
foreach ($entry in $manifest.files) {
    $name = [string]$entry.path
    if (
        [string]::IsNullOrWhiteSpace($name) -or
        $name -ne [IO.Path]::GetFileName($name) -or
        $name -in @('COMPLETE', 'analysis-manifest.json')
    ) {
        throw "Unsafe manifest path: $name"
    }
    if (-not $expected.Add($name)) {
        throw "Duplicate manifest path: $name"
    }
    $path = Join-Path $run $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Manifest file is missing: $name"
    }
    $item = Get-Item -LiteralPath $path
    if ($item.Length -ne [int64]$entry.size) {
        throw "Manifest size mismatch: $name"
    }
    if ((Get-LowerSha256 -Path $path) -ne $entry.sha256) {
        throw "Manifest SHA-256 mismatch: $name"
    }
}
$actualPayloads = @(
    Get-ChildItem -LiteralPath $run -File -Force |
        Where-Object { $_.Name -notin @('COMPLETE', 'analysis-manifest.json') }
)
if ($actualPayloads.Count -ne $expected.Count) {
    throw "Payload count mismatch: expected $($expected.Count), got $($actualPayloads.Count)"
}
foreach ($item in $actualPayloads) {
    if (-not $expected.Contains($item.Name)) {
        throw "Unlisted payload in run: $($item.Name)"
    }
}

[pscustomobject]@{
    RunDirectory = $run
    RunId = $manifest.run_id
    ManifestSha256 = $manifestHash
    PayloadCount = $expected.Count
    Valid = $true
}
