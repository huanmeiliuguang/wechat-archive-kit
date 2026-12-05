[CmdletBinding()]
param(
    [string]$DllPath = 'C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll',
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\runtime\static-analysis\weixin-binary.json')
)

$ErrorActionPreference = 'Stop'

$resolvedDll = [IO.Path]::GetFullPath($DllPath)
if (-not (Test-Path -LiteralPath $resolvedDll -PathType Leaf)) {
    throw "Weixin DLL does not exist: $resolvedDll"
}
if ([IO.Path]::GetExtension($resolvedDll) -ne '.dll') {
    throw "Expected a DLL path: $resolvedDll"
}
if (-not (Get-Command rg -ErrorAction SilentlyContinue)) {
    throw 'rg is required for bounded static marker scans'
}

$stream = [IO.File]::Open(
    $resolvedDll,
    [IO.FileMode]::Open,
    [IO.FileAccess]::Read,
    [IO.FileShare]::ReadWrite
)
try {
    $reader = [IO.BinaryReader]::new($stream)
    if ($reader.ReadUInt16() -ne 0x5A4D) {
        throw 'Invalid DOS header'
    }
    $stream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    if ($peOffset -lt 0 -or $peOffset -gt ($stream.Length - 6)) {
        throw 'Invalid PE header offset'
    }
    $stream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550) {
        throw 'Invalid PE signature'
    }
    $machine = $reader.ReadUInt16()
}
finally {
    if ($null -ne $reader) {
        $reader.Dispose()
    }
    else {
        $stream.Dispose()
    }
}

$markers = @(
    'micromsg.GetConnectInfoRequest',
    'micromsg.GetConnectInfoResponse',
    'micromsg.BackupStartGeneralInfo',
    'micromsg.DataConfigInf',
    'MsgSegments',
    'MsgMedia',
    'MsgFileSegment',
    'Name2ID',
    'kIsPhoneClientVersionSupportNewBackupKey',
    'kSyncOldBackupKey',
    'cipher_page_size',
    'cipher_hmac_algorithm',
    'cipher_kdf_algorithm',
    'HMAC_SHA1',
    'PBKDF2_HMAC_SHA1'
)

$markerResults = foreach ($marker in $markers) {
    $rawMatches = @(
        & rg -a -F -b -o --no-line-number --no-filename -- $marker $resolvedDll
    )
    if ($LASTEXITCODE -notin @(0, 1)) {
        throw "rg failed while scanning marker: $marker"
    }

    $offsets = foreach ($rawMatch in $rawMatches) {
        if ($rawMatch -match '^(\d+):') {
            [int64]$Matches[1]
        }
    }

    [pscustomobject]@{
        marker  = $marker
        count   = @($offsets).Count
        offsets = @($offsets)
    }
}

$file = Get-Item -LiteralPath $resolvedDll
$version = $file.VersionInfo
$report = [ordered]@{
    schema_version = 1
    evidence_level = 'string_presence_only'
    warning = 'Marker presence does not prove that the current backup creation path uses the historical format.'
    file = [ordered]@{
        path = $resolvedDll
        size = $file.Length
        last_write_time_utc = $file.LastWriteTimeUtc.ToString('o')
        sha256 = (Get-FileHash -LiteralPath $resolvedDll -Algorithm SHA256).Hash.ToLowerInvariant()
        file_version = $version.FileVersion
        product_version = $version.ProductVersion
        pe_machine = ('0x{0:x4}' -f $machine)
        architecture = if ($machine -eq 0x8664) { 'x64' } else { 'unknown' }
    }
    markers = @($markerResults)
}

$resolvedOutput = [IO.Path]::GetFullPath($OutputPath)
$outputDirectory = Split-Path -Parent $resolvedOutput
New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
$json = $report | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($resolvedOutput, $json, [Text.UTF8Encoding]::new($false))

$report
