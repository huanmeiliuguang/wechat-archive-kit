[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SnapshotId
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python environment not found."
}
if (
    $SnapshotId -notmatch '^pc-local-full-[A-Za-z0-9._-]{1,100}$' -or
    $SnapshotId.EndsWith('.')
) {
    throw "SnapshotId is invalid."
}

$env:PYTHONPATH = (Join-Path $projectRoot 'src')

& $python -m wechat_archive.experiments.pc_local_keyring `
    --exe-path 'C:\Program Files\Tencent\Weixin\Weixin.exe' `
    --dll-path 'C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll' `
    --workspace 'X:\path\to\wechat-archive-kit-data' `
    --keyring-path 'X:\path\to\wechat-archive-kit-data\secrets\keyring.json.dpapi' `
    --snapshot-id $SnapshotId

exit $LASTEXITCODE
