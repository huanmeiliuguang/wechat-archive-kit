[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$MaterializationId
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'

if ($MaterializationId -notmatch '^pc-local-full-[A-Za-z0-9._-]{1,100}$') {
    throw "MaterializationId is invalid."
}
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python environment not found."
}

$env:PYTHONPATH = (Join-Path $projectRoot 'src')
$materialization = Join-Path `
    'X:\path\to\wechat-archive-kit-data\archive\materializations' `
    $MaterializationId
$sourceSnapshot = Join-Path `
    'X:\path\to\wechat-archive-kit-data\snapshots' `
    $MaterializationId

& $python -m wechat_archive.analysis.schema_inventory `
    --materialization $materialization `
    --source-snapshot $sourceSnapshot `
    --derived-root `
        'X:\path\to\wechat-archive-kit-data\derived\schema-inventories'

exit $LASTEXITCODE
