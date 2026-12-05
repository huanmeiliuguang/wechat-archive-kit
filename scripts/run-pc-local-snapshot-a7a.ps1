[CmdletBinding()]
param(
    [string]$ResumeId
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python environment not found."
}

if (Get-Process -Name 'Weixin' -ErrorAction SilentlyContinue) {
    throw "Weixin is still running. Fully exit Weixin before A7A."
}

$env:PYTHONPATH = (Join-Path $projectRoot 'src')
$arguments = @(
    '-m', 'wechat_archive.capture.pc_local_snapshot',
    '--workspace', 'X:\path\to\wechat-archive-kit-data'
)
if ($ResumeId) {
    $arguments += @('--resume-id', $ResumeId)
}

& $python @arguments
exit $LASTEXITCODE
