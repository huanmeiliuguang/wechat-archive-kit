[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python environment not found."
}

$env:PYTHONPATH = (Join-Path $projectRoot 'src')

& $python -m wechat_archive.experiments.pc_local_key `
    --exe-path 'C:\Program Files\Tencent\Weixin\Weixin.exe' `
    --dll-path 'C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll' `
    --runtime-root (Join-Path $projectRoot 'runtime\experiments')

exit $LASTEXITCODE
