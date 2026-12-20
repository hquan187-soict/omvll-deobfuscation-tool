$python = $env:ODEOB_PYTHON
if (-not $python) { $python = Join-Path $PSScriptRoot 'venv\Scripts\python.exe' }
$ErrorActionPreference = 'Stop'
& $python (Join-Path $PSScriptRoot 'tool\cli.py') @args
exit $LASTEXITCODE
