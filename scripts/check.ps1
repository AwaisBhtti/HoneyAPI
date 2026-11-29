# Run the test suite, then the offline evaluation. Exit non-zero on any failure.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$python = $env:PYTHON
if (-not $python) {
    if (Test-Path "venv\Scripts\python.exe") { $python = "venv\Scripts\python.exe" } else { $python = "python" }
}
& $python -m pytest tests/ -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $python tools/evaluate.py
exit $LASTEXITCODE
