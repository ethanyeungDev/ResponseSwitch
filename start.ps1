$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    throw "Missing .venv. Run .\setup.ps1 first."
}

Write-Host "Open http://127.0.0.1:8765 in your browser. Press Ctrl+C here to stop the control panel."
& $venvPython app.py
