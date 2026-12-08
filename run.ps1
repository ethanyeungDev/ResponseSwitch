param(
    [string]$Python = "",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$url = "http://127.0.0.1:8765/"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$mitmdump = Join-Path $PSScriptRoot ".venv\Scripts\mitmdump.exe"
$stamp = Join-Path $PSScriptRoot ".venv\requirements.sha256"
$requirements = Join-Path $PSScriptRoot "requirements.txt"

function Test-ControlPanel {
    try {
        $state = Invoke-RestMethod -Uri ($url + "api/state") -TimeoutSec 2
        if ($null -eq $state.proxy -or $null -eq $state.rules -or $null -eq $state.capture_filter) { return $false }
        if (-not $state.instance_root) {
            throw "Port 8765 is occupied by another or older control panel. Stop it before launching this copy from $PSScriptRoot."
        }
        $runningRoot = [System.IO.Path]::GetFullPath([string]$state.instance_root).TrimEnd('\')
        $requestedRoot = [System.IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
        if ($runningRoot -ine $requestedRoot) {
            throw "Port 8765 is occupied by a control panel started from $runningRoot. Stop it before launching this copy from $requestedRoot."
        }
        return $true
    } catch {
        if ($_.Exception.Message -like "Port 8765 is occupied*") { throw }
        return $false
    }
}

if (Test-ControlPanel) {
    Write-Host "Stopping the existing ethan-api-overrider session..."
    try {
        Invoke-RestMethod -Uri ($url + "api/shutdown") -Method Post -TimeoutSec 10 | Out-Null
    } catch {
        # Older copies do not expose shutdown. Stop their proxy before ending the panel.
        Invoke-RestMethod -Uri ($url + "api/proxy/stop") -Method Post -TimeoutSec 10 | Out-Null
        $listener = Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort 8765 -State Listen -ErrorAction Stop | Select-Object -First 1
        $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $($listener.OwningProcess)"
        $expectedApp = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "app.py"))
        if (-not $oldProcess -or $oldProcess.CommandLine -notlike "*$expectedApp*" -and $oldProcess.CommandLine -notmatch '(^|[\\/\s])app\.py(\s|$|\x22)') {
            throw "The existing panel could not be identified safely; it was not stopped."
        }
        Stop-Process -Id $listener.OwningProcess -Force -ErrorAction Stop
    }
    $stopped = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if (-not (Test-ControlPanel)) { $stopped = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $stopped) { throw "The existing control panel did not stop. A new session was not started." }
}

if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host "Creating .venv..."
    if ($Python) {
        & $Python -m venv .venv
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3 -m venv .venv
    } else {
        & python -m venv .venv
    }
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv. Install Python 3.12 or newer, or run with -Python 'C:\path\to\python.exe'." }
}

& $venvPython -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"
if ($LASTEXITCODE -ne 0) { throw ".venv uses Python older than 3.12. Recreate it with Python 3.12 or newer." }

$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
    $currentHash = ([System.BitConverter]::ToString($sha256.ComputeHash([System.IO.File]::ReadAllBytes($requirements)))).Replace("-", "")
} finally {
    $sha256.Dispose()
}
$installedHash = if (Test-Path -LiteralPath $stamp) { (Get-Content -LiteralPath $stamp -Raw).Trim() } else { "" }
$needsInstall = $currentHash -ne $installedHash -or -not (Test-Path -LiteralPath $mitmdump)

if ($needsInstall -and -not $installedHash -and (Test-Path -LiteralPath $mitmdump)) {
    # Adopt an already populated environment without reinstalling packages.
    $check = @'
from importlib.metadata import version
from pathlib import Path
from pip._vendor.packaging.requirements import Requirement
for line in Path('requirements.txt').read_text(encoding='utf-8').splitlines():
    line = line.strip()
    if line and not line.startswith('#'):
        requirement = Requirement(line)
        assert version(requirement.name) in requirement.specifier
'@
    & $venvPython -c $check
    $requirementsPresent = $LASTEXITCODE -eq 0
    if ($requirementsPresent) {
        & $venvPython -m pip check *> $null
        $needsInstall = $LASTEXITCODE -ne 0
    }
}

if ($needsInstall) {
    Write-Host "Installing dependencies into .venv..."
    & $venvPython -m pip install -r $requirements
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
}

if (-not (Test-Path -LiteralPath $mitmdump)) { throw "mitmdump.exe is missing from .venv after setup." }
Set-Content -LiteralPath $stamp -Value $currentHash -NoNewline

# Each launch starts with an empty capture view; saved rules and settings remain.
Set-Content -LiteralPath (Join-Path $PSScriptRoot "captures.jsonl") -Value "" -NoNewline

Write-Host "Starting ethan-api-overrider..."
$process = Start-Process -FilePath $venvPython -ArgumentList "app.py" -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardOutput (Join-Path $PSScriptRoot "app.stdout.log") -RedirectStandardError (Join-Path $PSScriptRoot "app.stderr.log") -PassThru
for ($attempt = 0; $attempt -lt 100; $attempt++) {
    if (Test-ControlPanel) {
        Write-Host "Ready at $url"
        if (-not $NoBrowser) { Start-Process $url }
        exit 0
    }
    if ($process.HasExited) { break }
    Start-Sleep -Milliseconds 200
}
throw "Control panel did not start. Check app.stderr.log in this folder."
