$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    # The Python Launcher (py.exe) is optional on Windows. Prefer the
    # regular python command so installations without the launcher work.
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($null -ne $pythonCommand) {
        & $pythonCommand.Source -m venv .venv
    }
    else {
        $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($null -eq $pyLauncher) {
            throw "Python 3.10+ was not found. Install Python from python.org and enable 'Add python.exe to PATH', then reopen PowerShell."
        }
        & $pyLauncher.Source -3 -m venv .venv
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Creating the virtual environment failed (exit code $LASTEXITCODE). Check that Python 3.10+ is installed."
    }
}

if (-not (Test-Path $venvPython)) {
    throw "Virtual environment Python was not created at: $venvPython"
}

& $venvPython --version
& $venvPython -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.10 or newer is required. The selected interpreter is too old." }
& $venvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "Upgrading pip failed (exit code $LASTEXITCODE)." }

& $venvPython -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw "Installing requirements failed (exit code $LASTEXITCODE)." }

& $venvPython -m uvicorn netparse.api:app --host 127.0.0.1 --port 8000
