# =============================================================================
# matazero — Automated Windows PowerShell Installer
# =============================================================================

Write-Host ""
Write-Host "  __  __       _                            " -ForegroundColor Cyan
Write-Host " |  \/  |     | |                           " -ForegroundColor Cyan
Write-Host " | \  / | __ _| |_ __ _ _______ _ __ ___   " -ForegroundColor Cyan
Write-Host " | |\/| |/ _` | __/ _` |_  / _ \ '__/ _ \  " -ForegroundColor Cyan
Write-Host " | |  | | (_| | || (_| |/ /  __/ | | (_) | " -ForegroundColor Cyan
Write-Host " |_|  |_|\__,_|\__\__,_/___\___|_|  \___/  " -ForegroundColor Cyan
Write-Host "       Forensic Image Intelligence Toolkit   " -ForegroundColor White
Write-Host ""

Write-Host "[*] Checking Python environment..." -ForegroundColor Cyan

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
}

if (-not $pythonCmd) {
    Write-Host "[X] Python is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Please install Python 3.10+ from https://www.python.org/downloads/ (make sure to check 'Add python.exe to PATH')." -ForegroundColor Yellow
    exit 1
}

$pyVer = & $pythonCmd.Source -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($LASTEXITCODE -ne 0 -or -not $pyVer) {
    Write-Host "[X] Failed to detect Python version using $($pythonCmd.Source)." -ForegroundColor Red
    exit 1
}

& $pythonCmd.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host "[X] Python 3.10+ is required. Found Python $pyVer" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Found Python $pyVer ($($pythonCmd.Source))" -ForegroundColor Green

$installDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $installDir) {
    $installDir = Get-Location
}
Set-Location $installDir

Write-Host "[*] Upgrading pip and build tools..." -ForegroundColor Cyan
& $pythonCmd.Source -m pip install --upgrade pip "setuptools>=77.0.3" wheel --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Host "[X] Failed to upgrade pip/setuptools/wheel (exit code $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "[*] Installing matazero package..." -ForegroundColor Cyan
& $pythonCmd.Source -m pip install -e .
if ($LASTEXITCODE -ne 0) {
    Write-Host "[X] Failed to install matazero package (exit code $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "[*] Checking for Ollama local AI vision..." -ForegroundColor Cyan
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if ($ollamaCmd) {
    Write-Host "[OK] Ollama is installed on this system." -ForegroundColor Green
} else {
    Write-Host "[i] Ollama is not installed. To enable offline vision AI (matazero ask), download Ollama from: https://ollama.com/download/windows" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "[*] Verifying installation..." -ForegroundColor Cyan
& $pythonCmd.Source -m matazero --version
if ($LASTEXITCODE -ne 0) {
    Write-Host "[X] Verification failed: 'matazero --version' exited with code $LASTEXITCODE." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "[✔] matazero installation completed successfully!" -ForegroundColor Green
Write-Host "You can now run:" -ForegroundColor White
Write-Host "  matazero --help" -ForegroundColor Cyan
Write-Host "  mata diff image1.jpg image2.jpg" -ForegroundColor Cyan
Write-Host "  python -m matazero analyze photo.jpg -a" -ForegroundColor Cyan
Write-Host ""
