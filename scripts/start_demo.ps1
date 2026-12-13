# PetroShield OT-AI - One-Click Demo Launcher for Presentation
# Starts FastAPI backend (port 8000), Streamlit SOC Dashboard (port 8501),
# and opens the interactive HTML5 Jury Presentation Deck in your default browser.

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  PetroShield OT-AI - Launching Demo Environment" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment not found at $PythonExe. Run setup first."
}

Write-Host "[1/3] Starting FastAPI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ProjectRoot'; & '$PythonExe' -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

Start-Sleep -Seconds 3

Write-Host "[2/3] Starting Streamlit SOC Dashboard on http://127.0.0.1:8501 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ProjectRoot'; & '$PythonExe' -m streamlit run dashboard/app.py --server.port 8501"

Start-Sleep -Seconds 2

$DeckPath = Join-Path $ProjectRoot "presentation\presentation.html"
if (Test-Path $DeckPath) {
    Write-Host "[3/3] Opening Jury Presentation Deck in browser..." -ForegroundColor Green
    Start-Process $DeckPath
}

Write-Host ""
Write-Host "All services launched!" -ForegroundColor Yellow
Write-Host "  - SOC Dashboard : http://127.0.0.1:8501"
Write-Host "  - FastAPI Docs  : http://127.0.0.1:8000/docs"
Write-Host "  - Slide Deck    : $DeckPath"
