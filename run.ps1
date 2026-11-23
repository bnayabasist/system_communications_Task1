$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python was not found. Install Python 3.11 or newer, then run this script again."
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating .venv"
    python -m venv .venv
}

Write-Host "Installing packages"
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path ".env")) {
    Copy-Item .env.example .env
}

Write-Host "Starting the dashboard. Leave this window open."
& .\.venv\Scripts\python.exe -m streamlit run src/ui/app.py
