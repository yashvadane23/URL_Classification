Write-Host "Starting THREATCHECK Threat Intelligence Platform (Windows Dev)..." -ForegroundColor Cyan

$RootDir = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $RootDir "backend"
$FrontendDir = Join-Path $RootDir "frontend"

$BackendPort = if ($env:AEGIS_BACKEND_PORT) { $env:AEGIS_BACKEND_PORT } else { "18000" }
$FrontendPort = if ($env:AEGIS_FRONTEND_PORT) { $env:AEGIS_FRONTEND_PORT } else { "5175" }

Push-Location $BackendDir
Write-Host "Running Alembic database migrations..." -ForegroundColor Yellow
alembic upgrade head
$BackendJob = Start-Process -FilePath "python" -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", $BackendPort -PassThru -NoNewWindow
Pop-Location

Push-Location $FrontendDir
$FrontendJob = Start-Process -FilePath "npm" -ArgumentList "run", "dev", "--", "--host", "127.0.0.1", "--port", $FrontendPort -PassThru -NoNewWindow
Pop-Location

Write-Host "Backend API running at http://127.0.0.1:$BackendPort (Docs: http://127.0.0.1:$BackendPort/docs)" -ForegroundColor Green
Write-Host "Frontend UI running at http://127.0.0.1:$FrontendPort" -ForegroundColor Green
Write-Host "Press Enter to stop services..."
[void][System.Console]::ReadLine()

Stop-Process -Id $BackendJob.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $FrontendJob.Id -Force -ErrorAction SilentlyContinue
