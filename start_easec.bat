@echo off
setlocal
cd /d "%~dp0"

echo ============================================
echo   EASec - Embodied AI Security Assessment
echo ============================================
echo.

python --version >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python not found. Install Python 3.10+ and add it to PATH.
  pause
  exit /b 1
)

python -c "import fastapi, uvicorn, yaml, requests, multipart" >nul 2>nul
if errorlevel 1 (
  echo [SETUP] Installing Python dependencies...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo [ERROR] pip install failed. Check your network or pip source.
    pause
    exit /b 1
  )
)

echo [INFO] Starting EASec on http://127.0.0.1:8099/
echo [INFO] Browser will open automatically. Press Ctrl+C to stop.
echo.
python -m easec serve --host 127.0.0.1 --port 8099 --open
echo.
echo EASec stopped.
pause