# Start EASec Engine + EASec Platform (WSL) on Windows.
# Assumes:
#   - F:\CC-projects\Dodot\EASec is the project root
#   - EASec Platform binary/config/skills are deployed to /opt/artex in WSL
#     (directory keeps the upstream name so existing data/skills stay in place)
#   - PostgreSQL cluster 14/main exists in WSL
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

Write-Host "[1/3] Starting PostgreSQL in WSL..."
wsl -d Ubuntu-22.04 -u root -- bash -lc "pg_ctlcluster 14 main start 2>/dev/null || true; pg_isready"

Write-Host "[2/3] Starting EASec on 0.0.0.0:8098..."
$easec = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" |
  Where-Object { $_.CommandLine -like "*easec serve*8098*" }
if (-not $easec) {
  Start-Process -FilePath "python" `
    -ArgumentList "-m","easec","serve","--host","0.0.0.0","--port","8098" `
    -WorkingDirectory $root -WindowStyle Hidden
  Start-Sleep -Seconds 3
}

Write-Host "[3/3] Starting EASec Platform in WSL..."
wsl -d Ubuntu-22.04 -u root -- bash -lc @'
cd /opt/artex
pkill -x artex >/dev/null 2>&1 || true
if ! pgrep -f '/opt/artex/easec-platform' >/dev/null 2>&1; then
  EASEC_BASE_URL=http://172.26.0.1:8098 nohup ./easec-platform -addr :8787 -data /opt/artex/data > /opt/artex/easec-platform.log 2>&1 &
  sleep 3
fi
curl -sS --max-time 3 http://127.0.0.1:8787/api/health
'@

$wslIp = (wsl -d Ubuntu-22.04 -- hostname -I).Trim().Split(" ")[0]
Write-Host ""
Write-Host "EASec  : http://127.0.0.1:8098/"
Write-Host "EASec Platform: http://${wslIp}:8787/"
Write-Host "Login  : first-run password from /api/auth/init"
Write-Host "MCP    : http://127.0.0.1:8099/mcp (if EASec started on 8099)"
Write-Host ""
Write-Host "Stop EASec Platform: wsl -d Ubuntu-22.04 -u root -- pkill -f /opt/artex/easec-platform"
Write-Host "Stop EASec: Get-Process python | Where-Object { $_.Path -like '*Python312*' } | Stop-Process"