# PowerShell 快速开始（Windows）
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

python -m pip install -r requirements.txt
python -m easec doctor
python -m easec demo --out runs\demo

Write-Host ""
Write-Host "报告: runs\demo\report\report.html"
Write-Host "API : python -m easec serve --port 8099  -> http://127.0.0.1:8099/"