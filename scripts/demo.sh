#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

python -m pip install -r requirements.txt
python -m easec doctor
python -m easec demo --out runs/demo

echo
echo "报告: runs/demo/report/report.html"
echo "API : python -m easec serve --port 8099  -> http://127.0.0.1:8099/"