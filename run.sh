#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ -f .env ]; then set -a; . ./.env; set +a; fi
PY=python3
[ -x venv/bin/python ] && PY=venv/bin/python
while true; do "$PY" main.py; echo "worker exited, restart 2s"; sleep 2; done
