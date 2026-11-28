#!/usr/bin/env bash
# Fresh "before" state for the demo video: empty Flagsmith, the demo project, 80 users sent straight to Flagsmith.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
docker compose up -d --build >/dev/null
until curl -sf localhost:8000/health/liveness/ >/dev/null && curl -sf localhost:8080/_tfw/health >/dev/null; do sleep 2; done
rm -f demo/.demo-state.json out/*.html out/*.json
uv run python demo/seed.py setup
# pick up FOF_KEY / TFW_CONTROL_KEY that setup wrote into .env
set -a; . ./.env; set +a
docker compose up -d flagsmith firewall >/dev/null
until curl -sf localhost:8000/health/liveness/ >/dev/null && curl -sf localhost:8080/_tfw/health >/dev/null; do sleep 2; done
uv run python demo/seed.py traffic --count 80
uv run python demo/seed.py override "$(head -1 demo/users.jsonl | python3 -c 'import sys,json;print(json.load(sys.stdin)["identifier"])')"
echo "reset done"
