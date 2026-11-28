#!/usr/bin/env bash
# The whole demo, from an empty database, in one go. Every user in it is simulated (demo/users.jsonl).
#   ./demo/run.sh            reports land in out/
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { cp .env.example .env; sed -i.bak "s/^TFW_SECRET=$/TFW_SECRET=$(openssl rand -hex 32)/" .env && rm -f .env.bak; }
set -a; . ./.env; set +a
DB=postgresql://postgres:${POSTGRES_PASSWORD:-password}@localhost:5433/flagsmith
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
mkdir -p out

step "0. Fresh self-hosted Flagsmith + firewall"
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
docker compose up -d --build >/dev/null
until curl -sf localhost:8000/health/liveness/ >/dev/null && curl -sf localhost:8080/_tfw/health >/dev/null; do sleep 2; done
rm -f demo/.demo-state.json

step "1. An app that sends traits straight to Flagsmith (80 simulated family members)"
uv run python demo/seed.py setup
set -a; . ./.env; set +a
docker compose up -d flagsmith firewall >/dev/null
until curl -sf localhost:8000/health/liveness/ >/dev/null && curl -sf localhost:8080/_tfw/health >/dev/null; do sleep 2; done
uv run python demo/seed.py traffic --count 80
uv run python demo/seed.py override "$(head -1 demo/users.jsonl | python3 -c 'import sys,json;print(json.load(sys.stdin)["identifier"])')"
export TFW_FLAGSMITH_TOKEN=$(python3 -c 'import json;print(json.load(open("demo/.demo-state.json"))["token"])')
export TFW_ENV_KEY=$(python3 -c 'import json;print(json.load(open("demo/.demo-state.json"))["env_key"])')

step "2. Scan: what personal data does Flagsmith hold?"
uv run tfw scan --db "$DB" --html out/scan-before.html --json out/scan-before.json --write-policy out/suggested.policy.yaml

step "3. Baseline: every user's flags before any change"
uv run tfw verify --users demo/users.jsonl --save-baseline out/baseline.json

step "4. Check the policy against the segments"
uv run tfw check -p traits.policy.yaml --fix || true

step "5. Clean what is already stored"
uv run tfw migrate -p traits.policy.yaml --db "$DB" --apply
uv run tfw check -p traits.policy.yaml --fix --apply | grep -E '^(done|skip|ERROR)' || true

step "6. New traffic goes through the firewall (40 more users)"
uv run python demo/seed.py traffic --via http://localhost:8080 --skip 80

step "7. Verify: same flags for every user?"
uv run tfw verify --users demo/users.jsonl --baseline out/baseline.json || true

step "8. A user asks to be forgotten"
WHO=$(sed -n 100p demo/users.jsonl | python3 -c 'import sys,json;print(json.load(sys.stdin)["identifier"])')
uv run tfw erase "$WHO" -p traits.policy.yaml --db "$DB" --apply --receipt out/receipt.json --html out/receipt.html
uv run tfw verify-receipt out/receipt.json

step "9. Scan again"
uv run tfw scan --db "$DB" --html out/scan-after.html --json out/scan-after.json
echo; echo "Reports: out/scan-before.html  out/scan-after.html  out/receipt.html   Live view: http://localhost:8080/_tfw"
