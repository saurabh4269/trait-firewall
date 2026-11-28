# source demo/env.sh : short commands for a live demo (tfw on PATH, keys from the demo state)
cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.."
set -a; . ./.env; set +a
export PATH="$PWD/.venv/bin:$PATH"
export TFW_FLAGSMITH_TOKEN=$(python3 -c 'import json;print(json.load(open("demo/.demo-state.json"))["token"])')
export TFW_ENV_KEY=$(python3 -c 'import json;print(json.load(open("demo/.demo-state.json"))["env_key"])')
export TFW_DATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD:-password}@localhost:5433/flagsmith
export TFW_POLICY=traits.policy.yaml
mkdir -p out
