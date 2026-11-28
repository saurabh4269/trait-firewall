#!/usr/bin/env bash
# Simulated app traffic: users 81-120 from demo/users.jsonl (Faker, fake people) identify through the firewall,
# each with one experiment event. Usage: ./demo/simulate-app.sh [seconds between users]
cd "$(dirname "$0")/.."
exec uv run python demo/seed.py traffic --via http://localhost:8080 --skip 80 --delay "${1:-1.0}" >/dev/null
