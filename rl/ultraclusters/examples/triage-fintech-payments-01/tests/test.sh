#!/usr/bin/env bash
set -euo pipefail
TASK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${WORK_DIR:-$PWD}"
REWARD_OUT="${REWARD_OUT:-/logs/verifier/reward.txt}"
mkdir -p "$(dirname "$REWARD_OUT")"
CLOUDLEAF_BIN="${CLOUDLEAF_BIN:-cloudleaf}"
exec "$CLOUDLEAF_BIN" rl-verify \
  --pool defense_triage \
  --env "$TASK_DIR/environment/incident.json" \
  --expected "$TASK_DIR/tests/expected.json" \
  --candidate "$WORK_DIR/decision.json" \
  --reward-out "$REWARD_OUT"
