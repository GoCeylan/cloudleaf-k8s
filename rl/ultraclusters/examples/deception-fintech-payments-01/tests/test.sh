#!/usr/bin/env bash
set -euo pipefail
TASK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${WORK_DIR:-$PWD}"
REWARD_OUT="${REWARD_OUT:-/logs/verifier/reward.txt}"
mkdir -p "$(dirname "$REWARD_OUT")"
CLOUDLEAF_BIN="${CLOUDLEAF_BIN:-cloudleaf}"
exec "$CLOUDLEAF_BIN" rl-verify \
  --pool deception_planner \
  --env "$TASK_DIR/environment/cluster.json" \
  --candidate "$WORK_DIR/trapset.json" \
  --reward-out "$REWARD_OUT"
