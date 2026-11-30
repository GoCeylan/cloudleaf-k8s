#!/usr/bin/env bash
# One-command launcher for training Inkling-2-Mini-cloudleaf-adapted (LoRA r=32, AsyncGRPO)
# on a 2x NVIDIA H100 (80GB) or 2x B200 cloud GPU node (GPU 0 = vLLM, GPU 1 = TRL AsyncGRPO).
#
# Estimated cost on 2x H100: ~$15-$60 for 50-100 steps (~2-6 hours).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

BASE_MODEL="${BASE_MODEL:-thinkingmachines/Inkling-2-Mini}"
MAX_STEPS="${MAX_STEPS:-100}"
OUTPUT_DIR="${OUTPUT_DIR:-./outputs/Inkling-2-Mini-cloudleaf-adapted}"
VLLM_PORT="${VLLM_PORT:-8000}"

echo "==> [1/4] Building static Cloudleaf deterministic verifier binary..."
go build -o ./bin/cloudleaf ./cmd/cloudleaf

echo "==> [2/4] Generating & four-control validating UltraClusters (120 Harbor tasks)..."
python3 rl/ultraclusters/generate_ultraclusters.py
python3 rl/scripts/validate_tasks.py --cloudleaf-bin ./bin/cloudleaf

echo "==> [3/4] Starting vLLM on GPU 0 (base ${BASE_MODEL}, LoRA rank 32)..."
CUDA_VISIBLE_DEVICES=0 vllm serve "$BASE_MODEL" \
  --port "$VLLM_PORT" \
  --enable-lora \
  --max-lora-rank 32 \
  --enable-auto-tool-choice \
  --tool-call-parser inkling \
  --reasoning-parser inkling \
  --max-model-len 32768 \
  >/tmp/cloudleaf-vllm.log 2>&1 &
VLLM_PID=$!
trap 'kill "$VLLM_PID" 2>/dev/null || true' EXIT

for i in $(seq 1 90); do
  if curl -sf "http://127.0.0.1:${VLLM_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -sf "http://127.0.0.1:${VLLM_PORT}/health" >/dev/null

echo "==> [4/4] Launching TRL AsyncGRPO trainer on GPU 1 (steps=${MAX_STEPS})..."
CUDA_VISIBLE_DEVICES=1 python3 rl/training/train_async_grpo.py \
  --base-model "$BASE_MODEL" \
  --vllm-server-url "http://127.0.0.1:${VLLM_PORT}" \
  --max-steps "$MAX_STEPS" \
  --output-dir "$OUTPUT_DIR"

echo "Done! Adapter saved to ${OUTPUT_DIR}"
echo "To merge into a standalone checkpoint: python3 rl/training/merge_lora.py --adapter-dir ${OUTPUT_DIR}"
