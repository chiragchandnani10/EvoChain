#!/usr/bin/env bash
# DiagChain MAIN-69 in STREAMING delivery mode with Lumen's qwen3.8-27b (thinking off).
# Same paper ECRAG configuration as run_qwen_lumen_nothink.sh (15 turns, top-k 32, temp 0, reflection,
# typed actions, investigation memory, support audit, grounding check). The only change: evidence cards
# are not searchable up front; they arrive in time order, one window per turn (12 windows per case,
# at most 32 cards per window), and retrieval actions only see cards that have already arrived.
# Delivery order comes from data/stream_orders/ (python stream_order.py regenerates it).
# Usage: ./run_stream_qwen.sh [extra args, e.g. --case-limit 1, --noise-tier clean, --resume]
set -euo pipefail
cd "$(dirname "$0")"
B=attack_chain_generation/chain_reconstruction_benchmark
export KIMI_JSON_MODE=1
export KIMI_CHAT_TEMPLATE_KWARGS='{"enable_thinking": false}'
exec .venv/bin/python $B/run_agentic_experiment_matrix.py \
  --manifest $B/data/main_experiment_manifest.json \
  --retrieval-kernels ECRAG \
  --working-memory-modes structured_attack_chain \
  --agent-methods reflection \
  --action-mode typed \
  --investigation-memory \
  --support-audit \
  --grounding-check \
  --planner llm \
  --provider kimi \
  --model qwen3.8-27b \
  --prompt-profile visible_anchor \
  --max-turns 15 \
  --top-k-per-query 32 \
  --temperature 0 \
  --stream --stream-windows 12 --stream-window-cap 32 \
  --output-dir work/stream_qwen3.8_27b_nothink \
  "$@"
