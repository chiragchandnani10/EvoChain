#!/usr/bin/env bash
# Run DiagChain MAIN-69 with Lumen's qwen3.8-27b with reasoning/thinking switched OFF
# (chat-template flag enable_thinking=false, matching the paper's non-thinking Qwen3-32B setting).
# Same paper ECRAG configuration as run_qwen_lumen.sh; results go to a separate directory.
# Usage: ./run_qwen_lumen_nothink.sh [extra args, e.g. --case-limit 1 or --resume]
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
  --output-dir work/qwen3.8_27b_nothink \
  "$@"
