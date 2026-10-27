#!/usr/bin/env bash
# DiagChain MAIN-69 in STREAMING delivery mode with Jetstream's gpt-oss-120b.
# Same paper ECRAG configuration as run_our_agent.sh; only the evidence delivery changes
# (time-ordered windows, 12 per case, at most 32 cards each; retrieval sees arrived cards only).
# Usage: ./run_stream_gptoss.sh [extra args, e.g. --case-limit 1, --noise-tier clean, --resume]
set -euo pipefail
cd "$(dirname "$0")"
B=attack_chain_generation/chain_reconstruction_benchmark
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
  --provider openai \
  --model gpt-oss-120b \
  --prompt-profile visible_anchor \
  --max-turns 15 \
  --top-k-per-query 32 \
  --temperature 0 \
  --stream --stream-windows 12 --stream-window-cap 32 \
  --output-dir work/stream_jetstream_gptoss120b \
  "$@"
